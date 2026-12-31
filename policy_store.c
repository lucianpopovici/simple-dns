/* policy_store.c — see policy_store.h. */
#include "policy_store.h"

#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LIST_NAME_MAX 63
#define MANIFEST_MAX 8192

typedef struct {
    char name[LIST_NAME_MAX + 1]; /* "" = the rules */
    const char *text;
    size_t len;
} part_t;

typedef struct {
    char *copy; /* the bundle, cut into parts */
    part_t part[1 + POL_MAX_LISTS];
    int n;
} bundle_t;

static void seterr(char *err, size_t errlen, const char *msg) {
    if (err && errlen)
        safe_strcpy(err, msg, errlen);
}

static void sha256_hex(const char *d, size_t n, char out[65]) {
    unsigned char md[32];
    unsigned int mdlen = 0;
    if (!EVP_Digest(d, n, md, &mdlen, EVP_sha256(), NULL) || mdlen != 32) {
        out[0] = 0;
        return;
    }
    for (int i = 0; i < 32; i++)
        snprintf(out + 2 * i, 3, "%02x", md[i]);
}

static int list_name_ok(const char *s) {
    size_t n = strlen(s);
    if (!n || n > LIST_NAME_MAX)
        return 0;
    return strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == n;
}

/* ── Bundles ─────────────────────────────────────────────────────────────── */
static int bundle_split(const char *text, bundle_t *b, char *err, size_t errlen) {
    memset(b, 0, sizeof(*b));
    size_t len = strlen(text);
    if (len > POL_MAX_BUNDLE) {
        seterr(err, errlen, "policy and lists are larger than 2 MB");
        return -1;
    }
    b->copy = strdup(text);
    if (!b->copy) {
        seterr(err, errlen, "out of memory");
        return -1;
    }
    b->part[0].text = b->copy;
    b->n = 1;
    char *line = b->copy;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        char *next = nl ? nl + 1 : NULL;
        if (!strncmp(line, "%list ", 6)) {
            char name[LIST_NAME_MAX + 2];
            size_t n = strcspn(line + 6, "\r\n");
            if (n >= sizeof(name))
                n = sizeof(name) - 1;
            memcpy(name, line + 6, n);
            name[n] = 0;
            if (!list_name_ok(name) || b->n > POL_MAX_LISTS) {
                seterr(err, errlen, "bad or too many %list sections");
                return -1;
            }
            for (int i = 1; i < b->n; i++) {
                if (!strcmp(b->part[i].name, name)) {
                    seterr(err, errlen, "a %list name is used twice");
                    return -1;
                }
            }
            *line = 0; /* ends the part before */
            part_t *p = &b->part[b->n++];
            safe_strcpy(p->name, name, sizeof(p->name));
            p->text = next ? next : line;
        }
        line = next;
    }
    for (int i = 0; i < b->n; i++)
        b->part[i].len = strlen(b->part[i].text);
    return 0;
}

static const char *bundle_list(void *ctx, const char *name) {
    const bundle_t *b = ctx;
    for (int i = 1; i < b->n; i++)
        if (!strcmp(b->part[i].name, name))
            return b->part[i].text;
    return NULL;
}

static int compile_parts(bundle_t *b, const pol_env_t *env, policy_t **out, char *err,
                         size_t errlen) {
    pol_opts_t o = {.list = bundle_list, .ctx = b};
    if (env) {
        o.apexes = env->apexes;
        o.napexes = env->napexes;
        o.have_geo = env->have_geo;
        if (env->check_sources) {
            o.priority = &env->priority;
            o.sources = env->sources;
        }
        o.warnings = env->warnings;
        o.warnlen = env->warnlen;
        o.instance = env->instance;
    }
    return policy_compile(b->part[0].text, &o, out, err, errlen);
}

int pol_bundle_compile(const char *bundle, const pol_env_t *env, policy_t **out, char *err,
                       size_t errlen) {
    bundle_t b;
    *out = NULL;
    int rc = bundle_split(bundle, &b, err, errlen);
    if (rc == 0)
        rc = compile_parts(&b, env, out, err, errlen);
    free(b.copy);
    return rc;
}

/* Each line of from, appended to to with "[name] " before it. */
static void append_prefixed(char *to, size_t cap, const char *name, const char *from) {
    size_t used = strlen(to);
    while (*from && used + 1 < cap) {
        int len = (int) strcspn(from, "\n");
        int w = snprintf(to + used, cap - used, "[%s] %.*s\n", name, len, from);
        if (w < 0 || (size_t) w >= cap - used)
            break;
        used += (size_t) w;
        from += len + (from[len] == '\n');
    }
}

int pol_bundle_check(const char *bundle, const pol_env_t *env, policy_t **out, char *err,
                     size_t errlen) {
    if (pol_bundle_compile(bundle, env, out, err, errlen) != 0)
        return -1;
    if (!env || !policy_uses_only_on(*out)) {
        if (env && env->dnsd_deny)
            pol_deny_warnings(*out, env);
        return 0;
    }
    char *one = env->warnings ? calloc(1, env->warnlen + 1) : NULL;
    if (env->warnings && env->warnlen)
        env->warnings[0] = 0;
    int rc = env->warnings && !one ? -1 : 0;
    if (rc)
        seterr(err, errlen, "out of memory");
    for (int i = 0; !rc && i < policy_instance_count(*out); i++) {
        const char *name = policy_instance_name(*out, i);
        pol_env_t as = *env;
        safe_strcpy(as.instance, name, sizeof(as.instance));
        as.warnings = one;
        as.warnlen = one ? env->warnlen : 0;
        policy_t *p = NULL;
        char why[400] = "";
        if (pol_bundle_compile(bundle, &as, &p, why, sizeof(why)) != 0) {
            if (err && errlen)
                snprintf(err, errlen, "instance %s: %s", name, why);
            rc = -1;
        } else {
            if (as.dnsd_deny)
                pol_deny_warnings(p, &as);
            if (one)
                append_prefixed(env->warnings, env->warnlen, name, one);
        }
        policy_free(p);
    }
    free(one);
    if (rc) {
        policy_free(*out);
        *out = NULL;
    }
    return rc;
}

/* ── Valkey ──────────────────────────────────────────────────────────────── */
/* 1 value in r->str, 0 no such key, -1 error. */
static int kv_get(const pol_store_t *s, const char *key, vkc_reply_t *r) {
    if (vkc_call_to(s->c, s->host, s->port, s->pass, 1, r, 2, "GET", key) != 0 || r->type == 1)
        return -1;
    return r->type == 4 ? 0 : 1;
}

static int kv_set(const pol_store_t *s, const char *key, const char *val, vkc_reply_t *r) {
    if (vkc_call_to(s->c, s->host, s->port, s->pass, 1, r, 3, "SET", key, val) != 0 || r->type == 1)
        return -1;
    return 0;
}

static long kv_number(const pol_store_t *s, const char *key) {
    vkc_reply_t *r = malloc(sizeof(*r));
    if (!r)
        return -1;
    int rc = kv_get(s, key, r);
    long v = 0;
    if (rc == 1) {
        char *end = NULL;
        v = strtol(r->str, &end, 10);
        if (v < 0 || !end || *end)
            v = 0;
    }
    free(r);
    return rc < 0 ? -1 : v;
}

long pol_store_active(const pol_store_t *s) {
    return kv_number(s, "policy:active");
}

long pol_store_latest(const pol_store_t *s) {
    return kv_number(s, "policy:seq");
}

int pol_store_served(const pol_store_t *s, pol_served_t *out) {
    out->n = 0;
    out->dnsd_deny = 0;
    vkc_reply_t *r = malloc(sizeof(*r));
    if (!r)
        return -1;
    int rc = -1;
    int got = kv_get(s, "config:zone_name", r);
    if (got < 0)
        goto done;
    if (got == 1 && r->str[0])
        safe_strcpy(out->names[out->n++], r->str, sizeof(out->names[0]));
    char keys[POL_MAX_APEXES][256];
    int n = vkc_scan_keys(s->c, "zone_table:*", keys, POL_MAX_APEXES);
    if (n < 0)
        goto done;
    for (int i = 0; i < n && out->n < POL_MAX_APEXES; i++)
        safe_strcpy(out->names[out->n++], keys[i] + strlen("zone_table:"), sizeof(out->names[0]));
    for (int i = 0; i < out->n; i++)
        out->ptrs[i] = out->names[i];
    got = kv_get(s, "config:dnsd_policy_default", r);
    if (got == 0)
        got = kv_get(s, "config:policy_default", r);
    if (got < 0)
        goto done;
    out->dnsd_deny = got == 1 && strcmp(r->str, "allow") != 0;
    rc = 0;
done:
    free(r);
    return rc;
}

static void chunk_key(char *out, size_t n, long ver, const char *name, int chunk, int chunks) {
    char base[128];
    if (name[0])
        snprintf(base, sizeof(base), "policy:%ld:list:%s", ver, name);
    else
        snprintf(base, sizeof(base), "policy:%ld:rules", ver);
    if (chunks > 1)
        snprintf(out, n, "%s:%d", base, chunk);
    else
        safe_strcpy(out, base, n);
}

static int put_part(const pol_store_t *s, long ver, const part_t *p, char *manifest, size_t msz,
                    vkc_reply_t *r) {
    int chunks = p->len ? (int) ((p->len + POL_CHUNK - 1) / POL_CHUNK) : 1;
    char *buf = malloc(POL_CHUNK + 1);
    if (!buf)
        return -1;
    int rc = 0;
    for (int i = 0; i < chunks && !rc; i++) {
        size_t off = (size_t) i * POL_CHUNK;
        size_t n = p->len - off < POL_CHUNK ? p->len - off : POL_CHUNK;
        memcpy(buf, p->text + off, n);
        buf[n] = 0;
        char key[160];
        chunk_key(key, sizeof(key), ver, p->name, i, chunks);
        rc = kv_set(s, key, buf, r);
    }
    free(buf);
    char hex[65];
    sha256_hex(p->text, p->len, hex);
    size_t used = strlen(manifest);
    int w = p->name[0]
                ? snprintf(manifest + used, msz - used, "list %s %d %zu %s\n", p->name, chunks,
                           p->len, hex)
                : snprintf(manifest + used, msz - used, "rules %d %zu %s\n", chunks, p->len, hex);
    if (w < 0 || (size_t) w >= msz - used || !hex[0])
        rc = -1;
    return rc;
}

/* config:policy_asn_priority and the sources with a database set. An unusable
 * list counts as unset: the daemons keep their current one. */
/* -1 if Valkey cannot be asked. */
static int store_sources(const pol_store_t *s, pol_srclist_t *priority, unsigned *sources) {
    vkc_reply_t *r = malloc(sizeof(*r));
    priority->n = 1;
    priority->src[0] = POL_SRC_DB;
    *sources = 0;
    int got = r ? kv_get(s, "config:policy_asn_priority", r) : -1;
    if (got < 0) {
        free(r);
        return -1;
    }
    pol_srclist_t list;
    if (got == 1 && policy_srclist_parse(r->str, &list) == 0)
        *priority = list;
    if (kv_get(s, "config:policy_geo_asn_db", r) == 1 && r->str[0])
        *sources |= 1u << POL_SRC_DB;
    if (kv_get(s, "config:policy_bgp_dir", r) == 1 && r->str[0])
        *sources |= POL_SRC_BGP;
    free(r);
    return 0;
}

int pol_store_geo_configured(const pol_store_t *s) {
    static const char *const keys[] = {"config:policy_geo_country_db", "config:policy_geo_asn_db",
                                       "config:policy_bgp_dir"};
    vkc_reply_t *r = malloc(sizeof(*r));
    int set = 0;
    for (int i = 0; r && i < 3; i++)
        set |= kv_get(s, keys[i], r) == 1 && r->str[0];
    free(r);
    return set;
}

void pol_store_fill_env(const pol_store_t *s, pol_env_t *env) {
    if (!env->instance[0]) {
        vkc_reply_t *r = malloc(sizeof(*r));
        if (r && kv_get(s, "config:policy_instance", r) == 1 && strlen(r->str) <= POL_INSTANCE_LEN)
            safe_strcpy(env->instance, r->str, sizeof(env->instance));
        free(r);
    }
    if (!env->check_sources)
        env->check_sources = store_sources(s, &env->priority, &env->sources) == 0;
    if (!env->have_geo)
        env->have_geo = pol_store_geo_configured(s);
}

/* A writer cannot know how a daemon was built: location rules are accepted
 * once a database is configured, and each daemon still checks for itself. */
static pol_env_t writer_env(const pol_store_t *s, const pol_env_t *env) {
    pol_env_t out = {0};
    if (env)
        out = *env;
    pol_store_fill_env(s, &out);
    return out;
}

long pol_store_put(const pol_store_t *s, const char *bundle, const pol_env_t *env, char *err,
                   size_t errlen) {
    pol_env_t writer = writer_env(s, env);
    env = &writer;
    bundle_t b;
    policy_t *p = NULL;
    long ver = -1;
    vkc_reply_t *r = malloc(sizeof(*r));
    char *manifest = calloc(1, MANIFEST_MAX);
    if (!r || !manifest) {
        seterr(err, errlen, "out of memory");
        free(r);
        free(manifest);
        return -1;
    }
    if (bundle_split(bundle, &b, err, errlen) != 0 ||
        pol_bundle_check(bundle, env, &p, err, errlen) != 0)
        goto out;
    if (vkc_call_to(s->c, s->host, s->port, s->pass, 0, r, 2, "INCR", "policy:seq") != 0 ||
        r->type != 3) {
        seterr(err, errlen, "cannot write to Valkey");
        goto out;
    }
    ver = r->integer;
    for (int i = 0; i < b.n; i++) {
        if (put_part(s, ver, &b.part[i], manifest, MANIFEST_MAX, r) != 0) {
            seterr(err, errlen, "cannot write to Valkey");
            ver = -1;
            goto out;
        }
    }
    char key[64];
    snprintf(key, sizeof(key), "policy:%ld:manifest", ver);
    if (kv_set(s, key, manifest, r) != 0) {
        seterr(err, errlen, "cannot write to Valkey");
        ver = -1;
    }
out:
    policy_free(p);
    free(b.copy);
    free(r);
    free(manifest);
    return ver;
}

/* One manifest line. 0 / -1. */
static int manifest_line(const char *line, char name[LIST_NAME_MAX + 1], int *chunks, size_t *len,
                         char hex[65]) {
    name[0] = 0;
    if (!strncmp(line, "rules ", 6)) {
        if (sscanf(line + 6, "%d %zu %64s", chunks, len, hex) != 3)
            return -1;
    } else if (sscanf(line, "list %63s %d %zu %64s", name, chunks, len, hex) != 4 ||
               !list_name_ok(name)) {
        return -1;
    }
    if (*len > POL_MAX_BUNDLE || strlen(hex) != 64)
        return -1;
    int want = *len ? (int) ((*len + POL_CHUNK - 1) / POL_CHUNK) : 1;
    return *chunks == want ? 0 : -1;
}

char *pol_store_bundle(const pol_store_t *s, long ver, char *err, size_t errlen) {
    vkc_reply_t *r = malloc(sizeof(*r));
    char *manifest = malloc(MANIFEST_MAX);
    /* parts, plus a "%list name" line for each */
    size_t cap = POL_MAX_BUNDLE + (size_t) (POL_MAX_LISTS + 1) * (LIST_NAME_MAX + 10);
    char *out = malloc(cap);
    char msg[160] = "out of memory";
    int ok = 0;
    if (!r || !manifest || !out)
        goto done;
    char key[160];
    snprintf(key, sizeof(key), "policy:%ld:manifest", ver);
    int got = kv_get(s, key, r);
    if (got != 1 || strlen(r->str) >= MANIFEST_MAX) {
        snprintf(msg, sizeof(msg), got < 0 ? "cannot read from Valkey" : "no policy version %ld",
                 ver);
        goto done;
    }
    safe_strcpy(manifest, r->str, MANIFEST_MAX);
    size_t pos = 0, total = 0;
    int parts = 0;
    char *sp = NULL;
    for (char *line = strtok_r(manifest, "\n", &sp); line; line = strtok_r(NULL, "\n", &sp)) {
        char name[LIST_NAME_MAX + 1], hex[65], have[65];
        int chunks = 0;
        size_t len = 0;
        if (manifest_line(line, name, &chunks, &len, hex) != 0 || (parts == 0) != !name[0] ||
            parts > POL_MAX_LISTS || (total += len) > POL_MAX_BUNDLE) {
            snprintf(msg, sizeof(msg), "version %ld has a bad manifest", ver);
            goto done;
        }
        parts++;
        if (name[0]) {
            if (pos && out[pos - 1] != '\n')
                out[pos++] = '\n';
            pos += (size_t) snprintf(out + pos, cap - pos, "%%list %s\n", name);
        }
        size_t start = pos;
        for (int i = 0; i < chunks; i++) {
            chunk_key(key, sizeof(key), ver, name, i, chunks);
            size_t want = len - (pos - start) < POL_CHUNK ? len - (pos - start) : POL_CHUNK;
            if (kv_get(s, key, r) != 1 || strlen(r->str) != want || pos + want >= cap) {
                snprintf(msg, sizeof(msg), "version %ld: a chunk is missing or cut", ver);
                goto done;
            }
            memcpy(out + pos, r->str, want);
            pos += want;
        }
        sha256_hex(out + start, len, have);
        if (strcmp(have, hex) != 0) {
            snprintf(msg, sizeof(msg), "version %ld does not match its manifest", ver);
            goto done;
        }
    }
    if (!parts) {
        snprintf(msg, sizeof(msg), "version %ld has a bad manifest", ver);
        goto done;
    }
    out[pos] = 0;
    ok = 1;
done:
    free(r);
    free(manifest);
    if (!ok) {
        seterr(err, errlen, msg);
        free(out);
        return NULL;
    }
    return out;
}

int pol_store_load(const pol_store_t *s, long ver, const pol_env_t *env, policy_t **out, char *err,
                   size_t errlen) {
    *out = NULL;
    char *bundle = pol_store_bundle(s, ver, err, errlen);
    if (!bundle)
        return -1;
    int rc = pol_bundle_compile(bundle, env, out, err, errlen);
    free(bundle);
    return rc;
}

static void delete_version(const pol_store_t *s, long ver, vkc_reply_t *r, char *manifest) {
    char key[160];
    snprintf(key, sizeof(key), "policy:%ld:manifest", ver);
    if (kv_get(s, key, r) != 1)
        return;
    safe_strcpy(manifest, r->str, MANIFEST_MAX);
    vkc_call_to(s->c, s->host, s->port, s->pass, 1, r, 2, "DEL", key);
    char *sp = NULL;
    for (char *line = strtok_r(manifest, "\n", &sp); line; line = strtok_r(NULL, "\n", &sp)) {
        char name[LIST_NAME_MAX + 1], hex[65];
        int chunks = 0;
        size_t len = 0;
        if (manifest_line(line, name, &chunks, &len, hex) != 0)
            continue;
        for (int i = 0; i < chunks; i++) {
            chunk_key(key, sizeof(key), ver, name, i, chunks);
            vkc_call_to(s->c, s->host, s->port, s->pass, 1, r, 2, "DEL", key);
        }
    }
}

int pol_store_activate(const pol_store_t *s, long ver, const pol_env_t *env, char *err,
                       size_t errlen) {
    pol_env_t writer = writer_env(s, env);
    env = &writer;
    policy_t *p = NULL;
    char *bundle = pol_store_bundle(s, ver, err, errlen);
    if (!bundle)
        return -1;
    int checked = pol_bundle_check(bundle, env, &p, err, errlen);
    free(bundle);
    if (checked != 0)
        return -1;
    policy_free(p);
    vkc_reply_t *r = malloc(sizeof(*r));
    char *manifest = malloc(MANIFEST_MAX);
    char num[24];
    snprintf(num, sizeof(num), "%ld", ver);
    int rc = -1;
    if (r && manifest && kv_set(s, "policy:active", num, r) == 0) {
        rc = 0;
        long latest = pol_store_latest(s);
        /* the last few, and whatever is active, stay */
        for (long v = latest - POL_KEEP_VERSIONS; v > 0 && v > latest - 10 * POL_KEEP_VERSIONS; v--)
            if (v != ver)
                delete_version(s, v, r, manifest);
    } else {
        seterr(err, errlen, "cannot write to Valkey");
    }
    free(r);
    free(manifest);
    return rc;
}

static void add_warning(const pol_env_t *env, const char *a, const char *b) {
    if (!env || !env->warnings)
        return;
    size_t used = strlen(env->warnings);
    if (used + 1 < env->warnlen)
        snprintf(env->warnings + used, env->warnlen - used, "%s%s\n", a, b);
}

void pol_deny_warnings(const policy_t *p, const pol_env_t *env) {
    if (!policy_allows_something(p)) {
        add_warning(env, "policy_default is deny and nothing allows anything: every client is ",
                    "refused");
        return;
    }
    for (int i = 0; env && env->check_sources && i < policy_count(p); i++) {
        const char *name = policy_trusts_asn(p, i, &env->priority);
        if (name)
            add_warning(env, "asn= without rpki=valid lets whoever announces a prefix into policy ",
                        name);
    }
    static const uint16_t apex_types[] = {DNS_TYPE_SOA, DNS_TYPE_NS, DNS_TYPE_DNSKEY};
    for (int a = 0; env && a < env->napexes; a++) {
        if (strstr(env->apexes[a], DNS_VIEW_LABEL))
            continue; /* nobody asks for a view by its name */
        for (size_t t = 0; t < sizeof(apex_types) / sizeof(apex_types[0]); t++) {
            int served = 0;
            for (int i = 0; i < policy_count(p) && !served; i++) {
                pol_identity_t id = {.policy = i};
                pol_verdict_t v;
                policy_decide(p, &id, env->apexes[a], apex_types[t], &v);
                served = v.action == POL_ALLOW || v.action == POL_TCP || v.action == POL_FILTER;
            }
            if (!served) {
                add_warning(env, "no policy answers SOA, NS or DNSKEY for ", env->apexes[a]);
                break;
            }
        }
    }
}
