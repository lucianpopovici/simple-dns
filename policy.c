/* policy.c — see policy.h.
 *
 * Address sets are kept as sorted, merged [first, last] ranges: membership is a
 * binary search, however many prefixes there are. Identify lines that need a
 * token or certificate are found through a hash table, the others are walked
 * in order; the earlier policy of the two results wins. */
#include "policy.h"

#include <arpa/inet.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define NAME_MAX_LEN 254
#define ID_NAME_LEN 63

typedef struct {
    uint8_t lo[16];
    uint8_t hi[16];
} range_t;

typedef struct {
    range_t *r;
    int n;
    int cap;
} rangeset_t;

typedef struct {
    rangeset_t v4;
    rangeset_t v6;
} netset_t;

struct pol_filter {
    int keep; /* 1 keep=, 0 remove= */
    netset_t nets;
};

typedef struct {
    char **v;
    uint16_t *len; /* of each, so a match needs no strlen */
    int n;
} strset_t;

typedef struct {
    uint32_t line;
    int policy;
    int any;
    netset_t *net;
    uint32_t *asns;
    int nasns;
    int asn_cond;
    unsigned rpki; /* bit per pol_rpki_t, 0 = not asked */
    uint32_t *ups;
    int nups;
    strset_t country;
    strset_t continent;
    strset_t user;
    strset_t device;
    strset_t role;
    int has_token;
    int has_cert;
    uint8_t token[POL_HASH_LEN];
    uint8_t cert[POL_HASH_LEN];
    int verified; /* -1 = not asked */
    char *as;
} ident_t;

typedef struct {
    uint32_t line;
    pol_action_t action;
    strset_t zones;
    strset_t names;
    /* one bit for each final octet (modulo 64) a matching name can have, so
     * most rules are passed over without following zones or names */
    uint64_t last_mask;
    uint16_t *types;
    int ntypes;
    uint32_t ttl_max;
    int ede;
    int log_only;
    pol_filter_t *filter;
} rule_t;

typedef struct {
    char name[ID_NAME_LEN + 1];
    uint32_t line;
    int log_only;
    int def; /* -1 none, 0 deny, 1 allow */
    uint32_t def_line;
    int first_rule;
    int nrules;
    int nidents;
    int has_any;
    pol_srclist_t sources; /* asn-source; n 0 = the priority list */
    uint32_t sources_line;
    uint32_t only_mask;          /* only-on: bit per instance */
    uint32_t only_line;          /* 0: applies everywhere */
    char view[DNS_VIEW_LEN + 1]; /* "" = none */
    uint32_t view_line;
} pol_t;

typedef struct {
    int ident1; /* identify line + 1; 0 = empty */
    int is_cert;
} slot_t;

struct policy {
    pol_t *pol;
    int npol;
    rule_t *rules;
    int nrules, rules_cap;
    ident_t *ids;
    int nids, ids_cap;
    int *plain; /* identify lines without a credential, in order */
    int nplain;
    slot_t *table;
    int table_size;
    int ncred;
    int nprefixes;
    int uses_geo; /* POL_GEO_* */
    int uses_bindings;
    char inst[POL_MAX_INSTANCES][POL_INSTANCE_LEN + 1];
    int ninst;
    int only_on;
    char (*skipped)[ID_NAME_LEN + 1];
    int nskipped;
};

typedef struct {
    policy_t *p;
    const pol_opts_t *opts;
    char *err;
    size_t errlen;
    uint32_t line;
    int failed;
} parser_t;

/* ── Errors and warnings ─────────────────────────────────────────────────── */
static int fail(parser_t *ps, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static int fail(parser_t *ps, const char *fmt, ...) {
    if (!ps->failed && ps->err && ps->errlen) {
        int n = snprintf(ps->err, ps->errlen, "line %u: ", ps->line);
        if (n > 0 && (size_t) n < ps->errlen) {
            va_list ap;
            va_start(ap, fmt);
            vsnprintf(ps->err + n, ps->errlen - (size_t) n, fmt, ap);
            va_end(ap);
        }
    }
    ps->failed = 1;
    return -1;
}

static void warn(parser_t *ps, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void warn(parser_t *ps, const char *fmt, ...) {
    if (!ps->opts || !ps->opts->warnings)
        return;
    size_t used = strlen(ps->opts->warnings);
    if (used + 2 >= ps->opts->warnlen)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(ps->opts->warnings + used, ps->opts->warnlen - used - 1, fmt, ap);
    va_end(ap);
    strcat(ps->opts->warnings, "\n");
}

/* Room for one more element of an array that doubles. */
static void *grow(void *arr, int n, int *cap, size_t size) {
    if (n < *cap)
        return arr;
    int nc = *cap ? *cap * 2 : 16;
    void *p = realloc(arr, (size_t) nc * size);
    if (p)
        *cap = nc;
    return p;
}

/* ── Address sets ────────────────────────────────────────────────────────── */
static int range_cmp(const void *a, const void *b) {
    return memcmp(((const range_t *) a)->lo, ((const range_t *) b)->lo, 16);
}

static void rangeset_finish(rangeset_t *s) {
    if (s->n < 2)
        return;
    qsort(s->r, (size_t) s->n, sizeof(range_t), range_cmp);
    int w = 0;
    for (int i = 1; i < s->n; i++) {
        if (memcmp(s->r[i].lo, s->r[w].hi, 16) <= 0) {
            if (memcmp(s->r[i].hi, s->r[w].hi, 16) > 0)
                memcpy(s->r[w].hi, s->r[i].hi, 16);
        } else {
            s->r[++w] = s->r[i];
        }
    }
    s->n = w + 1;
}

static int rangeset_has(const rangeset_t *s, const uint8_t key[16]) {
    int lo = 0, hi = s->n - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (memcmp(key, s->r[mid].lo, 16) < 0)
            hi = mid - 1;
        else if (memcmp(key, s->r[mid].hi, 16) > 0)
            lo = mid + 1;
        else
            return 1;
    }
    return 0;
}

static int netset_has(const netset_t *s, int family, const uint8_t *addr) {
    uint8_t key[16] = {0};
    if (family == AF_INET) {
        memcpy(key, addr, 4);
        return rangeset_has(&s->v4, key);
    }
    if (family == AF_INET6) {
        memcpy(key, addr, 16);
        return rangeset_has(&s->v6, key);
    }
    return 0;
}

static void netset_free(netset_t *s) {
    free(s->v4.r);
    free(s->v6.r);
}

/* Add one "addr[/bits]" to a set. */
static int netset_add(parser_t *ps, netset_t *s, const char *text) {
    char tok[64];
    if (strlen(text) >= sizeof(tok))
        return fail(ps, "bad address '%.40s'", text);
    safe_strcpy(tok, text, sizeof(tok));
    int fam = 0, bits = 0;
    uint8_t net[16];
    if (!acl_entry_parse(tok, &fam, net, &bits))
        return fail(ps, "bad address or prefix '%s'", text);
    int len = fam == AF_INET ? 4 : 16;
    range_t r;
    memset(&r, 0, sizeof(r));
    memcpy(r.lo, net, (size_t) len);
    memcpy(r.hi, net, (size_t) len);
    for (int bit = bits; bit < len * 8; bit++) {
        uint8_t m = (uint8_t) (0x80 >> (bit % 8));
        if (net[bit / 8] & m)
            return fail(ps, "'%s' has bits set beyond the prefix", text);
        r.hi[bit / 8] |= m;
    }
    if (++ps->p->nprefixes > POL_MAX_PREFIXES)
        return fail(ps, "more than %d prefixes", POL_MAX_PREFIXES);
    rangeset_t *set = fam == AF_INET ? &s->v4 : &s->v6;
    range_t *grown = grow(set->r, set->n, &set->cap, sizeof(range_t));
    if (!grown)
        return fail(ps, "out of memory");
    set->r = grown;
    set->r[set->n++] = r;
    return 0;
}

/* The entries of a named list: separated by commas or white space, with '#'
 * comments. */
static int netset_add_list(parser_t *ps, netset_t *s, const char *name) {
    const char *text = ps->opts && ps->opts->list ? ps->opts->list(ps->opts->ctx, name) : NULL;
    if (!text)
        return fail(ps, "no list named '%s'", name);
    const char *p = text;
    while (*p) {
        if (strchr(", \t\r\n", *p)) {
            p++;
            continue;
        }
        if (*p == '#') {
            p += strcspn(p, "\n");
            continue;
        }
        size_t n = strcspn(p, ", \t\r\n#");
        char tok[64];
        if (n >= sizeof(tok))
            return fail(ps, "list '%s': bad entry '%.40s'", name, p);
        memcpy(tok, p, n);
        tok[n] = 0;
        if (netset_add(ps, s, tok) != 0)
            return -1;
        p += n;
    }
    return 0;
}

/* ── Small parsers ───────────────────────────────────────────────────────── */
static int name_ok(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > ID_NAME_LEN)
        return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_' || c == '.'))
            return 0;
    }
    return 1;
}

/* A DNS name, lower-cased and without the trailing dot. "" is the root. */
static int canon_name(const char *in, char *out, size_t outsz) {
    size_t n = strlen(in);
    if (n && in[n - 1] == '.')
        n--;
    if (n >= outsz || n > NAME_MAX_LEN - 1)
        return -1;
    for (size_t i = 0; i < n; i++) {
        char c = in[i];
        out[i] = c >= 'A' && c <= 'Z' ? (char) (c + 32) : c;
    }
    out[n] = 0;
    return 0;
}

static void strset_free(strset_t *s) {
    for (int i = 0; i < s->n; i++)
        free(s->v[i]);
    free(s->v);
    free(s->len);
}

static int strset_add(strset_t *s, const char *v) {
    char **g = realloc(s->v, (size_t) (s->n + 1) * sizeof(char *));
    if (!g)
        return -1;
    s->v = g;
    uint16_t *l = realloc(s->len, (size_t) (s->n + 1) * sizeof(uint16_t));
    if (!l)
        return -1;
    s->len = l;
    s->len[s->n] = (uint16_t) strlen(v);
    if (!(s->v[s->n] = strdup(v)))
        return -1;
    s->n++;
    return 0;
}

static int strset_has(const strset_t *s, const char *v) {
    for (int i = 0; i < s->n; i++)
        if (!strcasecmp(s->v[i], v))
            return 1;
    return 0;
}

/* Split a comma-separated value; an empty item is an error. */
typedef int (*item_fn)(parser_t *ps, void *arg, char *item);
static int each_item(parser_t *ps, const char *key, char *val, item_fn fn, void *arg) {
    char *p = val;
    for (;;) {
        char *c = strchr(p, ',');
        if (c)
            *c = 0;
        if (!*p)
            return fail(ps, "empty value in %s=", key);
        if (fn(ps, arg, p) != 0)
            return -1;
        if (!c)
            return 0;
        p = c + 1;
    }
}

static int item_net(parser_t *ps, void *arg, char *item) {
    if (!strncmp(item, "list:", 5))
        return netset_add_list(ps, arg, item + 5);
    return netset_add(ps, arg, item);
}

static int item_word(parser_t *ps, void *arg, char *item) {
    if (!name_ok(item))
        return fail(ps, "bad name '%.60s'", item);
    return strset_add(arg, item) ? fail(ps, "out of memory") : 0;
}

static int item_code(parser_t *ps, void *arg, char *item) {
    if (strcasecmp(item, "unknown") &&
        (strlen(item) != 2 || !strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZ", item[0] & ~0x20) ||
         !strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZ", item[1] & ~0x20)))
        return fail(ps, "'%.20s' is not a two-letter code or unknown", item);
    return strset_add(arg, item) ? fail(ps, "out of memory") : 0;
}

/* An AS number or "unknown" (0), appended to *list. */
static int add_asn(parser_t *ps, uint32_t **list, int *n, const char *item) {
    uint64_t v = 0;
    if (strcasecmp(item, "unknown")) {
        for (const char *p = item; *p; p++) {
            if (*p < '0' || *p > '9' || (v = v * 10 + (uint64_t) (*p - '0')) > 0xFFFFFFFFu)
                return fail(ps, "bad AS number '%.20s'", item);
        }
        if (v == 0)
            return fail(ps, "AS 0 is reserved; write unknown");
    }
    uint32_t *g = realloc(*list, (size_t) (*n + 1) * sizeof(uint32_t));
    if (!g)
        return fail(ps, "out of memory");
    *list = g;
    (*list)[(*n)++] = (uint32_t) v;
    return 0;
}

static int item_asn(parser_t *ps, void *arg, char *item) {
    ident_t *id = arg;
    return add_asn(ps, &id->asns, &id->nasns, item);
}

static int item_upstream(parser_t *ps, void *arg, char *item) {
    ident_t *id = arg;
    return add_asn(ps, &id->ups, &id->nups, item);
}

static const char *const rpki_names[] = {"unknown", "valid", "invalid", "not-found"};

static int item_rpki(parser_t *ps, void *arg, char *item) {
    ident_t *id = arg;
    for (unsigned i = 0; i < sizeof(rpki_names) / sizeof(rpki_names[0]); i++) {
        if (!strcmp(item, rpki_names[i])) {
            id->rpki |= 1u << i;
            return 0;
        }
    }
    return fail(ps, "rpki= is valid, invalid, not-found or unknown, not '%.20s'", item);
}

static const char *const source_names[POL_SRCS] = {"live", "online", "offline", "db"};

const char *policy_source_name(int source) {
    return source >= 0 && source < POL_SRCS ? source_names[source] : "?";
}

int policy_srclist_parse(const char *text, pol_srclist_t *out) {
    unsigned seen = 0;
    out->n = 0;
    const char *p = text;
    for (;;) {
        size_t n = strcspn(p, ",");
        int src = -1;
        for (int i = 0; i < POL_SRCS; i++)
            if (strlen(source_names[i]) == n && !memcmp(p, source_names[i], n))
                src = i;
        if (src < 0 || (seen & (1u << src))) {
            out->n = 0;
            return -1;
        }
        seen |= 1u << src;
        out->src[out->n++] = (uint8_t) src;
        if (!p[n])
            return 0;
        p += n + 1;
    }
}

static int item_zone(parser_t *ps, void *arg, char *item) {
    char name[NAME_MAX_LEN];
    if (canon_name(item, name, sizeof(name)) != 0)
        return fail(ps, "name too long");
    return strset_add(arg, name) ? fail(ps, "out of memory") : 0;
}

static int item_type(parser_t *ps, void *arg, char *item) {
    rule_t *r = arg;
    uint16_t t = str2type(item);
    if (!t)
        return fail(ps, "unknown type '%.20s'", item);
    uint16_t *g = realloc(r->types, (size_t) (r->ntypes + 1) * sizeof(uint16_t));
    if (!g)
        return fail(ps, "out of memory");
    r->types = g;
    r->types[r->ntypes++] = t;
    return 0;
}

static int parse_hash(parser_t *ps, const char *val, uint8_t out[POL_HASH_LEN]) {
    if (strncmp(val, "sha256:", 7) != 0 || strlen(val + 7) != 2 * POL_HASH_LEN)
        return fail(ps, "token= and cert= take sha256:<64 hex digits>");
    for (int i = 0; i < 2 * POL_HASH_LEN; i++) {
        int c = (unsigned char) val[7 + i];
        int d = c >= '0' && c <= '9'   ? c - '0'
                : c >= 'a' && c <= 'f' ? c - 'a' + 10
                : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                       : -1;
        if (d < 0)
            return fail(ps, "token= and cert= take sha256:<64 hex digits>");
        out[i / 2] = (uint8_t) (i % 2 ? out[i / 2] | d : d << 4);
    }
    return 0;
}

/* ── Lines ───────────────────────────────────────────────────────────────── */
/* The next space-separated word of *p, or NULL. */
static char *word(char **p) {
    char *s = *p;
    while (*s == ' ' || *s == '\t')
        s++;
    if (!*s)
        return NULL;
    char *e = s;
    while (*e && *e != ' ' && *e != '\t')
        e++;
    if (*e)
        *e++ = 0;
    *p = e;
    return s;
}

static int parse_policy_line(parser_t *ps, char *rest) {
    policy_t *p = ps->p;
    char *name = word(&rest);
    if (!name || !name_ok(name))
        return fail(ps, "policy needs a name of letters, digits, '-', '_' or '.'");
    for (int i = 0; i < p->npol; i++)
        if (!strcasecmp(p->pol[i].name, name))
            return fail(ps, "policy '%s' is defined twice", name);
    if (p->npol >= POL_MAX_POLICIES)
        return fail(ps, "more than %d policies", POL_MAX_POLICIES);
    pol_t *pol = &p->pol[p->npol];
    memset(pol, 0, sizeof(*pol));
    safe_strcpy(pol->name, name, sizeof(pol->name));
    pol->line = ps->line;
    pol->def = -1;
    pol->first_rule = p->nrules;
    char *w = word(&rest);
    if (w) {
        if (strcmp(w, "mode=log") || word(&rest))
            return fail(ps, "only mode=log may follow a policy name");
        pol->log_only = 1;
    }
    p->npol++;
    return 0;
}

static int parse_identify(parser_t *ps, char *rest) {
    policy_t *p = ps->p;
    if (p->nids >= POL_MAX_IDENTIFY)
        return fail(ps, "more than %d identify lines", POL_MAX_IDENTIFY);
    ident_t *g = grow(p->ids, p->nids, &p->ids_cap, sizeof(ident_t));
    if (!g)
        return fail(ps, "out of memory");
    p->ids = g;
    ident_t *id = &p->ids[p->nids];
    memset(id, 0, sizeof(*id));
    id->line = ps->line;
    id->policy = p->npol - 1;
    id->verified = -1;
    p->nids++; /* owned by p from here, so a failure frees what it holds */
    int conditions = 0;
    char *w;
    while ((w = word(&rest)) != NULL) {
        if (!strcmp(w, "any")) {
            id->any = 1;
            conditions++;
            continue;
        }
        char *val = strchr(w, '=');
        if (!val || !val[1])
            return fail(ps, "unknown condition '%.40s'", w);
        *val++ = 0;
        if (!strcmp(w, "as")) {
            free(id->as);
            if (!(id->as = strdup(val)))
                return fail(ps, "out of memory");
            continue;
        }
        conditions++;
        if (!strcmp(w, "net")) {
            if (!id->net && !(id->net = calloc(1, sizeof(netset_t))))
                return fail(ps, "out of memory");
            if (each_item(ps, "net", val, item_net, id->net) != 0)
                return -1;
        } else if (!strcmp(w, "asn")) {
            id->asn_cond = 1;
            p->uses_geo |= POL_GEO_ASN;
            if (each_item(ps, "asn", val, item_asn, id) != 0)
                return -1;
        } else if (!strcmp(w, "rpki")) {
            p->uses_geo |= POL_GEO_ASN;
            if (each_item(ps, "rpki", val, item_rpki, id) != 0)
                return -1;
        } else if (!strcmp(w, "upstream")) {
            p->uses_geo |= POL_GEO_ASN;
            if (each_item(ps, "upstream", val, item_upstream, id) != 0)
                return -1;
        } else if (!strcmp(w, "country") || !strcmp(w, "continent")) {
            p->uses_geo |= POL_GEO_COUNTRY;
            if (each_item(ps, w, val, item_code, w[3] == 'n' ? &id->country : &id->continent) != 0)
                return -1;
        } else if (!strcmp(w, "user") || !strcmp(w, "device") || !strcmp(w, "role")) {
            p->uses_bindings = 1;
            strset_t *s = w[0] == 'u' ? &id->user : w[0] == 'd' ? &id->device : &id->role;
            if (each_item(ps, w, val, item_word, s) != 0)
                return -1;
        } else if (!strcmp(w, "token") || !strcmp(w, "cert")) {
            int cert = w[0] == 'c';
            if (cert ? id->has_cert : id->has_token)
                return fail(ps, "%s= twice on one line", w);
            if (parse_hash(ps, val, cert ? id->cert : id->token) != 0)
                return -1;
            if (cert)
                id->has_cert = 1;
            else
                id->has_token = 1;
            if (++p->ncred > POL_MAX_CREDENTIALS)
                return fail(ps, "more than %d tokens and certificates", POL_MAX_CREDENTIALS);
        } else if (!strcmp(w, "verified")) {
            if (!strcmp(val, "yes"))
                id->verified = 1;
            else if (!strcmp(val, "no"))
                id->verified = 0;
            else
                return fail(ps, "verified= takes yes or no");
        } else if (!strcmp(w, "zone") || !strcmp(w, "name") || !strcmp(w, "type")) {
            return fail(ps, "%s= describes a question; it belongs in a rule", w);
        } else {
            return fail(ps, "unknown condition '%.40s='", w);
        }
    }
    if (!conditions)
        return fail(ps, "identify needs a condition (or any)");
    if (ps->opts && !ps->opts->have_geo &&
        ((id->asn_cond && !ps->opts->priority) || id->country.n || id->continent.n))
        return fail(ps, "asn=, country= and continent= need a location database");
    if ((id->user.n || id->role.n) && id->verified != 1)
        warn(ps, "line %u: user=/role= without verified=yes: a forged source address matches",
             ps->line);
    pol_t *pol = &p->pol[id->policy];
    pol->nidents++;
    if (id->any && conditions == 1)
        pol->has_any = 1;
    return 0;
}

static int action_of(const char *w) {
    static const struct {
        const char *name;
        pol_action_t a;
    } actions[] = {{"allow", POL_ALLOW},   {"refuse", POL_REFUSE}, {"nxdomain", POL_NXDOMAIN},
                   {"nodata", POL_NODATA}, {"drop", POL_DROP},     {"tcp", POL_TCP},
                   {"filter", POL_FILTER}};
    for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); i++)
        if (!strcmp(w, actions[i].name))
            return (int) actions[i].a;
    return -1;
}

static int parse_rule(parser_t *ps, pol_action_t action, char *rest) {
    policy_t *p = ps->p;
    if (p->nrules >= POL_MAX_RULES)
        return fail(ps, "more than %d rules", POL_MAX_RULES);
    rule_t *g = grow(p->rules, p->nrules, &p->rules_cap, sizeof(rule_t));
    if (!g)
        return fail(ps, "out of memory");
    p->rules = g;
    rule_t *r = &p->rules[p->nrules++];
    memset(r, 0, sizeof(*r));
    r->line = ps->line;
    r->action = action;
    r->ede = -1;
    p->pol[p->npol - 1].nrules++;
    char *w;
    while ((w = word(&rest)) != NULL) {
        char *val = strchr(w, '=');
        if (!val || !val[1])
            return fail(ps, "unknown word '%.40s' in a rule", w);
        *val++ = 0;
        if (!strcmp(w, "zone")) {
            if (each_item(ps, w, val, item_zone, &r->zones) != 0)
                return -1;
        } else if (!strcmp(w, "name")) {
            if (each_item(ps, w, val, item_zone, &r->names) != 0)
                return -1;
        } else if (!strcmp(w, "type")) {
            if (each_item(ps, w, val, item_type, r) != 0)
                return -1;
        } else if (!strcmp(w, "keep") || !strcmp(w, "remove")) {
            if (action != POL_FILTER)
                return fail(ps, "%s= belongs to filter", w);
            int keep = w[0] == 'k';
            if (r->filter && r->filter->keep != keep)
                return fail(ps, "filter takes keep= or remove=, not both");
            if (!r->filter && !(r->filter = calloc(1, sizeof(*r->filter))))
                return fail(ps, "out of memory");
            r->filter->keep = keep;
            if (each_item(ps, keep ? "keep" : "remove", val, item_net, &r->filter->nets) != 0)
                return -1;
        } else if (!strcmp(w, "ttl")) {
            uint64_t v = 0;
            for (const char *c = val; *c; c++)
                if (*c < '0' || *c > '9' || (v = v * 10 + (uint64_t) (*c - '0')) > 0x7FFFFFFF)
                    return fail(ps, "bad ttl '%.20s'", val);
            if (!v)
                return fail(ps, "ttl=0 is not a cap");
            r->ttl_max = (uint32_t) v;
        } else if (!strcmp(w, "reason")) {
            r->ede = !strcmp(val, "blocked")      ? 15
                     : !strcmp(val, "censored")   ? 16
                     : !strcmp(val, "filtered")   ? 17
                     : !strcmp(val, "prohibited") ? 18
                                                  : -1;
            if (r->ede < 0)
                return fail(ps, "reason= is blocked, censored, filtered or prohibited");
        } else if (!strcmp(w, "mode")) {
            if (strcmp(val, "log"))
                return fail(ps, "the only mode is log");
            r->log_only = 1;
        } else if (!strcmp(w, "net") || !strcmp(w, "asn") || !strcmp(w, "rpki") ||
                   !strcmp(w, "upstream") || !strcmp(w, "country") || !strcmp(w, "continent") ||
                   !strcmp(w, "user") || !strcmp(w, "device") || !strcmp(w, "role") ||
                   !strcmp(w, "token") || !strcmp(w, "cert") || !strcmp(w, "verified")) {
            return fail(ps, "%s= describes a client; it belongs in identify", w);
        } else {
            return fail(ps, "unknown condition '%.40s='", w);
        }
    }
    if (action == POL_FILTER && !r->filter)
        return fail(ps, "filter needs keep= or remove=");
    if (action == POL_NXDOMAIN) {
        if (r->ntypes)
            return fail(ps, "a name cannot be missing for one type only: no nxdomain with type=");
        for (int i = 0; ps->opts && i < ps->opts->napexes; i++) {
            char apex[NAME_MAX_LEN];
            if (canon_name(ps->opts->apexes[i], apex, sizeof(apex)) != 0)
                continue;
            if (strset_has(&r->zones, apex) || strset_has(&r->names, apex))
                return fail(ps, "nxdomain on the zone apex '%s'", apex);
        }
    }
    return 0;
}

static int instance_index(const policy_t *p, const char *name) {
    for (int i = 0; i < p->ninst; i++)
        if (!strcmp(p->inst[i], name))
            return i;
    return -1;
}

/* The one word of an instances or only-on line, each name handed to add. */
static int instance_names(parser_t *ps, const char *key, char *rest, uint32_t *mask) {
    char *v = word(&rest);
    if (!v || word(&rest))
        return fail(ps, "%s takes a comma-separated list of names", key);
    char *sp = NULL;
    int n = 0;
    if (v[0] == ',' || v[strlen(v) - 1] == ',' || strstr(v, ",,"))
        return fail(ps, "%s: an empty name", key);
    for (char *name = strtok_r(v, ",", &sp); name; name = strtok_r(NULL, ",", &sp), n++) {
        size_t len = strlen(name);
        if (len > POL_INSTANCE_LEN || strspn(name, "abcdefghijklmnopqrstuvwxyz0123456789-") != len)
            return fail(ps, "%s: names are 1 to %d of a-z, 0-9 and '-'", key, POL_INSTANCE_LEN);
        policy_t *p = ps->p;
        int i = instance_index(p, name);
        if (mask) {
            if (i < 0)
                return fail(ps, "only-on names '%s', which instances does not list", name);
            *mask |= (uint32_t) 1 << i;
        } else {
            if (i >= 0)
                return fail(ps, "instance '%s' is listed twice", name);
            if (p->ninst >= POL_MAX_INSTANCES)
                return fail(ps, "more than %d instances", POL_MAX_INSTANCES);
            safe_strcpy(p->inst[p->ninst++], name, sizeof(p->inst[0]));
        }
    }
    return n ? 0 : fail(ps, "%s takes a comma-separated list of names", key);
}

static int parse_line(parser_t *ps, char *line) {
    char *rest = line;
    char *w = word(&rest);
    if (!w)
        return 0;
    if (!strcmp(w, "policy"))
        return parse_policy_line(ps, rest);
    if (!strcmp(w, "instances")) {
        if (ps->p->npol)
            return fail(ps, "instances belongs before the first policy");
        if (ps->p->ninst)
            return fail(ps, "instances given twice");
        return instance_names(ps, "instances", rest, NULL);
    }
    if (ps->p->npol == 0)
        return fail(ps, "'%.40s' before the first policy line", w);
    if (!strcmp(w, "identify"))
        return parse_identify(ps, rest);
    pol_t *pol = &ps->p->pol[ps->p->npol - 1];
    if (!strcmp(w, "default")) {
        char *v = word(&rest);
        if (pol->def >= 0)
            return fail(ps, "default given twice");
        if (!v || word(&rest) || (strcmp(v, "allow") && strcmp(v, "deny")))
            return fail(ps, "default takes allow or deny");
        pol->def = !strcmp(v, "allow");
        pol->def_line = ps->line;
        return 0;
    }
    if (!strcmp(w, "only-on")) {
        if (pol->only_line)
            return fail(ps, "only-on given twice");
        if (!ps->p->ninst)
            return fail(ps, "only-on needs an instances line before the first policy");
        pol->only_line = ps->line;
        ps->p->only_on = 1;
        return instance_names(ps, "only-on", rest, &pol->only_mask);
    }
    if (!strcmp(w, "asn-source")) {
        char *v = word(&rest);
        if (pol->sources.n)
            return fail(ps, "asn-source given twice");
        if (!v || word(&rest) || policy_srclist_parse(v, &pol->sources) != 0)
            return fail(ps, "asn-source takes a list of live, online, offline and db");
        pol->sources_line = ps->line;
        return 0;
    }
    if (!strcmp(w, "view")) {
        char *v = word(&rest);
        if (pol->view_line)
            return fail(ps, "view given twice");
        if (!v || word(&rest) || !dns_view_name_ok(v))
            return fail(ps, "view takes one name: 1 to %d of a-z, 0-9 and '-'", DNS_VIEW_LEN);
        safe_strcpy(pol->view, v, sizeof(pol->view));
        pol->view_line = ps->line;
        return 0;
    }
    int a = action_of(w);
    if (a < 0)
        return fail(ps, "unknown keyword '%.40s'", w);
    return parse_rule(ps, (pol_action_t) a, rest);
}

/* ── After parsing ───────────────────────────────────────────────────────── */
static size_t hash_slot(const uint8_t *h, int is_cert, int size) {
    uint32_t v;
    memcpy(&v, h, sizeof(v));
    return (v ^ (uint32_t) is_cert) % (uint32_t) size;
}

/* A line whose only condition is net=: several in one policy, alike in
 * everything else, mean one set, and one search. */
static int net_only(const ident_t *id) {
    return id->net && !id->asn_cond && !id->rpki && !id->nups && !id->country.n &&
           !id->continent.n && !id->user.n && !id->device.n && !id->role.n && !id->has_token &&
           !id->has_cert && !id->as;
}

static int rangeset_append(rangeset_t *to, const rangeset_t *from) {
    for (int i = 0; i < from->n; i++) {
        range_t *g = grow(to->r, to->n, &to->cap, sizeof(range_t));
        if (!g)
            return -1;
        to->r = g;
        to->r[to->n++] = from->r[i];
    }
    return 0;
}

/* Fold each net-only line into the one before it where they are alike. */
static int merge_net_lines(parser_t *ps) {
    policy_t *p = ps->p;
    int w = 0;
    for (int i = 0; i < p->nids; i++) {
        ident_t *id = &p->ids[i];
        ident_t *prev = w ? &p->ids[w - 1] : NULL;
        if (prev && prev->policy == id->policy && prev->verified == id->verified &&
            net_only(prev) && net_only(id)) {
            if (rangeset_append(&prev->net->v4, &id->net->v4) ||
                rangeset_append(&prev->net->v6, &id->net->v6))
                return fail(ps, "out of memory");
            netset_free(id->net);
            free(id->net);
            memset(id, 0, sizeof(*id));
            continue;
        }
        if (w != i) {
            p->ids[w] = *id;
            memset(id, 0, sizeof(*id));
        }
        w++;
    }
    p->nids = w;
    return 0;
}

static uint64_t last_bit(char c) {
    return (uint64_t) 1 << ((unsigned char) c & 63);
}

static int build_indexes(parser_t *ps) {
    policy_t *p = ps->p;
    if (merge_net_lines(ps) != 0)
        return -1;
    p->plain = malloc((size_t) (p->nids ? p->nids : 1) * sizeof(int));
    p->table_size = 2 * p->ncred + 1;
    p->table = calloc((size_t) p->table_size, sizeof(slot_t));
    if (!p->plain || !p->table)
        return fail(ps, "out of memory");
    for (int i = 0; i < p->nids; i++) {
        ident_t *id = &p->ids[i];
        if (id->net) {
            rangeset_finish(&id->net->v4);
            rangeset_finish(&id->net->v6);
        }
        if (!id->has_token && !id->has_cert) {
            p->plain[p->nplain++] = i;
            continue;
        }
        /* a line with both is found by its token */
        int is_cert = !id->has_token;
        const uint8_t *h = is_cert ? id->cert : id->token;
        size_t s = hash_slot(h, is_cert, p->table_size);
        int dup = 0;
        while (p->table[s].ident1) {
            const ident_t *o = &p->ids[p->table[s].ident1 - 1];
            if (p->table[s].is_cert == is_cert &&
                !memcmp(is_cert ? o->cert : o->token, h, POL_HASH_LEN) && !dup) {
                warn(ps, "line %u: %s already listed on line %u", id->line,
                     is_cert ? "certificate" : "token", o->line);
                dup = 1;
            }
            s = (s + 1) % (size_t) p->table_size;
        }
        p->table[s].ident1 = i + 1;
        p->table[s].is_cert = is_cert;
    }
    for (int i = 0; i < p->nrules; i++) {
        rule_t *r = &p->rules[i];
        r->last_mask = !r->zones.n && !r->names.n ? ~(uint64_t) 0 : 0;
        for (int set = 0; set < 2; set++) {
            const strset_t *names = set ? &r->names : &r->zones;
            for (int k = 0; k < names->n; k++)
                r->last_mask |=
                    names->len[k] ? last_bit(names->v[k][names->len[k] - 1]) : ~(uint64_t) 0;
        }
        if (r->filter) {
            rangeset_finish(&r->filter->nets.v4);
            rangeset_finish(&r->filter->nets.v6);
        }
    }
    return 0;
}

static unsigned list_mask(const pol_srclist_t *l) {
    unsigned m = 0;
    for (int i = 0; i < l->n; i++)
        m |= 1u << l->src[i];
    return m;
}

/* A view that no served zone has: its clients get the public answers. */
static void check_views(parser_t *ps) {
    const policy_t *p = ps->p;
    for (int i = 0; i < p->npol && ps->opts && ps->opts->napexes; i++) {
        char want[DNS_VIEW_LEN + sizeof(DNS_VIEW_LABEL)];
        if (!p->pol[i].view_line)
            continue;
        snprintf(want, sizeof(want), "%s" DNS_VIEW_LABEL, p->pol[i].view);
        int k = 0;
        while (k < ps->opts->napexes && strncasecmp(ps->opts->apexes[k], want, strlen(want)) != 0)
            k++;
        if (k == ps->opts->napexes)
            warn(ps, "line %u: no zone has a view %s", p->pol[i].view_line, p->pol[i].view);
    }
    int said = -1;
    for (int i = 0; i < p->nids; i++) {
        const ident_t *id = &p->ids[i];
        const pol_t *pol = &p->pol[id->policy];
        if (!pol->view_line || pol->log_only || id->policy == said || id->any ||
            id->verified == 1 || id->has_token || id->has_cert || id->user.n || id->role.n)
            continue; /* nothing to forge, or warned about already */
        warn(ps, "line %u: view without verified=yes: a forged source address matches", id->line);
        said = id->policy;
    }
}

/* What the conditions ask of the sources. It needs the whole policy: its
 * asn-source line may follow the identify lines. */
static void check_sources(parser_t *ps) {
    policy_t *p = ps->p;
    const pol_srclist_t *priority = ps->opts ? ps->opts->priority : NULL;
    if (!priority)
        return;
    for (int i = 0; i < p->npol && !ps->failed; i++) {
        const pol_t *pol = &p->pol[i];
        for (int k = 0; k < pol->sources.n; k++) {
            ps->line = pol->sources_line;
            if (!(list_mask(priority) & (1u << pol->sources.src[k])))
                fail(ps, "asn-source %s is not in config:policy_asn_priority",
                     source_names[pol->sources.src[k]]);
        }
    }
    for (int i = 0; i < p->nids && !ps->failed; i++) {
        const ident_t *id = &p->ids[i];
        if (!id->asn_cond && !id->rpki && !id->nups)
            continue;
        const pol_t *pol = &p->pol[id->policy];
        /* with no database set at all, as when a text is only being checked,
         * the supplied one is assumed */
        unsigned set = ps->opts->sources    ? ps->opts->sources
                       : ps->opts->have_geo ? 1u << POL_SRC_DB
                                            : 0;
        unsigned have = list_mask(pol->sources.n ? &pol->sources : priority) & set;
        ps->line = id->line;
        if (!have)
            fail(ps, "asn=, country= and continent= need a location database");
        else if ((id->rpki || id->nups) && !(have & POL_SRC_BGP))
            fail(ps, "rpki= and upstream= need a BGP database (live, online or offline)");
    }
}

/* 1 if a rule or default of the policy keeps something from its clients. */
static int withholds(const policy_t *p, const pol_t *pol) {
    if (pol->def == 0)
        return 1;
    for (int k = 0; k < pol->nrules; k++) {
        const rule_t *r = &p->rules[pol->first_rule + k];
        if (r->action != POL_ALLOW && r->action != POL_TCP && !r->log_only)
            return 1;
    }
    return 0;
}

static int rule_mentions(const rule_t *r, const char *name) {
    size_t nl = strlen(name);
    for (int i = 0; i < r->zones.n; i++) {
        size_t zl = strlen(r->zones.v[i]);
        if (zl == 0 || (zl == nl && !strcmp(r->zones.v[i], name)) ||
            (nl > zl && name[nl - zl - 1] == '.' && !strcmp(name + nl - zl, r->zones.v[i])))
            return 1;
    }
    return strset_has(&r->names, name) || (!r->zones.n && !r->names.n);
}

/* Warnings that need the whole set: unreachable parts, and restrictions of the
 * closing "identify any" policy that an earlier policy does not carry. */
static void check_reach(parser_t *ps) {
    policy_t *p = ps->p;
    int closing = -1;
    for (int i = 0; i < p->npol; i++) {
        const pol_t *pol = &p->pol[i];
        if (closing >= 0)
            warn(ps, "line %u: policy '%s' can never match: '%s' before it identifies any",
                 pol->line, pol->name, p->pol[closing].name);
        else if (pol->has_any)
            closing = i;
        for (int k = 0; k + 1 < pol->nrules; k++) {
            const rule_t *r = &p->rules[pol->first_rule + k];
            if (!r->zones.n && !r->names.n && !r->ntypes && !r->log_only && !pol->log_only) {
                warn(ps, "line %u: rules after this one in '%s' can never match", r->line,
                     pol->name);
                break;
            }
        }
    }
    for (int i = 0; i < p->npol; i++) {
        const pol_t *pol = &p->pol[i];
        if (pol->sources.n == 1 && !pol->log_only && withholds(p, pol))
            warn(ps,
                 "line %u: '%s' keeps something from clients found by one source: they get "
                 "past it when %s is unavailable",
                 pol->sources_line, pol->name, source_names[pol->sources.src[0]]);
    }
    if (closing < 0)
        return;
    const pol_t *last = &p->pol[closing];
    for (int k = 0; k < last->nrules; k++) {
        const rule_t *r = &p->rules[last->first_rule + k];
        if (r->action != POL_REFUSE && r->action != POL_NXDOMAIN)
            continue;
        for (int set = 0; set < 2; set++) {
            const strset_t *names = set ? &r->names : &r->zones;
            for (int n = 0; n < names->n; n++) {
                for (int i = 0; i < closing; i++) {
                    const pol_t *pol = &p->pol[i];
                    int found = pol->def == 0;
                    for (int j = 0; j < pol->nrules && !found; j++)
                        found = rule_mentions(&p->rules[pol->first_rule + j], names->v[n]);
                    if (!found)
                        warn(ps,
                             "policy '%s' does not mention '%s', which '%s' refuses: its "
                             "clients are not restricted",
                             pol->name, names->v[n], last->name);
                }
            }
        }
    }
}

void policy_free(policy_t *p) {
    if (!p)
        return;
    for (int i = 0; i < p->nids; i++) {
        ident_t *id = &p->ids[i];
        if (id->net) {
            netset_free(id->net);
            free(id->net);
        }
        free(id->asns);
        free(id->ups);
        strset_free(&id->country);
        strset_free(&id->continent);
        strset_free(&id->user);
        strset_free(&id->device);
        strset_free(&id->role);
        free(id->as);
    }
    for (int i = 0; i < p->nrules; i++) {
        rule_t *r = &p->rules[i];
        strset_free(&r->zones);
        strset_free(&r->names);
        free(r->types);
        if (r->filter) {
            netset_free(&r->filter->nets);
            free(r->filter);
        }
    }
    free(p->ids);
    free(p->rules);
    free(p->pol);
    free(p->plain);
    free(p->table);
    free(p->skipped);
    free(p);
}

static int compile_text(const char *text, const pol_opts_t *opts, policy_t **out, char *err,
                        size_t errlen) {
    *out = NULL;
    if (err && errlen)
        err[0] = 0;
    if (opts && opts->warnings && opts->warnlen)
        opts->warnings[0] = 0;
    parser_t ps = {.opts = opts, .err = err, .errlen = errlen};
    ps.p = calloc(1, sizeof(policy_t));
    if (!ps.p || !(ps.p->pol = calloc(POL_MAX_POLICIES, sizeof(pol_t)))) {
        policy_free(ps.p);
        ps.p = NULL;
        fail(&ps, "out of memory");
        return -1;
    }
    const char *s = text;
    while (*s && !ps.failed) {
        size_t n = strcspn(s, "\n");
        ps.line++;
        char *line = malloc(n + 1);
        if (!line) {
            fail(&ps, "out of memory");
            break;
        }
        memcpy(line, s, n);
        line[n] = 0;
        for (size_t i = 0; i < n; i++) {
            if (line[i] == '#' && (i == 0 || line[i - 1] == ' ' || line[i - 1] == '\t')) {
                line[i] = 0;
                break;
            }
            if (line[i] == '\r')
                line[i] = ' ';
        }
        parse_line(&ps, line);
        free(line);
        s += n;
        if (*s == '\n')
            s++;
    }
    for (int i = 0; i < ps.p->npol && !ps.failed; i++) {
        if (!ps.p->pol[i].nidents) {
            ps.line = ps.p->pol[i].line;
            fail(&ps, "policy '%s' has no identify line (write 'identify any' if that is meant)",
                 ps.p->pol[i].name);
        }
    }
    if (!ps.failed)
        check_sources(&ps);
    if (!ps.failed)
        build_indexes(&ps);
    if (ps.failed) {
        policy_free(ps.p);
        return -1;
    }
    check_reach(&ps);
    check_views(&ps);
    *out = ps.p;
    return 0;
}

/* Turn the lines [from, to) into blanks, so that the rest keeps its numbers. */
static void blank_lines(char *text, uint32_t from, uint32_t to) {
    uint32_t line = 1;
    for (char *s = text; *s && line < to; s++) {
        if (*s == '\n')
            line++;
        else if (line >= from)
            *s = ' ';
    }
}

/* With only-on, the text is read twice: once whole, for its syntax and to see
 * which policies are for this instance, then without the others, so that they
 * play no part in any further check, warning or decision. */
int policy_compile(const char *text, const pol_opts_t *opts, policy_t **out, char *err,
                   size_t errlen) {
    if (!strstr(text, "only-on"))
        return compile_text(text, opts, out, err, errlen);
    *out = NULL;
    pol_opts_t syntax = {.have_geo = 1};
    if (opts) {
        syntax.list = opts->list;
        syntax.ctx = opts->ctx;
    }
    policy_t *all = NULL;
    if (compile_text(text, &syntax, &all, err, errlen) != 0)
        return -1;
    int here = opts && opts->instance ? instance_index(all, opts->instance) : -1;
    char *mine = strdup(text);
    char (*skipped)[ID_NAME_LEN + 1] = calloc((size_t) all->npol + 1, sizeof(*skipped));
    int nskipped = 0;
    int rc = -1;
    if (!mine || !skipped) {
        if (err && errlen)
            safe_strcpy(err, "out of memory", errlen);
        goto out;
    }
    for (int i = 0; i < all->npol; i++) {
        const pol_t *pol = &all->pol[i];
        if (!pol->only_line || (here >= 0 && (pol->only_mask & ((uint32_t) 1 << here))))
            continue;
        blank_lines(mine, pol->line, i + 1 < all->npol ? all->pol[i + 1].line : UINT32_MAX);
        safe_strcpy(skipped[nskipped++], pol->name, sizeof(skipped[0]));
    }
    rc = compile_text(mine, opts, out, err, errlen);
    if (rc == 0) {
        (*out)->only_on = all->only_on;
        (*out)->skipped = skipped;
        (*out)->nskipped = nskipped;
        skipped = NULL;
    }
out:
    free(mine);
    free(skipped);
    policy_free(all);
    return rc;
}

int policy_instance_count(const policy_t *p) {
    return p->ninst;
}

const char *policy_instance_name(const policy_t *p, int index) {
    return index >= 0 && index < p->ninst ? p->inst[index] : NULL;
}

int policy_instance_listed(const policy_t *p, const char *name) {
    return name && instance_index(p, name) >= 0;
}

int policy_uses_only_on(const policy_t *p) {
    return p->only_on;
}

int policy_skipped_count(const policy_t *p) {
    return p->nskipped;
}

const char *policy_skipped_name(const policy_t *p, int index) {
    return index >= 0 && index < p->nskipped ? p->skipped[index] : NULL;
}

/* ── Evaluation ──────────────────────────────────────────────────────────── */
static int code_matches(const strset_t *s, const char *code) {
    return !s->n || strset_has(s, code[0] ? code : "unknown");
}

static int asn_listed(const uint32_t *list, int n, uint32_t asn) {
    for (int i = 0; i < n; i++)
        if (list[i] == asn)
            return 1;
    return 0;
}

/* asn=, rpki= and upstream=. With both of the first two, one origin must
 * satisfy both. */
static int route_matches(const policy_t *p, const ident_t *id, const pol_client_t *c) {
    pol_route_t r;
    memset(&r, 0, sizeof(r));
    r.source = -1;
    if (c->route) {
        const pol_srclist_t *list = &p->pol[id->policy].sources;
        c->route(c->route_ctx, list->n ? list : NULL, &r);
    } else if (c->geo && c->geo->asn) {
        r.norigins = 1;
        r.origin[0].asn = c->geo->asn;
    }
    if (id->asn_cond || id->rpki) {
        int hit = 0;
        /* no origin at all reads as one: AS unknown, RPKI unknown */
        for (int i = 0; i < (r.norigins ? r.norigins : 1) && !hit; i++) {
            uint32_t asn = r.norigins ? r.origin[i].asn : 0;
            pol_rpki_t state = r.norigins ? r.origin[i].rpki : POL_RPKI_UNKNOWN;
            hit = (!id->asn_cond || asn_listed(id->asns, id->nasns, asn)) &&
                  (!id->rpki || (id->rpki & (1u << state)));
        }
        if (!hit)
            return 0;
    }
    if (id->nups) {
        if (!r.nupstreams)
            return asn_listed(id->ups, id->nups, 0);
        for (int i = 0; i < r.nupstreams; i++)
            if (asn_listed(id->ups, id->nups, r.upstream[i]))
                return 1;
        return 0;
    }
    return 1;
}

static int ident_matches(const policy_t *p, const ident_t *id, const pol_client_t *c) {
    if (id->verified >= 0 && id->verified != (c->verified != 0))
        return 0;
    if (id->net) {
        const uint8_t *a =
            c->addr.family == AF_INET ? (const uint8_t *) &c->addr.u.v4 : c->addr.u.v6.s6_addr;
        if (!netset_has(id->net, c->addr.family, a))
            return 0;
    }
    if (!code_matches(&id->country, c->geo ? c->geo->country : "") ||
        !code_matches(&id->continent, c->geo ? c->geo->continent : ""))
        return 0;
    const pol_binding_t *b = c->binding;
    if (id->user.n && !(b && b->user[0] && strset_has(&id->user, b->user)))
        return 0;
    if (id->device.n && !(b && b->device[0] && strset_has(&id->device, b->device)))
        return 0;
    if (id->role.n && !(b && b->role[0] && strset_has(&id->role, b->role)))
        return 0;
    if (id->has_token && !(c->token && !memcmp(c->token, id->token, POL_HASH_LEN)))
        return 0;
    if (id->has_cert && !(c->cert && !memcmp(c->cert, id->cert, POL_HASH_LEN)))
        return 0;
    /* last, so that sources are asked only for a line that otherwise matches */
    if (id->asn_cond || id->rpki || id->nups)
        return route_matches(p, id, c);
    return 1;
}

/* The earliest matching credential line for hash h, or `best`. */
static int by_credential(const policy_t *p, const pol_client_t *c, const uint8_t *h, int is_cert,
                         int best) {
    if (!h)
        return best;
    size_t s = hash_slot(h, is_cert, p->table_size);
    while (p->table[s].ident1) {
        int i = p->table[s].ident1 - 1;
        if (p->table[s].is_cert == is_cert && (best < 0 || i < best) &&
            ident_matches(p, &p->ids[i], c))
            best = i;
        s = (s + 1) % (size_t) p->table_size;
    }
    return best;
}

void policy_identify(const policy_t *p, const pol_client_t *c, pol_identity_t *out) {
    out->policy = -1;
    out->line = 0;
    out->as = NULL;
    /* identify lines are in policy order, so the lowest index wins */
    int best = by_credential(p, c, c->token, 0, -1);
    best = by_credential(p, c, c->cert, 1, best);
    for (int k = 0; k < p->nplain; k++) {
        int i = p->plain[k];
        if (best >= 0 && i > best)
            break;
        if (ident_matches(p, &p->ids[i], c)) {
            best = i;
            break;
        }
    }
    if (best >= 0) {
        out->policy = p->ids[best].policy;
        out->line = p->ids[best].line;
        out->as = p->ids[best].as;
    }
}

static int rule_matches(const rule_t *r, const char *name, size_t nl, uint16_t qtype) {
    if (r->ntypes) {
        int hit = 0;
        for (int i = 0; i < r->ntypes && !hit; i++)
            hit = r->types[i] == qtype;
        if (!hit)
            return 0;
    }
    if (!r->zones.n && !r->names.n)
        return 1;
    for (int i = 0; i < r->names.n; i++)
        if (r->names.len[i] == nl && !memcmp(r->names.v[i], name, nl))
            return 1;
    for (int i = 0; i < r->zones.n; i++) {
        const char *z = r->zones.v[i];
        size_t zl = r->zones.len[i];
        if (zl == 0)
            return 1;
        if (zl > nl || (zl < nl && name[nl - zl - 1] != '.'))
            continue;
        if (!memcmp(name + nl - zl, z, zl))
            return 1;
    }
    return 0;
}

void policy_decide(const policy_t *p, const pol_identity_t *id, const char *qname, uint16_t qtype,
                   pol_verdict_t *out) {
    memset(out, 0, sizeof(*out));
    out->action = POL_UNDECIDED;
    out->ede = -1;
    if (id->policy < 0)
        return;
    const pol_t *pol = &p->pol[id->policy];
    out->policy = pol->name;
    out->as = id->as;
    out->view = pol->view_line && !pol->log_only ? pol->view : NULL;
    char name[NAME_MAX_LEN];
    if (canon_name(qname, name, sizeof(name)) != 0) {
        out->action = POL_REFUSE; /* not a name any rule could be checked against */
        return;
    }
    size_t nl = strlen(name);
    /* the root name "" ends in no octet: only rules for everything or "." */
    uint64_t want = nl ? last_bit(name[nl - 1]) : ~(uint64_t) 0;
    for (int k = 0; k < pol->nrules; k++) {
        const rule_t *r = &p->rules[pol->first_rule + k];
        if (!(r->last_mask & want) || !rule_matches(r, name, nl, qtype))
            continue;
        if (r->log_only || pol->log_only) {
            if (!out->log_line) {
                out->log_line = r->line;
                out->log_action = r->action;
            }
            continue;
        }
        out->action = r->action;
        out->ede = r->ede;
        out->ttl_max = r->ttl_max;
        out->filter = r->filter;
        out->line = r->line;
        return;
    }
    if (pol->def >= 0) {
        if (pol->log_only) {
            if (!out->log_line && !pol->def) {
                out->log_line = pol->def_line;
                out->log_action = POL_REFUSE;
            }
            return;
        }
        out->action = pol->def ? POL_ALLOW : POL_REFUSE;
        out->line = pol->def_line;
    }
}

void policy_eval(const policy_t *p, const pol_client_t *c, const char *qname, uint16_t qtype,
                 pol_verdict_t *out) {
    pol_identity_t id;
    policy_identify(p, c, &id);
    policy_decide(p, &id, qname, qtype, out);
}

int policy_filter_keeps(const pol_filter_t *f, int family, const uint8_t *addr) {
    if (!f)
        return 1;
    if (family != AF_INET && family != AF_INET6)
        return 0;
    return netset_has(&f->nets, family, addr) == f->keep;
}

int policy_uses_geo(const policy_t *p) {
    return p->uses_geo;
}

int policy_uses_bindings(const policy_t *p) {
    return p->uses_bindings;
}

int policy_has_token(const policy_t *p, const uint8_t hash[POL_HASH_LEN]) {
    size_t s = hash_slot(hash, 0, p->table_size);
    while (p->table[s].ident1) {
        if (!p->table[s].is_cert &&
            !memcmp(p->ids[p->table[s].ident1 - 1].token, hash, POL_HASH_LEN))
            return 1;
        s = (s + 1) % (size_t) p->table_size;
    }
    return 0;
}

int policy_gives_view(const policy_t *p, const char *view) {
    for (int i = 0; i < p->npol; i++)
        if (p->pol[i].view_line && !p->pol[i].log_only && !strcmp(p->pol[i].view, view))
            return 1;
    return 0;
}

int policy_allows_something(const policy_t *p) {
    for (int i = 0; i < p->npol; i++)
        if (p->pol[i].def == 1)
            return 1;
    for (int i = 0; i < p->nrules; i++)
        if (p->rules[i].action == POL_ALLOW || p->rules[i].action == POL_FILTER)
            return 1;
    return 0;
}

const char *policy_trusts_asn(const policy_t *p, int index, const pol_srclist_t *priority) {
    if (index < 0 || index >= p->npol || p->pol[index].log_only)
        return NULL;
    const pol_t *pol = &p->pol[index];
    if (!(list_mask(pol->sources.n ? &pol->sources : priority) & POL_SRC_BGP))
        return NULL;
    int allows = pol->def == 1;
    for (int k = 0; k < pol->nrules; k++) {
        const rule_t *r = &p->rules[pol->first_rule + k];
        allows |= !r->log_only && (r->action == POL_ALLOW || r->action == POL_FILTER);
    }
    for (int i = 0; allows && i < p->nids; i++) {
        const ident_t *id = &p->ids[i];
        if (id->policy == index && id->asn_cond && id->rpki != (1u << POL_RPKI_VALID))
            return pol->name;
    }
    return NULL;
}

uint32_t policy_max_line(const policy_t *p) {
    uint32_t max = 0;
    for (int i = 0; i < p->nrules; i++)
        if (p->rules[i].line > max)
            max = p->rules[i].line;
    for (int i = 0; i < p->npol; i++)
        if (p->pol[i].def_line > max)
            max = p->pol[i].def_line;
    return max;
}

int policy_count(const policy_t *p) {
    return p->npol;
}

const char *policy_name(const policy_t *p, int index) {
    return index >= 0 && index < p->npol ? p->pol[index].name : NULL;
}

const char *policy_action_name(pol_action_t a) {
    static const char *const names[] = {"undecided", "allow", "refuse", "nxdomain",
                                        "nodata",    "drop",  "tcp",    "filter"};
    return (unsigned) a < sizeof(names) / sizeof(names[0]) ? names[a] : "?";
}
