/* tools/policy-test — check a response policy, ask it what a client would get,
 * and manage the versions in Valkey (CLAUDE-policy.md Add 2). It links the
 * engine the daemons use. Valkey: DNS_VALKEY_HOST, _PORT, _PASSWORD. */
#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dns_wire.h"
#include "policy.h"
#include "policy_store.h"
#include "policy_geo.h"

#define WARN_MAX 16384

static void usage(void) {
    fprintf(stderr,
            "usage: policy-test check FILE|-\n"
            "       policy-test put FILE|-            store a version, not active\n"
            "       policy-test activate VERSION\n"
            "       policy-test versions\n"
            "       policy-test show VERSION|active\n"
            "       policy-test settings             whether policy is on, and the defaults\n"
            "       policy-test status [--wait SECONDS]\n"
            "                   do the running daemons enforce the active version?\n"
            "       policy-test token                 a new token and its identify hash\n"
            "       policy-test eval [-f FILE|--version N] [--client IP] [--verified]\n"
            "                   [--token T] [--user U] [--device D] [--role R]\n"
            "                   [--asn N] [--country CC] [--continent CC] NAME TYPE\n"
            "       --zone APEX (repeatable) names served zones without Valkey\n"
            "                        [--country-db FILE] [--asn-db FILE]\n"
            "                        [--bgp-dir DIR] [--asn-priority LIST]\n"
            "                        [--upstream N[,N]] [--rpki valid|invalid|not-found]\n"
            "       With Valkey, eval reads the daemons' database settings; the\n"
            "       options above replace them.\n");
    exit(2);
}

static char *read_file(const char *path) {
    FILE *f = strcmp(path, "-") ? fopen(path, "r") : stdin;
    if (!f) {
        perror(path);
        exit(1);
    }
    char *buf = malloc(POL_MAX_BUNDLE + 2);
    if (!buf)
        exit(1);
    size_t n = fread(buf, 1, POL_MAX_BUNDLE + 1, f);
    if (f != stdin)
        fclose(f);
    if (n > POL_MAX_BUNDLE || memchr(buf, 0, n)) {
        fprintf(stderr, "%s: too large or not text\n", path);
        exit(1);
    }
    buf[n] = 0;
    return buf;
}

/* What --asn, --rpki and --upstream say instead of the databases. */
typedef struct {
    pol_geo_client_t sources;
    int have_asn, have_rpki, have_upstream;
    uint32_t asn;
    pol_rpki_t rpki;
    int nupstreams;
    uint32_t upstream[POL_MAX_UPSTREAMS];
} given_t;

static void given_route(void *ctx, const pol_srclist_t *list, pol_route_t *out) {
    given_t *g = ctx;
    pol_geo_route(&g->sources, list, out);
    if (g->have_asn) {
        out->norigins = g->asn != 0;
        out->origin[0].asn = g->asn;
        out->origin[0].rpki = POL_RPKI_UNKNOWN;
    }
    if (g->have_rpki) {
        if (!out->norigins) {
            out->norigins = 1;
            out->origin[0].asn = 0;
        }
        for (int i = 0; i < out->norigins; i++)
            out->origin[i].rpki = g->rpki;
    }
    if (g->have_upstream) {
        out->nupstreams = g->nupstreams;
        memcpy(out->upstream, g->upstream, sizeof(g->upstream));
    }
}

/* "64500,64501" */
static int parse_upstreams(const char *v, given_t *g) {
    g->nupstreams = 0;
    while (g->nupstreams < POL_MAX_UPSTREAMS) {
        char *end = NULL;
        unsigned long n = strtoul(v, &end, 10);
        if (end == v || !n || n > 0xFFFFFFFFul)
            return -1;
        g->upstream[g->nupstreams++] = (uint32_t) n;
        if (!*end)
            return 0;
        if (*end != ',')
            return -1;
        v = end + 1;
    }
    return -1;
}

static const char *const rpki_word[] = {"unknown", "valid", "invalid", "not-found"};

static void print_prefix(const client_addr_t *a, int bits) {
    uint8_t net[16];
    int len = a->family == AF_INET ? 4 : 16;
    memcpy(net, a->family == AF_INET ? (const void *) &a->u.v4 : (const void *) &a->u.v6,
           (size_t) len);
    for (int bit = bits; bit < len * 8; bit++)
        net[bit / 8] &= (uint8_t) ~(0x80 >> (bit % 8));
    char ip[INET6_ADDRSTRLEN];
    if (inet_ntop(a->family, net, ip, sizeof(ip)))
        printf(" prefix=%s/%d", ip, bits);
}

/* One line per source that was asked. */
static void print_route(const client_addr_t *a, const pol_route_t *r) {
    int expired = 0;
    long age = pol_geo_source_age(r->source, &expired);
    printf("route: source=%s age=%ldh%s", policy_source_name(r->source), age / 3600,
           expired ? " expired" : "");
    if (r->bits)
        print_prefix(a, r->bits);
    printf(" origins=%s", r->norigins ? "" : "unknown");
    for (int i = 0; i < r->norigins; i++)
        printf("%sAS%u(rpki %s)", i ? "," : "", r->origin[i].asn, rpki_word[r->origin[i].rpki]);
    printf(" upstreams=%s", r->nupstreams ? "" : "none");
    for (int i = 0; i < r->nupstreams; i++)
        printf("%sAS%u", i ? "," : "", r->upstream[i]);
    printf("\n");
}

static int hash_token(const char *token, uint8_t out[32]) {
    unsigned int n = 0;
    return EVP_Digest(token, strlen(token), out, &n, EVP_sha256(), NULL) && n == 32;
}

static int new_token(void) {
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    uint8_t raw[24]; /* 192 bits, 32 characters */
    uint8_t hash[32];
    char token[33];
    if (RAND_bytes(raw, sizeof(raw)) != 1)
        return 1;
    for (int i = 0; i < 8; i++) {
        uint32_t v = (uint32_t) raw[3 * i] << 16 | (uint32_t) raw[3 * i + 1] << 8 | raw[3 * i + 2];
        for (int k = 0; k < 4; k++)
            token[4 * i + k] = b64[(v >> (18 - 6 * k)) & 63];
    }
    token[32] = 0;
    if (!hash_token(token, hash))
        return 1;
    printf("token %s\nhash sha256:", token);
    for (int i = 0; i < 32; i++)
        printf("%02x", hash[i]);
    printf("\n");
    return 0;
}

/* 1 and out, 0 no such key, -1 error. */
/* Which policy and action this client gets, printed; summary, if given, is
 * what two instances are compared by. */
static void answer(const policy_t *p, const pol_client_t *cl, const char *name, uint16_t qtype,
                   char *summary, size_t cap) {
    pol_identity_t id;
    pol_verdict_t v;
    policy_identify(p, cl, &id);
    policy_decide(p, &id, name, qtype, &v);
    if (!v.policy)
        printf("no policy identifies this client: config:policy_default applies\n");
    else
        printf("policy %s (identify on line %u%s%s)\n", v.policy, id.line, v.as ? ", as " : "",
               v.as ? v.as : "");
    if (v.log_line)
        printf("logged: %s on line %u\n", policy_action_name(v.log_action), v.log_line);
    if (v.policy && v.action == POL_UNDECIDED)
        printf("no rule or default matches: config:policy_default applies\n");
    else if (v.policy)
        printf("%s (line %u)\n", policy_action_name(v.action), v.line);
    if (v.view)
        printf("view %s\n", v.view);
    if (v.ttl_max)
        printf("ttl capped at %u\n", v.ttl_max);
    if (summary)
        snprintf(summary, cap, "%s/%s/%u/%u/%s", v.policy ? v.policy : "-",
                 policy_action_name(v.action), v.line, v.ttl_max, v.view ? v.view : "-");
}

static int kv(const pol_store_t *st, const char *key, char *out, size_t n) {
    static vkc_reply_t r;
    out[0] = 0;
    if (vkc_call_to(st->c, st->host, st->port, st->pass, 1, &r, 2, "GET", key) != 0 || r.type == 1)
        return -1;
    if (r.type == 4)
        return 0;
    safe_strcpy(out, r.str, n);
    return 1;
}

static const char *const enforcers[] = {"dnsd", "resolverd"};
#define ENFORCERS 2

static int settings(const pol_store_t *st) {
    char v[64];
    if (kv(st, "config:policy_enabled", v, sizeof(v)) < 0)
        return -1;
    printf("enabled %d\n", !strcmp(v, "1"));
    for (int i = 0; i < ENFORCERS; i++) {
        char key[64];
        snprintf(key, sizeof(key), "config:%s_policy_default", enforcers[i]);
        if (kv(st, key, v, sizeof(v)) < 0 ||
            (!v[0] && kv(st, "config:policy_default", v, sizeof(v)) < 0))
            return -1;
        printf("default %s %s\n", enforcers[i], v[0] ? v : "allow");
    }
    if (kv(st, "config:policy_instance", v, sizeof(v)) < 0)
        return -1;
    printf("instance %s\n", v[0] ? v : "-");
    return 0;
}

/* The value of name in "a=1;b=2", "" if absent. */
static const char *field(const char *state, const char *name, char out[32]) {
    size_t n = strlen(name);
    out[0] = 0;
    for (const char *p = state; p && *p; p = strchr(p, ';') ? strchr(p, ';') + 1 : NULL) {
        if (!strncmp(p, name, n) && p[n] == '=') {
            size_t len = strcspn(p + n + 1, ";");
            snprintf(out, 32, "%.*s", (int) (len < 31 ? len : 31), p + n + 1);
            break;
        }
    }
    return out;
}

/* What keeps the active version from being enforced, one line each in out.
 * The number of problems, or -1 if Valkey cannot be asked. */
static int problems(const pol_store_t *st, char *out, size_t cap) {
    size_t n = 0;
    int count = 0;
    int seen = 0;
    out[0] = 0;
    long active = pol_store_active(st);
    if (active < 0)
        return -1;
#define PROBLEM(...)                                                                               \
    do {                                                                                           \
        count++;                                                                                   \
        n += (size_t) snprintf(out + n, cap - n, __VA_ARGS__);                                     \
        if (n >= cap)                                                                              \
            return count;                                                                          \
    } while (0)
    if (!active)
        PROBLEM("no version is active\n");
    for (int i = 0; i < ENFORCERS; i++) {
        const char *d = enforcers[i];
        char key[64], state[256], v[32], refused[32];
        snprintf(key, sizeof(key), "stats:policy:%s", d);
        int got = kv(st, key, state, sizeof(state));
        if (got < 0)
            return -1;
        if (!got)
            continue;
        seen++;
        if (strcmp(field(state, "enabled", v), "1") != 0) {
            PROBLEM("%s does not enforce policy: config:policy_enabled is not 1\n", d);
            continue;
        }
        if (strtol(field(state, "version", v), NULL, 10) != active) {
            int no = strtol(field(state, "refused", refused), NULL, 10) == active;
            PROBLEM("%s enforces version %s, not %ld%s\n", d, v, active,
                    no ? ": it refused to load it, see its log" : "");
            continue;
        }
        if (strcmp(field(state, "known", v), "0") == 0)
            PROBLEM("%s: config:policy_instance is unset or not in instances, so no only-on "
                    "names this instance\n",
                    d);
        if (strcmp(field(state, "missing", v), "none") != 0)
            PROBLEM("%s has no open location database (%s): those conditions match nothing\n", d,
                    v);
    }
    if (!seen)
        PROBLEM("neither dnsd nor resolverd reports there: not running, or an older build\n");
#undef PROBLEM
    return count;
}

static int status(const pol_store_t *st, long wait_secs) {
    static char text[2048];
    int n;
    for (long left = wait_secs * 4;; left--) {
        n = problems(st, text, sizeof(text));
        if (n <= 0 || left <= 0)
            break;
        usleep(250000);
    }
    if (n < 0)
        return -1;
    fputs(n ? text : "OK: the running daemons enforce the active version\n", stdout);
    return n;
}

int main(int argc, char **argv) {
    if (argc < 2)
        usage();
    const char *cmd = argv[1];
    if (!strcmp(cmd, "token"))
        return new_token();

    static pol_served_t served;
    static char warnings[WARN_MAX];
    const char *zones[POL_MAX_APEXES];
    int nzones = 0;
    const char *file = NULL;
    const char *country_db = NULL;
    const char *asn_db = NULL;
    const char *token = NULL;
    const char *bgp_dir = NULL;
    const char *asn_priority = NULL;
    const char *country = NULL;
    const char *continent = NULL;
    static given_t given;
    const char *pos[2] = {NULL, NULL};
    int npos = 0;
    long version = 0;
    long wait_secs = 0;
    const char *instance = NULL;
    int all_instances = 0;
    pol_binding_t bind = {0};
    pol_geo_t geo = {0};
    pol_client_t cl = {0};
    uint8_t thash[32];

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        const char *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(a, "--verified")) {
            cl.verified = 1;
        } else if (!strcmp(a, "--all-instances")) {
            all_instances = 1;
        } else if (!strncmp(a, "-", 1) && a[1]) {
            if (!v)
                usage();
            i++;
            if (!strcmp(a, "-f")) {
                file = v;
            } else if (!strcmp(a, "--zone") && nzones < POL_MAX_APEXES) {
                zones[nzones++] = v;
            } else if (!strcmp(a, "--instance") && strlen(v) <= POL_INSTANCE_LEN) {
                instance = v;
            } else if (!strcmp(a, "--wait")) {
                wait_secs = strtol(v, NULL, 10);
            } else if (!strcmp(a, "--version")) {
                version = strtol(v, NULL, 10);
            } else if (!strcmp(a, "--client")) {
                if (inet_pton(AF_INET, v, &cl.addr.u.v4) == 1)
                    cl.addr.family = AF_INET;
                else if (inet_pton(AF_INET6, v, &cl.addr.u.v6) == 1)
                    cl.addr.family = AF_INET6;
                else
                    usage();
            } else if (!strcmp(a, "--token")) {
                token = v;
            } else if (!strcmp(a, "--user")) {
                safe_strcpy(bind.user, v, sizeof(bind.user));
                cl.binding = &bind;
            } else if (!strcmp(a, "--device")) {
                safe_strcpy(bind.device, v, sizeof(bind.device));
                cl.binding = &bind;
            } else if (!strcmp(a, "--role")) {
                safe_strcpy(bind.role, v, sizeof(bind.role));
                cl.binding = &bind;
            } else if (!strcmp(a, "--country-db")) {
                country_db = v;
            } else if (!strcmp(a, "--asn-db")) {
                asn_db = v;
            } else if (!strcmp(a, "--bgp-dir")) {
                bgp_dir = v;
            } else if (!strcmp(a, "--asn-priority")) {
                asn_priority = v;
            } else if (!strcmp(a, "--asn")) {
                given.asn = (uint32_t) strtoul(v, NULL, 10);
                given.have_asn = 1;
            } else if (!strcmp(a, "--upstream")) {
                if (parse_upstreams(v, &given) != 0)
                    usage();
                given.have_upstream = 1;
            } else if (!strcmp(a, "--rpki")) {
                int k = 0;
                while (k < 4 && strcmp(v, rpki_word[k]))
                    k++;
                if (k == 4)
                    usage();
                given.rpki = (pol_rpki_t) k;
                given.have_rpki = 1;
            } else if (!strcmp(a, "--country")) {
                country = v;
            } else if (!strcmp(a, "--continent")) {
                continent = v;
            } else {
                usage();
            }
        } else if (npos < 2) {
            pos[npos++] = a;
        } else {
            usage();
        }
    }

    static vkc_conn_t conn = {.fd = -1};
    signal(SIGPIPE, SIG_IGN); /* SSL_write() raises it */
    const char *host = getenv("DNS_VALKEY_HOST");
    const char *port = getenv("DNS_VALKEY_PORT");
    const char *pass = getenv("DNS_VALKEY_PASSWORD");
    pol_store_t st = {&conn, host ? host : "127.0.0.1", port ? atoi(port) : 6379, pass ? pass : ""};
    /* check and eval of a file work without Valkey */
    int need_valkey = strcmp(cmd, "check") && !(!strcmp(cmd, "eval") && file);
    int have_served = 0;
    if (!nzones && vkc_ensure_to(&conn, st.host, st.port, st.pass) >= 0)
        have_served = pol_store_served(&st, &served) == 0;
    if (need_valkey && vkc_ensure_to(&conn, st.host, st.port, st.pass) < 0) {
        fprintf(stderr, "cannot connect to Valkey at %s:%d\n", st.host, st.port);
        return 1;
    }
    pol_env_t env = {.apexes = nzones ? zones : (have_served ? served.ptrs : NULL),
                     .napexes = nzones ? nzones : (have_served ? served.n : 0),
                     .warnings = warnings,
                     .warnlen = sizeof(warnings)};
    env.have_geo = pol_geo_built() || country_db || asn_db || bgp_dir ||
                   (conn.fd >= 0 && pol_store_geo_configured(&st));
    /* check asks what activation would: eval asks what a daemon would do */
    if (conn.fd >= 0 && !strcmp(cmd, "check"))
        pol_store_fill_env(&st, &env);
    if (instance) {
        safe_strcpy(env.instance, instance, sizeof(env.instance));
    } else if (conn.fd >= 0 && !env.instance[0]) {
        char v[64] = "";
        if (kv(&st, "config:policy_instance", v, sizeof(v)) == 1 && strlen(v) <= POL_INSTANCE_LEN)
            safe_strcpy(env.instance, v, sizeof(env.instance));
    }
    char err[512] = "";
    policy_t *p = NULL;
    int rc = 0;

    if (!strcmp(cmd, "check") && npos == 1) {
        char *text = read_file(pos[0]);
        env.dnsd_deny = served.dnsd_deny;
        if (instance) { /* that one only */
            rc = pol_bundle_compile(text, &env, &p, err, sizeof(err));
            if (rc == 0 && env.dnsd_deny)
                pol_deny_warnings(p, &env);
        } else {
            rc = pol_bundle_check(text, &env, &p, err, sizeof(err));
        }
        if (rc == 0)
            printf("%sOK: %d policies\n", warnings, policy_count(p));
        free(text);
    } else if (!strcmp(cmd, "put") && npos == 1) {
        char *text = read_file(pos[0]);
        long v = pol_store_put(&st, text, &env, err, sizeof(err));
        rc = v > 0 ? 0 : -1;
        if (rc == 0)
            printf("%sstored version %ld\n", warnings, v);
        free(text);
    } else if (!strcmp(cmd, "activate") && npos == 1) {
        version = strtol(pos[0], NULL, 10);
        rc = pol_store_activate(&st, version, &env, err, sizeof(err));
        if (rc == 0)
            printf("%sversion %ld is active\n", warnings, version);
    } else if (!strcmp(cmd, "versions") && npos == 0) {
        long latest = pol_store_latest(&st);
        long active = pol_store_active(&st);
        for (long v = latest; v > 0 && v > latest - 4 * POL_KEEP_VERSIONS; v--) {
            char *b = pol_store_bundle(&st, v, err, sizeof(err));
            if (b)
                printf("%ld%s\n", v, v == active ? " active" : "");
            free(b);
        }
        err[0] = 0;
    } else if (!strcmp(cmd, "settings") && npos == 0) {
        rc = settings(&st);
    } else if (!strcmp(cmd, "status") && npos == 0) {
        int bad = status(&st, wait_secs);
        if (bad > 0) {
            vkc_drop(&conn);
            return 1;
        }
        rc = bad;
    } else if (!strcmp(cmd, "show") && npos == 1) {
        version = strcmp(pos[0], "active") ? strtol(pos[0], NULL, 10) : pol_store_active(&st);
        char *b = pol_store_bundle(&st, version, err, sizeof(err));
        rc = b ? 0 : -1;
        if (b)
            fputs(b, stdout);
        free(b);
    } else if (!strcmp(cmd, "eval") && npos == 2) {
        char *text = NULL;
        if (file) {
            text = read_file(file);
        } else {
            if (!version)
                version = pol_store_active(&st);
            text = pol_store_bundle(&st, version, err, sizeof(err));
        }
        rc = text ? pol_bundle_compile(text, &env, &p, err, sizeof(err)) : -1;
        if (rc == 0 && instance && policy_uses_only_on(p) && !policy_instance_listed(p, instance))
            fprintf(stderr, "'%s' is not in instances: only the policies without only-on apply\n",
                    instance);
        uint16_t qtype = str2type(pos[1]);
        if (rc == 0 && !qtype) {
            snprintf(err, sizeof(err), "unknown type %s", pos[1]);
            rc = -1;
        }
        if (rc == 0) {
            if (token && hash_token(token, thash))
                cl.token = thash;
            if ((country_db || asn_db || bgp_dir) && !pol_geo_built()) {
                fprintf(stderr, "built without libmaxminddb\n");
                return 1;
            }
            /* what the daemons would read for this --client */
            static pol_geo_cfg_t cfg;
            pol_geo_cfg_init(&cfg);
            for (int k = 0; cl.addr.family && conn.fd >= 0 && k < POL_GEO_KEYS; k++) {
                char val[POL_GEO_PATH_MAX];
                if (kv(&st, pol_geo_keys[k], val, sizeof(val)) == 1 &&
                    pol_geo_cfg_set(&cfg, k, val) != 0)
                    fprintf(stderr, "%s is not usable and ignored\n", pol_geo_keys[k]);
            }
            const char *flags[] = {country_db, asn_db, bgp_dir, asn_priority};
            for (int k = 0; k < 4; k++) {
                if (flags[k] && pol_geo_cfg_set(&cfg, k, flags[k]) != 0) {
                    fprintf(stderr, "bad value '%s'\n", flags[k]);
                    return 1;
                }
            }
            if (pol_geo_built())
                pol_geo_configure_sources(&cfg, NULL);
            if ((country_db || asn_db || bgp_dir) && pol_geo_missing()) {
                fprintf(stderr, "a location database did not open\n");
                return 1;
            }
            int looked = cl.addr.family && pol_geo_configured();
            if (looked)
                pol_geo_place(&cl.addr, &geo);
            if (country)
                safe_strcpy(geo.country, country, sizeof(geo.country));
            if (continent)
                safe_strcpy(geo.continent, continent, sizeof(geo.continent));
            cl.geo = &geo;
            pol_geo_client_init(&given.sources, &cl.addr);
            cl.route = given_route;
            cl.route_ctx = &given;
            if (looked) {
                pol_route_t r;
                given_route(&given, NULL, &r);
                printf("location: asn=%u country=%s continent=%s\n",
                       r.norigins ? r.origin[0].asn : 0, geo.country[0] ? geo.country : "unknown",
                       geo.continent[0] ? geo.continent : "unknown");
            }
            if (!all_instances) {
                answer(p, &cl, pos[0], qtype, NULL, 0);
            } else if (policy_instance_count(p) == 0) {
                printf("the policy has no instances line: the answer is the same everywhere\n");
                answer(p, &cl, pos[0], qtype, NULL, 0);
            } else {
                char first[192] = "";
                for (int n = 0; rc == 0 && n < policy_instance_count(p); n++) {
                    pol_env_t as = env;
                    safe_strcpy(as.instance, policy_instance_name(p, n), sizeof(as.instance));
                    policy_t *one = NULL;
                    rc = pol_bundle_compile(text, &as, &one, err, sizeof(err));
                    if (rc != 0)
                        break;
                    char summary[192];
                    printf("== instance %s ==\n", as.instance);
                    answer(one, &cl, pos[0], qtype, summary, sizeof(summary));
                    if (!n)
                        safe_strcpy(first, summary, sizeof(first));
                    else if (strcmp(first, summary))
                        printf("DIFFERS from %s\n", policy_instance_name(p, 0));
                    policy_free(one);
                }
            }
            /* the priority list, and any asn-source that was asked */
            for (int k = 0; looked && k < POL_SRCS; k++)
                if (given.sources.looked & (1u << k))
                    print_route(&cl.addr, &given.sources.found[k]);
        }
        free(text);
    } else {
        usage();
    }
    if (rc != 0)
        fprintf(stderr, "%s\n", err[0] ? err : "failed");
    policy_free(p);
    vkc_drop(&conn);
    return rc ? 1 : 0;
}
