/* Unit table for the policy engine (make check-policy, CLAUDE-policy.md
 * Add 1 acceptance): every condition, action and rejection, and the speed
 * bound. */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "dns_wire.h"
#include "policy.h"

static int g_fail = 0;
static int g_pass = 0;
static void check(int cond, const char *what) {
    if (cond) {
        g_pass++;
        return;
    }
    printf("  FAIL  %s\n", what);
    g_fail = 1;
}

#define H1 "1111111111111111111111111111111111111111111111111111111111111111"
#define H2 "2222222222222222222222222222222222222222222222222222222222222222"
#define H3 "3333333333333333333333333333333333333333333333333333333333333333"

static const char *lists(void *ctx, const char *name) {
    (void) ctx;
    return strcmp(name, "office") ? NULL : "# office\n198.51.100.0/24, 2001:db8:5::/48\n";
}

static const char *const apexes[] = {"example.com.", "corp.example.com",
                                     "inside._view.example.com"};

static pol_opts_t opts_with(char *warnings, size_t n) {
    pol_opts_t o = {.list = lists,
                    .apexes = apexes,
                    .napexes = 3,
                    .have_geo = 1,
                    .warnings = warnings,
                    .warnlen = n};
    return o;
}

static policy_t *compile(const char *text, char *warnings, size_t wn) {
    pol_opts_t o = opts_with(warnings, wn);
    policy_t *p = NULL;
    char err[200];
    if (policy_compile(text, &o, &p, err, sizeof(err)) != 0) {
        printf("  FAIL  compile: %s\n", err);
        g_fail = 1;
    }
    return p;
}

/* A rejection must name the line and say why. */
static void rejects(const char *text, const char *line, const char *why) {
    pol_opts_t o = opts_with(NULL, 0);
    policy_t *p = NULL;
    char err[200] = "";
    int rc = policy_compile(text, &o, &p, err, sizeof(err));
    char what[400];
    snprintf(what, sizeof(what), "rejects with '%s %s' (got '%s')", line, why, err);
    check(rc != 0 && !p && strstr(err, line) && strstr(err, why), what);
    policy_free(p);
}

static void hash_of(uint8_t fill, uint8_t out[32]) {
    memset(out, fill, 32);
}

typedef struct {
    const char *addr;
    int verified;
    const uint8_t *token;
    const uint8_t *cert;
    const char *user, *device, *role;
    uint32_t asn;
    const char *country, *continent;
} who_t;

static pol_verdict_t ask(const policy_t *p, who_t w, const char *name, const char *type) {
    static pol_binding_t b;
    static pol_geo_t g;
    pol_client_t c;
    memset(&c, 0, sizeof(c));
    memset(&b, 0, sizeof(b));
    memset(&g, 0, sizeof(g));
    if (w.addr && strchr(w.addr, ':')) {
        c.addr.family = AF_INET6;
        inet_pton(AF_INET6, w.addr, &c.addr.u.v6);
    } else if (w.addr) {
        c.addr.family = AF_INET;
        inet_pton(AF_INET, w.addr, &c.addr.u.v4);
    }
    c.verified = w.verified;
    c.token = w.token;
    c.cert = w.cert;
    if (w.user || w.device || w.role) {
        snprintf(b.user, sizeof(b.user), "%s", w.user ? w.user : "");
        snprintf(b.device, sizeof(b.device), "%s", w.device ? w.device : "");
        snprintf(b.role, sizeof(b.role), "%s", w.role ? w.role : "");
        c.binding = &b;
    }
    if (w.asn || w.country || w.continent) {
        g.asn = w.asn;
        snprintf(g.country, sizeof(g.country), "%s", w.country ? w.country : "");
        snprintf(g.continent, sizeof(g.continent), "%s", w.continent ? w.continent : "");
        c.geo = &g;
    }
    pol_verdict_t v;
    policy_eval(p, &c, name, str2type(type), &v);
    return v;
}

static int is(pol_verdict_t v, const char *policy, pol_action_t a) {
    return v.action == a &&
           ((!policy && !v.policy) || (policy && v.policy && !strcmp(v.policy, policy)));
}

static const char *MAIN_POLICY = "# the example of CLAUDE-policy.md D2\n"
                                 "policy staff\n"
                                 "  identify user=alice,bob verified=yes\n"
                                 "  identify token=sha256:" H1 " as=alice/phone\n"
                                 "  identify cert=sha256:" H2 " as=bob/laptop\n"
                                 "  allow zone=corp.example.com\n"
                                 "  default allow\n"
                                 "policy devices\n"
                                 "  identify device=printer\n"
                                 "  identify role=camera verified=no\n"
                                 "  drop\n"
                                 "policy guests\n"
                                 "  identify net=10.20.0.0/16,2001:db8:20::/48\n"
                                 "  identify net=list:office\n"
                                 "  refuse zone=corp.example.com\n"
                                 "  nodata zone=example.com type=TXT,MX\n"
                                 "  nxdomain name=gone.example.com\n"
                                 "  tcp name=big.example.com ttl=30\n"
                                 "  filter name=www.example.com keep=192.0.2.0/24\n"
                                 "  filter name=v.example.com remove=10.0.0.0/8 reason=filtered\n"
                                 "  default allow\n"
                                 "policy romania\n"
                                 "  identify country=RO\n"
                                 "  identify asn=64500,64501\n"
                                 "  refuse zone=corp.example.com reason=censored\n"
                                 "policy lost\n"
                                 "  identify continent=unknown net=203.0.113.0/24\n"
                                 "  refuse\n"
                                 "policy everyone\n"
                                 "  identify any\n"
                                 "  refuse zone=corp.example.com\n";

static void test_eval(void) {
    char warnings[2000];
    policy_t *p = compile(MAIN_POLICY, warnings, sizeof(warnings));
    if (!p)
        return;
    uint8_t t1[32], c2[32], t3[32];
    hash_of(0x11, t1);
    hash_of(0x22, c2);
    hash_of(0x33, t3);

    who_t alice = {.addr = "10.20.1.1", .verified = 1, .user = "Alice"};
    check(is(ask(p, alice, "x.corp.example.com", "A"), "staff", POL_ALLOW), "user= verified");
    alice.verified = 0;
    check(is(ask(p, alice, "x.corp.example.com", "A"), "guests", POL_REFUSE),
          "an unverified bound user falls to the network policy");
    who_t phone = {.addr = "10.20.1.1", .token = t1};
    pol_verdict_t v = ask(p, phone, "x.corp.example.com", "A");
    check(is(v, "staff", POL_ALLOW) && v.as && !strcmp(v.as, "alice/phone"),
          "a token wins over the guest network, with its as= label");
    who_t laptop = {.addr = "203.0.113.9", .cert = c2};
    check(is(ask(p, laptop, "www.example.com", "A"), "staff", POL_ALLOW), "cert=");
    who_t stranger = {.addr = "192.0.2.77", .token = t3, .continent = "EU"};
    check(is(ask(p, stranger, "corp.example.com", "A"), "everyone", POL_REFUSE),
          "an unlisted token identifies nothing");
    who_t printer = {.addr = "192.0.2.5", .device = "printer"};
    check(is(ask(p, printer, "a.example.org", "A"), "devices", POL_DROP), "device= and drop");
    who_t cam = {.addr = "192.0.2.5", .role = "camera"};
    check(is(ask(p, cam, "a.example.org", "A"), "devices", POL_DROP), "role= with verified=no");
    cam.verified = 1;
    check(is(ask(p, cam, "a.example.org", "A"), "everyone", POL_UNDECIDED),
          "verified=no does not match a proven address");

    who_t guest = {.addr = "10.20.200.3"};
    check(is(ask(p, guest, "CORP.Example.COM.", "A"), "guests", POL_REFUSE),
          "zone= includes the apex, any case, trailing dot");
    check(is(ask(p, guest, "notcorp.example.com", "A"), "guests", POL_ALLOW),
          "zone= matches whole labels only");
    check(is(ask(p, guest, "a.example.com", "TXT"), "guests", POL_NODATA), "nodata with type=");
    check(is(ask(p, guest, "a.example.com", "MX"), "guests", POL_NODATA), "type list");
    check(is(ask(p, guest, "gone.example.com", "A"), "guests", POL_NXDOMAIN), "nxdomain name=");
    check(is(ask(p, guest, "x.gone.example.com", "A"), "guests", POL_ALLOW), "name= is exact");
    v = ask(p, guest, "big.example.com", "A");
    check(is(v, "guests", POL_TCP) && v.ttl_max == 30, "tcp and ttl=");
    v = ask(p, guest, "www.example.com", "A");
    uint8_t a4[4], b4[4];
    inet_pton(AF_INET, "192.0.2.9", a4);
    inet_pton(AF_INET, "10.1.1.1", b4);
    check(is(v, "guests", POL_FILTER) && policy_filter_keeps(v.filter, AF_INET, a4) &&
              !policy_filter_keeps(v.filter, AF_INET, b4),
          "filter keep=");
    v = ask(p, guest, "v.example.com", "A");
    check(is(v, "guests", POL_FILTER) && v.ede == 17 &&
              policy_filter_keeps(v.filter, AF_INET, a4) &&
              !policy_filter_keeps(v.filter, AF_INET, b4),
          "filter remove= with reason=");
    who_t guest6 = {.addr = "2001:db8:20::1"};
    check(is(ask(p, guest6, "a.example.org", "A"), "guests", POL_ALLOW), "IPv6 net=");
    who_t office = {.addr = "2001:db8:5::7"};
    check(is(ask(p, office, "a.example.org", "A"), "guests", POL_ALLOW), "net=list:");
    who_t edge = {.addr = "10.21.0.0"};
    check(is(ask(p, edge, "a.example.org", "A"), "everyone", POL_UNDECIDED),
          "the address after a prefix is outside it");

    who_t ro = {.addr = "192.0.2.10", .country = "RO", .continent = "EU"};
    v = ask(p, ro, "corp.example.com", "A");
    check(is(v, "romania", POL_REFUSE) && v.ede == 16, "country=");
    who_t as = {.addr = "192.0.2.10", .asn = 64501, .continent = "EU"};
    check(is(ask(p, as, "a.example.org", "A"), "romania", POL_UNDECIDED), "asn=, no default");
    who_t nowhere = {.addr = "203.0.113.200"};
    check(is(ask(p, nowhere, "a.example.org", "A"), "lost", POL_REFUSE),
          "continent=unknown when there is no location");
    who_t unknown = {0};
    check(is(ask(p, unknown, "a.example.org", "A"), "everyone", POL_UNDECIDED),
          "an unknown client matches no net= condition");

    check(policy_has_token(p, t1) && !policy_has_token(p, t3) && !policy_has_token(p, c2),
          "policy_has_token");
    check(policy_uses_geo(p) && policy_uses_bindings(p) && policy_allows_something(p),
          "what the set needs");
    check(strstr(warnings, "role=") && !strstr(warnings, "does not mention"),
          "warns about unverified role=, and about nothing that is carried over");
    policy_free(p);
}

/* The shortcut over rules by a name's last octet must not lose a match. */
static void test_root_and_endings(void) {
    policy_t *p = compile("policy a\n identify any\n nodata name=. \n drop zone=a1,q\n"
                          " refuse zone=.\n",
                          NULL, 0);
    if (!p)
        return;
    who_t w = {.addr = "192.0.2.1"};
    check(ask(p, w, ".", "A").action == POL_NODATA, "name=. matches the root");
    check(ask(p, w, "x.a1", "A").action == POL_DROP && ask(p, w, "Q.", "A").action == POL_DROP,
          "zone list with different endings");
    check(ask(p, w, "example.org", "A").action == POL_REFUSE, "zone=. matches everything");
    policy_free(p);
}

static void test_log_mode(void) {
    policy_t *p = compile("policy a\n identify any\n refuse zone=x.test mode=log\n"
                          " nodata zone=x.test\n",
                          NULL, 0);
    policy_t *q = compile("policy b mode=log\n identify any\n refuse\n default deny\n", NULL, 0);
    if (p && q) {
        who_t w = {.addr = "192.0.2.1"};
        pol_verdict_t v = ask(p, w, "x.test", "A");
        check(v.action == POL_NODATA && v.log_line == 3 && v.log_action == POL_REFUSE,
              "a mode=log rule records and carries on");
        v = ask(q, w, "x.test", "A");
        check(v.action == POL_UNDECIDED && v.log_line == 3, "mode=log on a policy");
    }
    policy_free(p);
    policy_free(q);
}

static void test_rejects(void) {
    rejects("policy a\n allow\n", "line 1", "no identify line");
    rejects("policy a\n identify any\npolicy A\n identify any\n", "line 3", "twice");
    rejects("policy a\n identify zone=x\n", "line 2", "belongs in a rule");
    rejects("policy a\n identify any\n refuse net=10.0.0.0/8\n", "line 3", "belongs in identify");
    rejects("policy a\n identify any\n permit\n", "line 3", "unknown keyword");
    rejects("policy a\n identify colour=red\n", "line 2", "unknown condition");
    rejects("policy a\n identify any\n allow colour=red\n", "line 3", "unknown condition");
    rejects("policy a\n identify token=hunter2\n", "line 2", "sha256:");
    rejects("policy a\n identify token=sha256:abc\n", "line 2", "sha256:");
    rejects("policy a\n identify net=10.0.0.1/24\n", "line 2", "beyond the prefix");
    rejects("policy a\n identify net=10.0.0.0/33\n", "line 2", "bad address");
    rejects("policy a\n identify net=list:nope\n", "line 2", "no list named");
    rejects("policy a\n identify any\n filter\n", "line 3", "keep= or remove=");
    rejects("policy a\n identify any\n filter keep=10.0.0.0/8 remove=10.0.0.0/8\n", "line 3",
            "not both");
    rejects("policy a\n identify any\n nxdomain name=x.test type=A\n", "line 3", "one type only");
    rejects("policy a\n identify any\n nxdomain zone=example.com\n", "line 3", "zone apex");
    rejects("policy a\n identify any\n refuse type=BOGUS\n", "line 3", "unknown type");
    rejects("policy a\n identify any\n refuse ttl=0\n", "line 3", "ttl");
    rejects("policy a\n identify any\n default maybe\n", "line 3", "allow or deny");
    rejects("identify any\n", "line 1", "before the first policy");
    rejects("policy a\n identify\n", "line 2", "needs a condition");
    rejects("policy a\n identify asn=0\n", "line 2", "reserved");
    rejects("policy a\n identify country=ROU\n", "line 2", "two-letter");
    rejects("policy a\n identify net=10.0.0.0/8,,11.0.0.0/8\n", "line 2", "empty value");

    pol_opts_t o = {.have_geo = 0};
    policy_t *p = NULL;
    char err[200];
    check(policy_compile("policy a\n identify country=RO\n", &o, &p, err, sizeof(err)) != 0 &&
              strstr(err, "location database"),
          "location conditions are rejected without a database");
}

static void test_warnings(void) {
    char w[2000];
    policy_t *p = compile("policy a\n identify any\n refuse\n allow zone=x\n"
                          "policy b\n identify token=sha256:" H3 "\n"
                          "policy c\n identify token=sha256:" H3 "\n",
                          w, sizeof(w));
    check(strstr(w, "after this one") && strstr(w, "can never match") &&
              strstr(w, "already listed"),
          "unreachable rules, policies and a repeated token are warned about");
    policy_free(p);
    p = compile("policy ro\n identify net=10.0.0.0/8\n refuse zone=a.test\n"
                "policy everyone\n identify any\n refuse zone=corp.example.com\n",
                w, sizeof(w));
    check(strstr(w, "'ro' does not mention 'corp.example.com'") != NULL,
          "warns about a restriction that does not carry over");
    policy_free(p);
    p = compile("policy a\n identify any\n refuse\n", NULL, 0);
    check(p && !policy_allows_something(p), "nothing allows anything");
    policy_free(p);
}

/* 1,000 rules and 100,000 prefixes: under 2 us an evaluation. */
static void test_speed(void) {
    size_t cap = 4u << 20, n = 0;
    char *t = malloc(cap);
    n += (size_t) snprintf(t + n, cap - n, "policy big\n");
    for (int i = 0; i < 100000; i += 100) {
        n += (size_t) snprintf(t + n, cap - n, " identify net=");
        for (int k = i; k < i + 100; k++)
            n += (size_t) snprintf(t + n, cap - n, "%s%d.%d.%d.0/24", k == i ? "" : ",",
                                   11 + k / 65536, (k / 256) % 256, k % 256);
        n += (size_t) snprintf(t + n, cap - n, "\n");
    }
    for (int i = 0; i < 1000; i++)
        n += (size_t) snprintf(t + n, cap - n, " refuse zone=blocked%d.example.net\n", i);
    n += (size_t) snprintf(t + n, cap - n, " default allow\n");
    policy_t *p = compile(t, NULL, 0);
    free(t);
    if (!p)
        return;
    pol_client_t c;
    memset(&c, 0, sizeof(c));
    c.addr.family = AF_INET;
    inet_pton(AF_INET, "12.0.9.1", &c.addr.u.v4);
    pol_verdict_t v;
    /* the fastest of ten batches: what an evaluation costs, without the time
     * a busy machine took the processor away */
    double us = 1e9;
    for (int batch = 0; batch < 10; batch++) {
        struct timespec a, b;
        clock_gettime(CLOCK_MONOTONIC, &a);
        for (int i = 0; i < 2000; i++)
            policy_eval(p, &c, "www.some-host.example.org", DNS_TYPE_A, &v);
        clock_gettime(CLOCK_MONOTONIC, &b);
        double one =
            ((double) (b.tv_sec - a.tv_sec) * 1e9 + (double) (b.tv_nsec - a.tv_nsec)) / 1e3 / 2000;
        if (one < us)
            us = one;
    }
    printf("  evaluation with 1,000 rules and 100,000 prefixes: %.2f us\n", us);
    check(v.action == POL_ALLOW, "the big policy answers");
#if !defined(__SANITIZE_ADDRESS__)
    /* shared CI runners may set a looser bound; the figure is printed above */
    const char *lim = getenv("POLICY_SPEED_LIMIT_US");
    check(us < (lim && atof(lim) > 0 ? atof(lim) : 2.0), "evaluation time within bound");
#endif
    policy_free(p);
}

/* A source callback that records which list it was asked with. */
static pol_route_t g_route;
static int g_asked, g_list_n;
static void fake_route(void *ctx, const pol_srclist_t *list, pol_route_t *out) {
    (void) ctx;
    g_asked++;
    g_list_n = list ? list->n : 0;
    *out = g_route;
}

static void bgp_conditions(void) {
    pol_srclist_t l;
    check(policy_srclist_parse("live,online,offline,db", &l) == 0 && l.n == 4 &&
              l.src[0] == POL_SRC_LIVE && l.src[3] == POL_SRC_DB,
          "a source list");
    check(policy_srclist_parse("", &l) != 0 && policy_srclist_parse("live,", &l) != 0 &&
              policy_srclist_parse("live,live", &l) != 0 && policy_srclist_parse("lives", &l) != 0,
          "bad source lists");

    rejects("policy p\n identify rpki=maybe\n", "line 2", "rpki=");
    rejects("policy p\n identify upstream=x\n", "line 2", "AS number");
    rejects("policy p\n asn-source\n identify any\n", "line 2", "asn-source");
    rejects("policy p\n asn-source db extra\n identify any\n", "line 2", "asn-source");
    rejects("policy p\n identify any\n allow rpki=valid\n", "line 3", "identify");

    policy_t *p = compile("policy p\n asn-source online,db\n identify net=192.0.2.0/24 asn=5 "
                          "rpki=valid\n refuse\npolicy o\n identify any\n allow\n",
                          NULL, 0);
    if (!p)
        return;
    check(policy_uses_geo(p) == POL_GEO_ASN, "rpki= uses the ASN databases");
    pol_client_t c;
    memset(&c, 0, sizeof(c));
    c.addr.family = AF_INET;
    inet_pton(AF_INET, "198.51.100.1", &c.addr.u.v4);
    c.route = fake_route;
    pol_verdict_t v;
    policy_eval(p, &c, "example.org", str2type("A"), &v);
    check(g_asked == 0 && is(v, "o", POL_ALLOW), "no source is asked for another address");
    inet_pton(AF_INET, "192.0.2.1", &c.addr.u.v4);
    g_route.norigins = 2;
    g_route.origin[0].asn = 5;
    g_route.origin[0].rpki = POL_RPKI_INVALID;
    g_route.origin[1].asn = 6;
    g_route.origin[1].rpki = POL_RPKI_VALID;
    policy_eval(p, &c, "example.org", str2type("A"), &v);
    check(g_asked == 1 && g_list_n == 2 && is(v, "o", POL_ALLOW),
          "one origin must satisfy asn= and rpki=");
    g_route.origin[0].rpki = POL_RPKI_VALID;
    policy_eval(p, &c, "example.org", str2type("A"), &v);
    check(is(v, "p", POL_REFUSE), "and then it matches");
    policy_free(p);
}

static policy_t *compile_as(const char *text, const char *instance, char *warnings, size_t wn) {
    pol_opts_t o = opts_with(warnings, wn);
    o.instance = instance;
    policy_t *p = NULL;
    char err[200];
    if (policy_compile(text, &o, &p, err, sizeof(err)) != 0) {
        printf("  FAIL  compile: %s\n", err);
        g_fail = 1;
    }
    return p;
}

/* instances and only-on (CLAUDE-policy.md Add 9). */
static void only_on(void) {
    rejects("instances a\npolicy p\n only-on b\n identify any\n", "line 3", "does not list");
    rejects("policy p\n only-on a\n identify any\n", "line 2", "instances line");
    rejects("instances a\npolicy p\n only-on a\n only-on a\n identify any\n", "line 4", "twice");
    rejects("instances a\ninstances b\n", "line 2", "twice");
    rejects("instances a,a\n", "line 1", "twice");
    rejects("instances A\n", "line 1", "names are");
    rejects("instances a,\n", "line 1", "empty name");
    rejects("instances aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", "line 1", "names are");
    rejects("policy p\n identify any\ninstances a\n", "line 3", "before the first");
    /* a mistake in a policy for another instance is still one */
    rejects("instances a,b\npolicy p\n only-on b\n identify colour=red\n", "line 4", "colour");

    static const char text[] = "instances paris,rome\n"
                               "policy south\n"
                               " identify net=192.0.2.0/24\n"
                               " identify token=sha256:" H1 "\n"
                               " only-on rome\n"
                               " refuse\n"
                               "policy all\n"
                               " identify any\n"
                               " allow\n";
    uint8_t h[32];
    hash_of(0x11, h);
    const char *const names[] = {"paris", "rome", "oslo", "", NULL};
    for (int i = 0; i < 5; i++) {
        char warnings[400] = "";
        policy_t *p = compile_as(text, names[i], warnings, sizeof(warnings));
        if (!p)
            return;
        int rome = names[i] && !strcmp(names[i], "rome");
        check(policy_count(p) == (rome ? 2 : 1) && policy_skipped_count(p) == !rome,
              "a policy of another instance is left out");
        check(policy_has_token(p, h) == rome, "and its token is unknown here");
        check(policy_uses_only_on(p) && policy_instance_count(p) == 2 &&
                  policy_instance_listed(p, names[i]) == (i < 2),
              "the declared instances");
        check(!warnings[0], "no warning about it");
        if (!rome)
            check(!strcmp(policy_skipped_name(p, 0), "south") && !strcmp(policy_name(p, 0), "all"),
                  "which one was left out");
        policy_free(p);
    }
    /* line numbers stay those of the text */
    policy_t *p = compile_as(text, "paris", NULL, 0);
    if (p) {
        check(policy_max_line(p) == 9, "line numbers are unchanged");
        policy_free(p);
    }
    /* a skipped "identify any" does not make later policies unreachable */
    char warnings[400] = "";
    p = compile_as("instances a,b\npolicy x\n only-on a\n identify any\n"
                   "policy y\n identify any\n",
                   "b", warnings, sizeof(warnings));
    check(p && !warnings[0], "a skipped policy does not shadow");
    policy_free(p);
}

static const char *view_of(const policy_t *p, const char *addr, const char *name) {
    who_t who = {.addr = addr};
    pol_verdict_t v = ask(p, who, name, "A");
    return v.view ? v.view : "-";
}

/* The view of a client does not depend on what it asks (CLAUDE-views.md P1). */
static void views(void) {
    char w[2000];
    policy_t *p =
        compile("policy staff\n identify net=10.0.0.0/8\n refuse zone=x.test\n"
                " view inside\n default allow\n"
                "policy trial mode=log\n identify net=192.0.2.0/24\n view inside\n allow\n"
                "policy all\n identify any\n allow\n",
                w, sizeof(w));
    if (!p)
        return;
    check(!strcmp(view_of(p, "10.1.1.1", "www.example.com"), "inside") &&
              !strcmp(view_of(p, "10.1.1.1", "a.x.test"), "inside"),
          "view: the same for every name");
    check(!strcmp(view_of(p, "198.51.100.1", "www.example.com"), "-"), "view: none elsewhere");
    check(!strcmp(view_of(p, "192.0.2.1", "www.example.com"), "-"), "view: not with mode=log");
    check(strstr(w, "line 2: view without verified=yes") && !strstr(w, "no zone has"),
          "view: warns about a forged address");
    policy_free(p);
    p = compile("policy staff\n identify net=10.0.0.0/8 verified=yes\n view lab\n allow\n", w,
                sizeof(w));
    check(strstr(w, "line 3: no zone has a view lab") && !strstr(w, "forged"),
          "view: warns when no zone has it");
    policy_free(p);
    rejects("policy a\n identify any\n view a\n view b\n", "line 4", "twice");
    rejects("policy a\n identify any\n view\n", "line 3", "one name");
    rejects("policy a\n identify any\n view a b\n", "line 3", "one name");
    rejects("policy a\n identify any\n view a.b\n", "line 3", "one name");
    rejects("policy a\n identify any\n view abcdefghijklmnopqrstuvwxyz0123456\n", "line 3",
            "one name");
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "speed")) {
        test_speed();
    } else {
        test_eval();
        test_log_mode();
        test_root_and_endings();
        test_rejects();
        test_warnings();
        bgp_conditions();
        only_on();
        views();
    }
    if (g_fail)
        printf("  FAILED\n");
    else
        printf("  OK  policy engine (%d checks)\n", g_pass);
    return g_fail;
}
