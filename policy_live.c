/* policy_live.c — see policy_live.h. */
#include "policy_live.h"

#include <arpa/inet.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "dns_wire.h"
#include "policy_store.h"

#define UNLOADED_LOG_SECS 60
#define HIT_LOG_BIT 8 /* added to the action of a mode=log rule */
#define ANSWER_CNAME_MAX 16

struct pol_snapshot {
    atomic_int refs;
    policy_t *p;
    long version;
    /* by rule or default line; policy[line] names the policy it is in */
    uint32_t nlines;
    atomic_ulong *hits;
    atomic_ulong *log_hits;
    _Atomic(const char *) *line_policy;
    atomic_int *line_action;
    atomic_int *line_log_action;
};

static struct {
    pol_live_cfg_t cfg;
    pthread_mutex_t reload_mtx; /* the connection and the settings below */
    vkc_conn_t conn;
    pthread_rwlock_t lock; /* snap */
    struct pol_snapshot *snap;
    atomic_int enabled;
    atomic_int deny;
    atomic_int log_level; /* 0 off, 1 blocked, 2 all */
    atomic_int log_identity;
    int started_once;
    long refused_version; /* the last one that did not load, to log it once */
    time_t unloaded_logged;
} g = {.reload_mtx = PTHREAD_MUTEX_INITIALIZER,
       .lock = PTHREAD_RWLOCK_INITIALIZER,
       .conn = {.fd = -1},
       .log_level = 1};

static void snapshot_put(struct pol_snapshot *s) {
    if (!s || atomic_fetch_sub(&s->refs, 1) != 1)
        return;
    policy_free(s->p);
    free(s->hits);
    free(s->log_hits);
    free((void *) s->line_policy);
    free(s->line_action);
    free(s->line_log_action);
    free(s);
}

static struct pol_snapshot *snapshot_get(void) {
    pthread_rwlock_rdlock(&g.lock);
    struct pol_snapshot *s = g.snap;
    if (s)
        atomic_fetch_add(&s->refs, 1);
    pthread_rwlock_unlock(&g.lock);
    return s;
}

static struct pol_snapshot *snapshot_new(policy_t *p, long version) {
    struct pol_snapshot *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    atomic_init(&s->refs, 1);
    s->p = p;
    s->version = version;
    s->nlines = policy_max_line(p) + 1;
    s->hits = calloc(s->nlines, sizeof(*s->hits));
    s->log_hits = calloc(s->nlines, sizeof(*s->log_hits));
    s->line_policy = calloc(s->nlines, sizeof(*s->line_policy));
    s->line_action = calloc(s->nlines, sizeof(*s->line_action));
    s->line_log_action = calloc(s->nlines, sizeof(*s->line_log_action));
    if (!s->hits || !s->log_hits || !s->line_policy || !s->line_action || !s->line_log_action) {
        s->p = NULL; /* the caller keeps it */
        snapshot_put(s);
        return NULL;
    }
    return s;
}

/* ── Settings and versions ───────────────────────────────────────────────── */
/* 1 value in out, 0 no such key, -1 Valkey cannot be asked. */
static int get_setting(const char *key, char *out, size_t n) {
    vkc_reply_t *r = malloc(sizeof(*r));
    int rc = -1;
    if (r && vkc_call_to(&g.conn, g.cfg.host, g.cfg.port, g.cfg.pass, 1, r, 2, "GET", key) == 0 &&
        r->type != 1) {
        rc = r->type == 4 ? 0 : 1;
        if (rc == 1)
            safe_strcpy(out, r->str, n);
    }
    free(r);
    return rc;
}

static void reload_default(void) {
    char key[64];
    char val[32] = "";
    snprintf(key, sizeof(key), "config:%s_policy_default", g.cfg.daemon);
    int got = get_setting(key, val, sizeof(val));
    if (got == 0 || (got == 1 && !val[0])) {
        val[0] = 0;
        got = get_setting("config:policy_default", val, sizeof(val));
        if (got == 0)
            got = 1; /* unset is allow */
    }
    if (got < 0)
        return;
    int deny;
    if (!val[0] || !strcmp(val, "allow")) {
        deny = 0;
    } else if (!strcmp(val, "deny")) {
        deny = 1;
    } else {
        /* rejected and the current one kept; at startup it counts as deny */
        if (!g.started_once) {
            atomic_store(&g.deny, 1);
            g.cfg.log(LOG_ERR, "[policy] policy_default '%s' is not allow or deny: using deny\n",
                      val);
        }
        return;
    }
    if (deny != atomic_exchange(&g.deny, deny))
        g.cfg.log(LOG_NOTICE, "[policy] default is now %s\n", deny ? "deny" : "allow");
}

static void reload_version(void) {
    char val[32] = "";
    if (get_setting("policy:active", val, sizeof(val)) != 1)
        return; /* keep what is loaded */
    long ver = strtol(val, NULL, 10);
    struct pol_snapshot *cur = snapshot_get();
    long have = cur ? cur->version : 0;
    snapshot_put(cur);
    if (ver <= 0 || ver == have)
        return;
    pol_store_t st = {&g.conn, g.cfg.host, g.cfg.port, g.cfg.pass};
    pol_served_t *served = malloc(sizeof(*served));
    policy_t *p = NULL;
    char err[512] = "out of memory";
    char *warnings = calloc(1, 4096);
    struct pol_snapshot *s = NULL;
    if (served && warnings && vkc_ensure_to(&g.conn, st.host, st.port, st.pass) >= 0 &&
        pol_store_served(&st, served) == 0) {
        pol_env_t env = {.apexes = served->ptrs,
                         .napexes = served->n,
                         .warnings = warnings,
                         .warnlen = 4096};
        if (pol_store_load(&st, ver, &env, &p, err, sizeof(err)) == 0)
            s = snapshot_new(p, ver);
    }
    if (s) {
        pthread_rwlock_wrlock(&g.lock);
        struct pol_snapshot *old = g.snap;
        g.snap = s;
        pthread_rwlock_unlock(&g.lock);
        snapshot_put(old);
        g.refused_version = 0;
        g.cfg.log(LOG_NOTICE, "[policy] version %ld is in use (%d policies)\n", ver,
                  policy_count(p));
    } else {
        policy_free(p);
        if (ver != g.refused_version)
            g.cfg.log(LOG_ERR, "[policy] version %ld not loaded: %s\n", ver, err);
        g.refused_version = ver;
    }
    free(served);
    free(warnings);
}

void pol_live_reload(void) {
    pthread_mutex_lock(&g.reload_mtx);
    char val[32] = "";
    int got = get_setting("config:policy_enabled", val, sizeof(val));
    if (got >= 0) {
        int on = got == 1 && !strcmp(val, "1");
        reload_default();
        if (on)
            reload_version();
        if (on != atomic_exchange(&g.enabled, on))
            g.cfg.log(LOG_NOTICE, "[policy] %s\n", on ? "enabled" : "disabled");
        got = get_setting("config:policy_log", val, sizeof(val));
        if (got >= 0)
            atomic_store(&g.log_level, got == 1 && !strcmp(val, "off")   ? 0
                                       : got == 1 && !strcmp(val, "all") ? 2
                                                                         : 1);
        got = get_setting("config:policy_log_identity", val, sizeof(val));
        if (got >= 0)
            atomic_store(&g.log_identity, got == 1 && !strcmp(val, "1"));
        g.started_once = 1;
    }
    if (atomic_load(&g.enabled) && !atomic_load(&g.deny)) {
        struct pol_snapshot *s = snapshot_get();
        time_t now = time(NULL);
        if (!s && now - g.unloaded_logged >= UNLOADED_LOG_SECS) {
            g.unloaded_logged = now;
            g.cfg.log(LOG_ERR, "[policy] enabled but no valid policy is loaded: answering "
                               "everyone UNFILTERED\n");
        }
        snapshot_put(s);
    }
    pthread_mutex_unlock(&g.reload_mtx);
}

static void *poll_thread(void *arg) {
    (void) arg;
    for (;;) {
        usleep(POL_LIVE_POLL_MS * 1000);
        pol_live_reload();
    }
    return NULL;
}

void pol_live_start(const pol_live_cfg_t *cfg) {
    g.cfg = *cfg;
    pol_live_reload();
    pthread_t t;
    if (pthread_create(&t, NULL, poll_thread, NULL) == 0)
        pthread_detach(t);
    else
        cfg->log(LOG_ERR, "[policy] cannot start the reload thread\n");
}

int pol_live_enabled(void) {
    return atomic_load_explicit(&g.enabled, memory_order_relaxed);
}

/* ── Decisions ───────────────────────────────────────────────────────────── */
static pol_action_t with_default(pol_action_t a) {
    if (a != POL_UNDECIDED)
        return a;
    return atomic_load(&g.deny) ? POL_REFUSE : POL_ALLOW;
}

static void count_hit(struct pol_snapshot *s, const char *policy, uint32_t line,
                      pol_action_t action, int logged) {
    if (line >= s->nlines)
        return;
    atomic_store_explicit(&s->line_policy[line], policy, memory_order_relaxed);
    atomic_store_explicit(logged ? &s->line_log_action[line] : &s->line_action[line], (int) action,
                          memory_order_relaxed);
    atomic_fetch_add_explicit(logged ? &s->log_hits[line] : &s->hits[line], 1,
                              memory_order_relaxed);
}

static void log_hit(const pol_verdict_t *v, pol_action_t action, uint32_t line, int logged,
                    const char *qname, uint16_t qtype) {
    int level = atomic_load(&g.log_level);
    if (level == 0 || (level == 1 && action == POL_ALLOW && !logged))
        return;
    char name[1100];
    char who[200] = "";
    json_escape(qname, name, sizeof(name));
    if (v->as && atomic_load(&g.log_identity)) {
        char as[160];
        snprintf(who, sizeof(who), " as=\"%s\"", json_escape(v->as, as, sizeof(as)));
    }
    g.cfg.log(LOG_INFO, "[policy] %spolicy=%s line=%u action=%s name=\"%s\" type=%s%s\n",
              logged ? "mode=log " : "", v->policy ? v->policy : "-", line,
              policy_action_name(action), name, type2str(qtype), who);
}

int pol_live_eval(const pol_client_t *c, const char *qname, uint16_t qtype, int count,
                  pol_decision_t *d) {
    memset(d, 0, sizeof(*d));
    d->action = POL_ALLOW;
    d->ede = -1;
    d->id.policy = -1;
    if (!pol_live_enabled())
        return 0;
    struct pol_snapshot *s = snapshot_get();
    if (!s) {
        if (atomic_load(&g.deny)) {
            d->action = POL_REFUSE;
            d->not_ready = 1;
            d->ede = POL_EDE_NOT_READY;
        }
        return 1;
    }
    pol_verdict_t v;
    policy_identify(s->p, c, &d->id);
    policy_decide(s->p, &d->id, qname, qtype, &v);
    d->snap = s;
    d->action = with_default(v.action);
    d->ede = v.ede;
    d->ttl_max = v.ttl_max;
    d->filter = v.filter;
    if (count) {
        if (v.log_line) {
            count_hit(s, v.policy, v.log_line, v.log_action, 1);
            log_hit(&v, v.log_action, v.log_line, 1, qname, qtype);
        }
        if (v.line) {
            count_hit(s, v.policy, v.line, d->action, 0);
        }
        log_hit(&v, d->action, v.line, 0, qname, qtype);
    }
    return 1;
}

pol_action_t pol_live_peek(const pol_decision_t *d, const char *qname, uint16_t qtype) {
    if (!d->snap)
        return d->action;
    pol_verdict_t v;
    policy_decide(d->snap->p, &d->id, qname, qtype, &v);
    return with_default(v.action);
}

void pol_live_release(pol_decision_t *d) {
    snapshot_put(d->snap);
    d->snap = NULL;
    d->filter = NULL;
}

/* ── Answers ─────────────────────────────────────────────────────────────── */
int pol_live_wants_answer(const pol_decision_t *d) {
    return d->snap && d->id.policy >= 0 && (d->action == POL_ALLOW || d->action == POL_FILTER);
}

/* Copy the name at off, pointers followed, uncompressed into out. Returns the
 * offset after it in msg, or -1. */
static int expand_name(const uint8_t *msg, int len, int off, uint8_t *out, int cap, int *outlen) {
    int pos = off, after = -1, n = 0, steps = 0;
    while (steps++ < 128) {
        if (pos >= len)
            return -1;
        uint8_t c = msg[pos];
        if ((c & 0xC0) == 0xC0) {
            if (pos + 1 >= len)
                return -1;
            int ptr = ((c & 0x3F) << 8) | msg[pos + 1];
            if (ptr >= pos)
                return -1;
            if (after < 0)
                after = pos + 2;
            pos = ptr;
            continue;
        }
        if ((c & 0xC0) || pos + 1 + c > len || n + 1 + c > cap || n + 1 + c > 255)
            return -1;
        memcpy(out + n, msg + pos, (size_t) c + 1);
        n += c + 1;
        pos += c + 1;
        if (c == 0) {
            *outlen = n;
            return after < 0 ? pos : after;
        }
    }
    return -1;
}

typedef struct {
    int name_off;
    int rd_off;
    uint16_t type;
    uint16_t cls;
    uint16_t rdlen;
    uint32_t ttl;
} rr_t;

/* The record at *off; advances it. 0 / -1. */
static int read_rr(const uint8_t *msg, int len, int *off, rr_t *rr) {
    uint8_t name[256];
    int nl = 0;
    rr->name_off = *off;
    int p = expand_name(msg, len, *off, name, sizeof(name), &nl);
    if (p < 0 || p + 10 > len)
        return -1;
    rr->type = get16(msg, p);
    rr->cls = get16(msg, p + 2);
    rr->ttl = (uint32_t) get16(msg, p + 4) << 16 | get16(msg, p + 6);
    rr->rdlen = get16(msg, p + 8);
    rr->rd_off = p + 10;
    if (rr->rd_off + rr->rdlen > len)
        return -1;
    *off = rr->rd_off + rr->rdlen;
    return 0;
}

static int removed(const pol_decision_t *d, const uint8_t *msg, const rr_t *rr) {
    if (d->action != POL_FILTER)
        return 0;
    if (rr->type == DNS_TYPE_A && rr->rdlen == 4)
        return !policy_filter_keeps(d->filter, AF_INET, msg + rr->rd_off);
    if (rr->type == DNS_TYPE_AAAA && rr->rdlen == 16)
        return !policy_filter_keeps(d->filter, AF_INET6, msg + rr->rd_off);
    return 0;
}

/* The strongest action the CNAME targets in the answer call for. */
static int check_targets(pol_decision_t *d, const uint8_t *msg, int len, int off, int ancount,
                         uint16_t qtype) {
    for (int i = 0, seen = 0; i < ancount; i++) {
        rr_t rr;
        if (read_rr(msg, len, &off, &rr) != 0)
            return -1;
        if (rr.type != DNS_TYPE_CNAME)
            continue;
        if (++seen > ANSWER_CNAME_MAX)
            return -1;
        char target[256];
        if (name_from_wire(msg, len, rr.rd_off, target, sizeof(target)) < 0)
            return -1;
        pol_verdict_t v;
        policy_decide(d->snap->p, &d->id, target, qtype, &v);
        pol_action_t a = with_default(v.action);
        if (a != POL_ALLOW && a != POL_FILTER) {
            if (v.line)
                count_hit(d->snap, v.policy, v.line, a, 0);
            log_hit(&v, a, v.line, 0, target, qtype);
            d->action = a;
            d->ede = v.ede;
            return 0;
        }
    }
    return 0;
}

/* Re-emit the answer section without the removed addresses. Authority and
 * additional records go, except OPT: they may name or hold what was removed.
 * Records that cannot be moved safely (compressed rdata, signatures) go too. */
static int rebuild(const pol_decision_t *d, uint8_t *msg, int *len, int cap, int answers_off,
                   int ancount, int nscount, int arcount) {
    uint8_t *out = malloc((size_t) *len + 65536);
    if (!out)
        return -1;
    int outcap = *len + 65536;
    memcpy(out, msg, (size_t) answers_off);
    int o = answers_off;
    int off = answers_off;
    int kept = 0, opt = 0, rc = -1;
    int total = ancount + nscount + arcount;
    for (int i = 0; i < total; i++) {
        rr_t rr;
        if (read_rr(msg, *len, &off, &rr) != 0)
            goto done;
        int is_opt = i >= ancount + nscount && rr.type == DNS_TYPE_OPT;
        if (!is_opt && (i >= ancount || rr.type == DNS_TYPE_RRSIG || removed(d, msg, &rr)))
            continue;
        uint8_t name[256];
        int nl = 0;
        uint8_t rd[600];
        const uint8_t *rdata = msg + rr.rd_off;
        int rdlen = rr.rdlen;
        if (expand_name(msg, *len, rr.name_off, name, sizeof(name), &nl) < 0)
            goto done;
        /* the RFC 1035 types whose rdata may hold a compressed name */
        if (rr.type == DNS_TYPE_CNAME || rr.type == DNS_TYPE_NS || rr.type == DNS_TYPE_PTR) {
            int el = 0;
            if (expand_name(msg, *len, rr.rd_off, rd, sizeof(rd), &el) < 0)
                goto done;
            rdata = rd;
            rdlen = el;
        } else if (rr.type == DNS_TYPE_MX) {
            int el = 0;
            if (rr.rdlen < 3 ||
                expand_name(msg, *len, rr.rd_off + 2, rd + 2, sizeof(rd) - 2, &el) < 0)
                goto done;
            memcpy(rd, msg + rr.rd_off, 2);
            rdata = rd;
            rdlen = el + 2;
        } else if (rr.type == DNS_TYPE_SOA) {
            continue;
        }
        if (o + nl + 10 + rdlen > outcap)
            goto done;
        uint32_t ttl = rr.ttl;
        if (!is_opt && d->ttl_max && ttl > d->ttl_max)
            ttl = d->ttl_max;
        memcpy(out + o, name, (size_t) nl);
        o += nl;
        put16(out, o, rr.type);
        put16(out, o + 2, rr.cls);
        put32(out, o + 4, ttl);
        put16(out, o + 8, (uint16_t) rdlen);
        memcpy(out + o + 10, rdata, (size_t) rdlen);
        o += 10 + rdlen;
        if (is_opt)
            opt++;
        else
            kept++;
    }
    put16(out, 6, (uint16_t) kept);
    put16(out, 8, 0);
    put16(out, 10, (uint16_t) opt);
    out[3] &= (uint8_t) ~0x20; /* AD: this is no longer what was validated */
    if (o > cap) {
        /* more than the client can take: ask it to come back over TCP */
        out[2] |= 0x02;
        o = answers_off;
        put16(out, 6, 0);
        put16(out, 10, 0);
    }
    memcpy(msg, out, (size_t) o);
    *len = o;
    rc = 0;
done:
    free(out);
    return rc;
}

int pol_live_answer(pol_decision_t *d, uint8_t *msg, int *len, int cap) {
    if (!pol_live_wants_answer(d))
        return 0;
    if (*len < 12)
        return -1;
    int qd = get16(msg, 4), ancount = get16(msg, 6), nscount = get16(msg, 8);
    int arcount = get16(msg, 10);
    int off = 12;
    uint16_t qtype = 0;
    for (int i = 0; i < qd; i++) {
        uint8_t name[256];
        int nl = 0;
        off = expand_name(msg, *len, off, name, sizeof(name), &nl);
        if (off < 0 || off + 4 > *len)
            return -1;
        qtype = get16(msg, off);
        off += 4;
    }
    if (qtype != DNS_TYPE_CNAME && check_targets(d, msg, *len, off, ancount, qtype) != 0)
        return -1;
    if (!pol_live_wants_answer(d))
        return 0; /* blocked: the caller builds that answer instead */
    int any_removed = 0;
    int p = off;
    for (int i = 0; i < ancount + nscount + arcount; i++) {
        rr_t rr;
        if (read_rr(msg, *len, &p, &rr) != 0)
            return -1;
        any_removed |= removed(d, msg, &rr);
    }
    if (any_removed)
        return rebuild(d, msg, len, cap, off, ancount, nscount, arcount);
    if (!d->ttl_max)
        return 0;
    p = off;
    for (int i = 0; i < ancount + nscount + arcount; i++) {
        rr_t rr;
        if (read_rr(msg, *len, &p, &rr) != 0)
            return -1;
        if (rr.type != DNS_TYPE_OPT && rr.ttl > d->ttl_max)
            put32(msg, rr.rd_off - 6, d->ttl_max);
    }
    return 0;
}

/* ── Metrics ─────────────────────────────────────────────────────────────── */
int pol_live_metrics(char *buf, size_t cap) {
    if (!cap)
        return 0;
    buf[0] = 0;
    if (!pol_live_enabled())
        return 0;
    struct pol_snapshot *s = snapshot_get();
    int n = snprintf(buf, cap,
                     "# TYPE policy_loaded gauge\npolicy_loaded %d\n"
                     "# TYPE policy_version gauge\npolicy_version %ld\n"
                     "# TYPE policy_hits_total counter\n",
                     s != NULL, s ? s->version : 0);
    if (n < 0 || (size_t) n >= cap) {
        snapshot_put(s);
        return 0;
    }
    for (uint32_t line = 1; s && line < s->nlines; line++) {
        for (int logged = 0; logged < 2; logged++) {
            unsigned long hits = atomic_load(logged ? &s->log_hits[line] : &s->hits[line]);
            if (!hits)
                continue;
            pol_action_t a = (pol_action_t) atomic_load(logged ? &s->line_log_action[line]
                                                               : &s->line_action[line]);
            const char *name = atomic_load(&s->line_policy[line]);
            int w = snprintf(buf + n, cap - (size_t) n,
                             "policy_hits_total{policy=\"%s\",line=\"%u\",action=\"%s%s\"} %lu\n",
                             name ? name : "-", line, logged ? "log-" : "", policy_action_name(a),
                             hits);
            if (w < 0 || (size_t) w >= cap - (size_t) n) {
                buf[n] = 0; /* whole lines only */
                snapshot_put(s);
                return n;
            }
            n += w;
        }
    }
    snapshot_put(s);
    return n;
}
