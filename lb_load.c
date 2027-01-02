/* lb_load.c — see lb_load.h. Everything that arrives here is untrusted. */
#include "lb_load.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define LOAD_MAX 100000 /* percent */

__attribute__((format(printf, 2, 3))) static void why(lbl_result_t *r, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(r->why, sizeof(r->why), fmt, ap);
    va_end(ap);
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int wait_fd(int fd, short ev, long until) {
    for (;;) {
        long left = until - now_ms();
        if (left <= 0)
            return 0;
        struct pollfd p = {.fd = fd, .events = ev};
        int r = poll(&p, 1, (int) left);
        if (r > 0)
            return 1;
        if (r < 0 && errno != EINTR)
            return 0;
    }
}

/* A connected (datagram) or connecting (stream) non-blocking socket; -1 with errno. */
static int dial(const lbl_target_t *t, int type) {
    struct sockaddr_in6 s6 = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t) t->port)};
    struct sockaddr_in s4 = {.sin_family = AF_INET, .sin_port = htons((uint16_t) t->port)};
    int v6 = inet_pton(AF_INET6, t->ip, &s6.sin6_addr) == 1;
    if (!v6 && inet_pton(AF_INET, t->ip, &s4.sin_addr) != 1) {
        errno = EINVAL;
        return -1;
    }
    int fd = socket(v6 ? AF_INET6 : AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    int r = v6 ? connect(fd, (struct sockaddr *) &s6, sizeof(s6))
               : connect(fd, (struct sockaddr *) &s4, sizeof(s4));
    if (r < 0 && errno != EINPROGRESS) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

/* ── Profile ──────────────────────────────────────────────────────────────── */

typedef struct {
    char name[200], labels[300]; /* labels: as written between the braces */
} selector_t;

typedef struct {
    char version[8], user[64], auth[16], load[512], max[512], path[256], tls[8], server_name[256],
        up[512];
} profile_t;

static int profile_read(const lbl_target_t *t, profile_t *p, lbl_result_t *res) {
    memset(p, 0, sizeof(*p));
    const struct {
        const char *word;
        char *out;
        size_t sz;
        int kinds; /* bit per lbl_kind_t */
    } words[] = {
        {"version", p->version, sizeof(p->version), 1},
        {"user", p->user, sizeof(p->user), 3},
        {"auth", p->auth, sizeof(p->auth), 3},
        {"load", p->load, sizeof(p->load), 3},
        {"max", p->max, sizeof(p->max), 3},
        {"path", p->path, sizeof(p->path), 2},
        {"tls", p->tls, sizeof(p->tls), 2},
        {"server_name", p->server_name, sizeof(p->server_name), 2},
        {"up", p->up, sizeof(p->up), 2},
    };
    for (const char *l = t->profile; *l;) {
        size_t n = strcspn(l, "\n");
        const char *s = l, *e = l + n;
        l = e + (*e == '\n');
        while (s < e && isspace((unsigned char) *s))
            s++;
        while (e > s && isspace((unsigned char) e[-1]))
            e--;
        if (s == e || *s == '#')
            continue;
        size_t wl = 0;
        while (s + wl < e && !isspace((unsigned char) s[wl]))
            wl++;
        const char *v = s + wl;
        while (v < e && isspace((unsigned char) *v))
            v++;
        size_t i = 0, nw = sizeof(words) / sizeof(words[0]);
        for (; i < nw; i++)
            if (strlen(words[i].word) == wl && memcmp(words[i].word, s, wl) == 0 &&
                (words[i].kinds & 1 << t->kind))
                break;
        if (i == nw) {
            why(res, "profile: unknown word '%.*s'", (int) (wl > 40 ? 40 : wl), s);
            return 0;
        }
        if (v == e || (size_t) (e - v) >= words[i].sz) {
            why(res, "profile: '%s' has no value, or too long a one", words[i].word);
            return 0;
        }
        for (const char *c = v; c < e; c++)
            if ((unsigned char) *c < ' ' || *c == 0x7f) { /* would end up in a request */
                why(res, "profile: control character in '%s'", words[i].word);
                return 0;
            }
        memcpy(words[i].out, v, (size_t) (e - v));
        words[i].out[e - v] = 0;
    }
    return 1;
}

static int load_of(double value, double max, lbl_result_t *res) {
    if (!isfinite(value) || !isfinite(max) || value < 0 || max <= 0) {
        why(res, "the load is not a usable number");
        return -1;
    }
    double pc = value * 100 / max;
    return pc >= LOAD_MAX ? LOAD_MAX : (int) (pc + 0.5);
}

static int number(const char *s, double *out) {
    char *end;
    *out = strtod(s, &end);
    return end != s && !*end;
}

/* ── BER ──────────────────────────────────────────────────────────────────── */

/* Messages are written from the end, so that each length is known when it is due. */
typedef struct {
    uint8_t b[1400];
    size_t at; /* first octet in use */
    int bad;
} enc_t;

static void enc_init(enc_t *e) {
    e->at = sizeof(e->b);
    e->bad = 0;
}
static size_t enc_len(const enc_t *e) {
    return sizeof(e->b) - e->at;
}
static void put(enc_t *e, const void *p, size_t n) {
    if (e->bad || n > e->at) {
        e->bad = 1;
        return;
    }
    e->at -= n;
    if (n)
        memcpy(e->b + e->at, p, n);
}
/* The header of an element whose contents are all that was written since `mark`. */
static void head(enc_t *e, int tag, size_t mark) {
    size_t n = enc_len(e) - mark;
    uint8_t h[4];
    if (n < 128) {
        h[0] = (uint8_t) tag;
        h[1] = (uint8_t) n;
        put(e, h, 2);
    } else {
        h[0] = (uint8_t) tag;
        h[1] = 0x82;
        h[2] = (uint8_t) (n >> 8);
        h[3] = (uint8_t) n;
        put(e, h, 4);
    }
}
static void put_str(enc_t *e, const void *p, size_t n) {
    size_t m = enc_len(e);
    put(e, p, n);
    head(e, 0x04, m);
}
static void put_int(enc_t *e, uint32_t v) {
    size_t m = enc_len(e);
    uint8_t o;
    do {
        o = (uint8_t) v;
        put(e, &o, 1);
        v >>= 8;
    } while (v);
    if (o & 0x80) {
        o = 0;
        put(e, &o, 1);
    }
    head(e, 0x02, m);
}

typedef struct {
    const uint8_t *p, *end;
} dec_t;

/* Take the next element: its tag, or -1. Its contents go to *in, which is empty, never
 * undefined, if there is none. d and in must differ. */
static int take(dec_t *d, dec_t *in) {
    in->p = in->end = d->end;
    if (d->end - d->p < 2)
        return -1;
    int tag = *d->p++;
    size_t n = *d->p++;
    if (n & 0x80) {
        size_t k = n & 0x7f;
        if (k < 1 || k > 3 || (size_t) (d->end - d->p) < k)
            return -1;
        for (n = 0; k > 0; k--)
            n = n << 8 | *d->p++;
    }
    if (n > (size_t) (d->end - d->p))
        return -1;
    in->p = d->p;
    in->end = d->p + n;
    d->p += n;
    return tag;
}
static int want(dec_t *d, int tag, dec_t *in) {
    return take(d, in) == tag;
}
static size_t dlen(const dec_t *d) {
    return (size_t) (d->end - d->p);
}
static int get_int(dec_t *d, int64_t *v) {
    dec_t in;
    if (!want(d, 0x02, &in) || dlen(&in) < 1 || dlen(&in) > 8)
        return 0;
    uint64_t u = *in.p & 0x80 ? ~(uint64_t) 0 : 0;
    while (in.p < in.end)
        u = u << 8 | *in.p++;
    *v = (int64_t) u;
    return 1;
}

/* ── SNMP ─────────────────────────────────────────────────────────────────── */

#define OID_MAX 128 /* octets */
typedef struct {
    uint8_t b[OID_MAX];
    size_t n;
} oid_t;

/* hrProcessorLoad (RFC 2790): the last minute of each CPU, in percent */
#define OID_CPU "1.3.6.1.2.1.25.3.3.1.2"

static int oid_parse(const char *s, oid_t *o) {
    unsigned long first = 0;
    o->n = 0;
    if (*s == '.')
        s++;
    for (int i = 0;; i++) {
        char *end;
        if (!isdigit((unsigned char) *s))
            return 0;
        errno = 0;
        unsigned long v = strtoul(s, &end, 10);
        if (errno || v > 0xffffffffUL)
            return 0;
        if (i == 0) {
            if (v > 2)
                return 0;
            first = v;
        } else {
            if (i == 1) {
                if (v > 39)
                    return 0;
                v += first * 40;
            }
            uint8_t t[5];
            int n = 0;
            do {
                t[n++] = (uint8_t) (v & 0x7f);
                v >>= 7;
            } while (v);
            if (o->n + (size_t) n > sizeof(o->b))
                return 0;
            while (n-- > 0)
                o->b[o->n++] = (uint8_t) (t[n] | (n ? 0x80 : 0));
        }
        if (!*end)
            return i >= 1;
        if (*end != '.')
            return 0;
        s = end + 1;
    }
}
static int oid_under(const dec_t *o, const oid_t *root) {
    return dlen(o) > root->n && memcmp(o->p, root->b, root->n) == 0;
}

typedef struct {
    int fd;
    long until;
    int v3, priv;
    const char *user;
    const char *community;
    size_t comm_len;
    const EVP_MD *md;
    size_t key_len, mac_len;
    uint8_t auth_ku[EVP_MAX_MD_SIZE], priv_ku[EVP_MAX_MD_SIZE]; /* before localisation */
    uint8_t auth_kl[EVP_MAX_MD_SIZE], priv_kl[EVP_MAX_MD_SIZE];
    uint8_t engine[32];
    size_t engine_len;
    uint32_t boots, time;
    lbl_result_t *res;
} snmp_t;

/* Password to key (RFC 3414 A.2, RFC 7860): the hash of a megabyte of it. */
static int snmp_ku(const EVP_MD *md, const char *pw, size_t pl, uint8_t *out) {
    uint8_t block[64];
    size_t at = 0;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c && EVP_DigestInit_ex(c, md, NULL) == 1;
    for (int i = 0; ok && i < 1048576 / 64; i++) {
        for (size_t j = 0; j < sizeof(block); j++) {
            block[j] = (uint8_t) pw[at];
            at = at + 1 == pl ? 0 : at + 1;
        }
        ok = EVP_DigestUpdate(c, block, sizeof(block)) == 1;
    }
    ok = ok && EVP_DigestFinal_ex(c, out, NULL) == 1;
    EVP_MD_CTX_free(c);
    OPENSSL_cleanse(block, sizeof(block));
    return ok;
}
static int snmp_localise(const snmp_t *s, const uint8_t *ku, uint8_t *kl) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c && EVP_DigestInit_ex(c, s->md, NULL) == 1 &&
             EVP_DigestUpdate(c, ku, s->key_len) == 1 &&
             EVP_DigestUpdate(c, s->engine, s->engine_len) == 1 &&
             EVP_DigestUpdate(c, ku, s->key_len) == 1 && EVP_DigestFinal_ex(c, kl, NULL) == 1;
    EVP_MD_CTX_free(c);
    return ok;
}

/* AES-128 in CFB mode (RFC 3826). */
static int snmp_aes(const snmp_t *s, int enc, uint32_t boots, uint32_t tm, const uint8_t salt[8],
                    const uint8_t *in, size_t n, uint8_t *out) {
    uint8_t iv[16];
    for (int i = 0; i < 4; i++) {
        iv[i] = (uint8_t) (boots >> (24 - 8 * i));
        iv[4 + i] = (uint8_t) (tm >> (24 - 8 * i));
    }
    memcpy(iv + 8, salt, 8);
    int l = 0;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int ok = c && EVP_CipherInit_ex(c, EVP_aes_128_cfb128(), NULL, s->priv_kl, iv, enc) == 1 &&
             EVP_CipherUpdate(c, out, &l, in, (int) n) == 1 && (size_t) l == n;
    EVP_CIPHER_CTX_free(c);
    return ok;
}

/* A request for what is at or after `oid`; NULL oid: the version 3 discovery. */
static int snmp_build(snmp_t *s, enc_t *e, int pdu, const oid_t *oid, uint32_t id) {
    enc_init(e);
    if (oid) {
        static const uint8_t null[2] = {0x05, 0};
        put(e, null, 2);
        size_t m = enc_len(e);
        put(e, oid->b, oid->n);
        head(e, 0x06, m);
        head(e, 0x30, 0);
    }
    head(e, 0x30, 0);
    put_int(e, pdu == 0xa5 ? 32 : 0); /* GETBULK: max-repetitions */
    put_int(e, 0);
    put_int(e, id);
    head(e, pdu, 0);
    if (!s->v3) {
        put_str(e, s->community, s->comm_len);
        put_int(e, 1);
        head(e, 0x30, 0);
        return !e->bad;
    }
    put_str(e, "", 0); /* contextName */
    put_str(e, s->engine, oid ? s->engine_len : 0);
    head(e, 0x30, 0);
    const int sec = oid != NULL;
    uint8_t salt[8] = {0}, zero[EVP_MAX_MD_SIZE] = {0};
    if (sec && s->priv) {
        size_t n = enc_len(e);
        if (e->bad || RAND_bytes(salt, sizeof(salt)) != 1 ||
            !snmp_aes(s, 1, s->boots, s->time, salt, e->b + e->at, n, e->b + e->at))
            return 0;
        head(e, 0x04, 0);
    }
    /* security parameters */
    size_t m = enc_len(e);
    put_str(e, salt, sec && s->priv ? 8 : 0);
    put(e, zero, sec ? s->mac_len : 0);
    size_t mac = enc_len(e);
    head(e, 0x04, mac - (sec ? s->mac_len : 0));
    put_str(e, s->user, sec ? strlen(s->user) : 0);
    put_int(e, sec ? s->time : 0);
    put_int(e, sec ? s->boots : 0);
    put_str(e, s->engine, sec ? s->engine_len : 0);
    head(e, 0x30, m);
    head(e, 0x04, m);
    /* header data */
    m = enc_len(e);
    uint8_t flags = (uint8_t) (4 | (sec ? 1 | (s->priv ? 2 : 0) : 0));
    put_int(e, 3); /* USM */
    put_str(e, &flags, 1);
    put_int(e, 65507);
    put_int(e, id);
    head(e, 0x30, m);
    put_int(e, 3);
    head(e, 0x30, 0);
    if (e->bad)
        return 0;
    if (sec) {
        uint8_t h[EVP_MAX_MD_SIZE];
        if (!HMAC(s->md, s->auth_kl, (int) s->key_len, e->b + e->at, enc_len(e), h, NULL))
            return 0;
        memcpy(e->b + sizeof(e->b) - mac, h, s->mac_len);
    }
    return 1;
}

typedef struct {
    int tag, authentic;
    dec_t binds;
    dec_t engine;
    int64_t boots, time, error;
} reply_t;

/* Open an answer; `buf` is changed (MAC blanked, decrypted). 0: not one to request id. */
static int snmp_open(snmp_t *s, uint8_t *buf, size_t n, uint32_t id, uint8_t *plain, reply_t *r) {
    dec_t d = {buf, buf + n}, m, x, h, u, user, mac, salt, pdu;
    int64_t v;
    memset(r, 0, sizeof(*r));
    if (!want(&d, 0x30, &m))
        return 0;
    d.end = m.end; /* without what may follow the message */
    if (!get_int(&m, &v) || v != (s->v3 ? 3 : 1))
        return 0;
    if (!s->v3) {
        if (!want(&m, 0x04, &x))
            return 0;
    } else {
        int64_t size, model;
        if (!want(&m, 0x30, &h) || !get_int(&h, &v) || v != (int64_t) id || !get_int(&h, &size) ||
            !want(&h, 0x04, &x) || dlen(&x) != 1 || !get_int(&h, &model) || model != 3)
            return 0;
        const int flags = *x.p;
        if (!want(&m, 0x04, &x) || !want(&x, 0x30, &u) || !want(&u, 0x04, &r->engine) ||
            !get_int(&u, &r->boots) || !get_int(&u, &r->time) || !want(&u, 0x04, &user) ||
            !want(&u, 0x04, &mac) || !want(&u, 0x04, &salt))
            return 0;
        if (flags & 1) {
            uint8_t got[EVP_MAX_MD_SIZE], h2[EVP_MAX_MD_SIZE];
            if (dlen(&mac) != s->mac_len || !s->engine_len)
                return 0;
            memcpy(got, mac.p, s->mac_len);
            memset(buf + (mac.p - buf), 0, s->mac_len);
            if (!HMAC(s->md, s->auth_kl, (int) s->key_len, buf, (size_t) (d.end - buf), h2, NULL) ||
                CRYPTO_memcmp(got, h2, s->mac_len) != 0)
                return 0;
            r->authentic = 1;
        }
        if (flags & 2) {
            if (!r->authentic || !s->priv || dlen(&salt) != 8 || !want(&m, 0x04, &x) ||
                !snmp_aes(s, 0, (uint32_t) r->boots, (uint32_t) r->time, salt.p, x.p, dlen(&x),
                          plain))
                return 0;
            m.end = plain + dlen(&x);
            m.p = plain;
            r->authentic = 2;
        }
        if (!want(&m, 0x30, &x) || !want(&x, 0x04, &h) || !want(&x, 0x04, &h))
            return 0;
        m = x;
    }
    if ((r->tag = take(&m, &pdu)) < 0)
        return 0;
    int64_t rid, index;
    if (!get_int(&pdu, &rid) || !get_int(&pdu, &r->error) || !get_int(&pdu, &index) ||
        !want(&pdu, 0x30, &r->binds))
        return 0;
    return r->tag == 0xa8 ? s->v3 : r->tag == 0xa2 && rid == (int64_t) id;
}

/* Send, and wait for the answer; again halfway to what is left of the time. */
static int snmp_ask(snmp_t *s, int pdu, const oid_t *oid, uint8_t *buf, size_t bufsz,
                    uint8_t *plain, reply_t *r) {
    uint32_t id;
    enc_t e;
    if (RAND_bytes((uint8_t *) &id, sizeof(id)) != 1)
        return 0;
    id &= 0x7fffffff;
    if (!snmp_build(s, &e, pdu, oid, id)) {
        why(s->res, "cannot build the request");
        return 0;
    }
    const long start = now_ms();
    for (int try = 0; try < 2; try++) {
        long until = try ? s->until : start + (s->until - start) / 2;
        if (send(s->fd, e.b + e.at, enc_len(&e), 0) < 0)
            break;
        while (wait_fd(s->fd, POLLIN, until)) {
            ssize_t n = recv(s->fd, buf, bufsz, 0);
            if (n < 0 && (errno == EAGAIN || errno == EINTR))
                continue;
            if (n < 0) {
                why(s->res, "no answer: %s", strerror(errno));
                return 0;
            }
            if (snmp_open(s, buf, (size_t) n, id, plain, r))
                return 1;
        }
    }
    why(s->res, "no answer%s",
        !s->v3           ? ", or the community is wrong"
        : oid && s->priv ? "; some agents say nothing if the privacy password is wrong"
                         : "");
    return 0;
}

/* Which usmStats counter a Report names: 1.3.6.1.6.3.15.1.1.N.0; 0 = none. */
static int snmp_report(const reply_t *r) {
    static const uint8_t usm[] = {0x2b, 6, 1, 6, 3, 15, 1, 1};
    dec_t b = r->binds, v, o;
    if (r->tag != 0xa8 || !want(&b, 0x30, &v) || !want(&v, 0x06, &o) || dlen(&o) != 10 ||
        memcmp(o.p, usm, sizeof(usm)) != 0)
        return 0;
    return o.p[8];
}

static int snmp_discover(snmp_t *s, uint8_t *buf, size_t sz, uint8_t *plain) {
    reply_t r;
    if (!snmp_ask(s, 0xa0, NULL, buf, sz, plain, &r))
        return 0;
    size_t n = dlen(&r.engine);
    if (n < 5 || n > sizeof(s->engine) || r.boots < 0 || r.boots > 0x7fffffff || r.time < 0 ||
        r.time > 0x7fffffff) {
        why(s->res, "the agent gives no usable engine id");
        return 0;
    }
    memcpy(s->engine, r.engine.p, n);
    s->engine_len = n;
    s->boots = (uint32_t) r.boots;
    s->time = (uint32_t) r.time;
    if (!snmp_localise(s, s->auth_ku, s->auth_kl) ||
        (s->priv && !snmp_localise(s, s->priv_ku, s->priv_kl))) {
        why(s->res, "cannot derive the keys");
        return 0;
    }
    return 1;
}

static int snmp_get(snmp_t *s, int pdu, const oid_t *oid, uint8_t *buf, size_t sz, uint8_t *plain,
                    reply_t *r) {
    static const char *const reports[] = {"refused",
                                          "the agent does not offer this security level",
                                          "the agent's clock does not agree",
                                          "the agent does not know the user",
                                          "the agent changed its engine id",
                                          "the authentication password or protocol is wrong",
                                          "the privacy password is wrong"};
    for (int try = 0; try < 2; try++) {
        if (!snmp_ask(s, pdu, oid, buf, sz, plain, r))
            return 0;
        if (r->tag != 0xa8) {
            if (s->v3 && r->authentic < (s->priv ? 2 : 1)) {
                why(s->res, "the answer is not protected as the request was");
                return 0;
            }
            return 1;
        }
        int k = snmp_report(r);
        if (k == 2 && r->authentic && !try && r->boots >= 0 && r->boots <= 0x7fffffff &&
            r->time >= 0 && r->time <= 0x7fffffff) { /* RFC 3414 section 4: now it is known */
            s->boots = (uint32_t) r->boots;
            s->time = (uint32_t) r->time;
            continue;
        }
        why(s->res, "%s", reports[k >= 1 && k <= 6 ? k : 0]);
        return 0;
    }
    return 0;
}

/* The value of one binding, if it is a number (or a text that is one, like laLoad). */
static int snmp_number(int tag, dec_t v, double *out) {
    if (tag == 0x04) {
        char t[32];
        if (dlen(&v) >= sizeof(t))
            return 0;
        memcpy(t, v.p, dlen(&v));
        t[dlen(&v)] = 0;
        return number(t, out);
    }
    /* INTEGER, Counter32, Gauge32, TimeTicks, Counter64 */
    if ((tag != 0x02 && tag != 0x41 && tag != 0x42 && tag != 0x43 && tag != 0x46) || dlen(&v) < 1 ||
        dlen(&v) > 9)
        return 0;
    double d = tag == 0x02 && *v.p & 0x80 ? -1 : 0;
    for (; v.p < v.end; v.p++)
        d = d * 256 + *v.p;
    *out = d;
    return 1;
}

static void snmp_probe(const lbl_target_t *t, const profile_t *p, lbl_result_t *res) {
    static const struct {
        const char *name;
        const EVP_MD *(*md)(void);
        size_t mac;
    } auths[] = {{"sha", EVP_sha1, 12},
                 {"sha224", EVP_sha224, 16},
                 {"sha256", EVP_sha256, 24},
                 {"sha384", EVP_sha384, 32},
                 {"sha512", EVP_sha512, 48}};
    snmp_t s = {.fd = -1, .res = res, .v3 = strcmp(p->version, "2c") != 0, .user = p->user};
    oid_t root, at;
    double max = 100, sum = 0;
    int count = 0;
    uint8_t *buf = NULL, *plain = NULL;
    const size_t sz = 65536;

    if (p->version[0] && s.v3 && strcmp(p->version, "3") != 0) {
        why(res, "profile: version is 3 or 2c");
        return;
    }
    if (!oid_parse(p->load[0] ? p->load : OID_CPU, &root)) {
        why(res, "profile: load is not an OID");
        return;
    }
    if (p->max[0] && (!number(p->max, &max) || !(max > 0))) {
        why(res, "profile: max is not a number above 0");
        return;
    }
    if (!t->secret[0]) {
        why(res, "no credentials");
        return;
    }
    if (!s.v3) {
        s.community = t->secret;
        s.comm_len = strcspn(t->secret, "\r\n");
        if (s.comm_len > 255) {
            why(res, "the community is too long");
            return;
        }
    } else {
        const char *a = p->auth[0] ? p->auth : "sha256";
        size_t i = 0;
        while (i < sizeof(auths) / sizeof(auths[0]) && strcmp(a, auths[i].name) != 0)
            i++;
        if (i == sizeof(auths) / sizeof(auths[0]) || !p->user[0] || strlen(p->user) > 32) {
            why(res, "profile: %s",
                p->user[0] && strlen(p->user) <= 32
                    ? "auth is sha, sha224, sha256, sha384 or sha512"
                    : "version 3 needs a user, of 32 octets at most");
            return;
        }
        s.md = auths[i].md();
        s.key_len = (size_t) EVP_MD_get_size(s.md);
        s.mac_len = auths[i].mac;
        size_t al = strcspn(t->secret, "\r\n");
        const char *pp = t->secret + al;
        pp += strspn(pp, "\r\n");
        size_t pl = strcspn(pp, "\r\n");
        s.priv = pl > 0;
        if (al < 8 || (s.priv && pl < 8)) {
            why(res, "SNMPv3 passwords have 8 characters or more");
            return;
        }
        if (!snmp_ku(s.md, t->secret, al, s.auth_ku) ||
            (s.priv && !snmp_ku(s.md, pp, pl, s.priv_ku))) {
            why(res, "cannot derive the keys");
            goto out;
        }
    }
    buf = malloc(sz);
    plain = malloc(sz);
    s.fd = dial(t, SOCK_DGRAM);
    if (!buf || !plain || s.fd < 0) {
        why(res, "cannot ask: %s", strerror(errno));
        goto out;
    }
    s.until = now_ms() + t->timeout_ms;
    if (s.v3 && !snmp_discover(&s, buf, sz, plain))
        goto out;
    /* Walk the subtree; 32 values a time, 256 at most. */
    at = root;
    int more = 1;
    for (int i = 0; i < 8 && more; i++) {
        reply_t r;
        if (!snmp_get(&s, 0xa5, &at, buf, sz, plain, &r))
            goto out;
        more = 0;
        dec_t vb, o, v;
        while (want(&r.binds, 0x30, &vb) && want(&vb, 0x06, &o) && oid_under(&o, &root)) {
            double d;
            int tag = take(&vb, &v);
            if (snmp_number(tag, v, &d)) {
                sum += d;
                count++;
            }
            more = dlen(&o) <= sizeof(at.b) && (dlen(&o) != at.n || memcmp(o.p, at.b, at.n) != 0);
            if (!more)
                break; /* an agent that runs in circles */
            at.n = dlen(&o);
            memcpy(at.b, o.p, at.n);
        }
        if (r.binds.p < r.binds.end || r.error)
            more = 0; /* the walk left the subtree */
    }
    if (!count) { /* the OID may be that of the value itself */
        reply_t r;
        dec_t vb, o, v;
        double d;
        if (!snmp_get(&s, 0xa0, &root, buf, sz, plain, &r))
            goto out;
        if (!r.error && want(&r.binds, 0x30, &vb) && want(&vb, 0x06, &o)) {
            int tag = take(&vb, &v);
            if (snmp_number(tag, v, &d)) {
                sum = d;
                count = 1;
            }
        }
    }
    if (count)
        res->load = load_of(sum / count, max, res);
    else
        why(res, "the agent has no number at this OID, or does not show it to us");
out:
    if (s.fd >= 0)
        close(s.fd);
    free(buf);
    free(plain);
    OPENSSL_cleanse(&s, sizeof(s));
}

/* ── Prometheus ───────────────────────────────────────────────────────────── */

static int name_len(const char *s) {
    int n = 0;
    if (!isalpha((unsigned char) s[0]) && s[0] != '_' && s[0] != ':')
        return 0;
    while (isalnum((unsigned char) s[n]) || s[n] == '_' || s[n] == ':')
        n++;
    return n;
}

/* Next label="value" of a list; *s moves behind it. 1, 0 at the end, -1 if malformed.
 * The value stays as it is written, with its escapes. */
static int label_next(const char **s, const char **n, int *nl, const char **v, int *vl) {
    const char *p = *s + strspn(*s, " \t,");
    if (!*p || *p == '}') {
        *s = p;
        return 0;
    }
    *n = p;
    *nl = name_len(p);
    p += *nl;
    p += strspn(p, " \t");
    if (!*nl || *p++ != '=')
        return -1;
    p += strspn(p, " \t");
    if (*p++ != '"')
        return -1;
    *v = p;
    while (*p && *p != '"')
        p += *p == '\\' && p[1] ? 2 : 1;
    if (*p != '"')
        return -1;
    *vl = (int) (p - *v);
    *s = p + 1;
    return 1;
}

static int selector_parse(const char *s, selector_t *o) {
    int n = name_len(s), r;
    memset(o, 0, sizeof(*o));
    if (!n || (size_t) n >= sizeof(o->name))
        return 0;
    memcpy(o->name, s, (size_t) n);
    s += n;
    s += strspn(s, " \t");
    if (!*s)
        return 1;
    if (*s++ != '{')
        return 0;
    const char *from = s, *ln, *lv;
    int nl, vl;
    while ((r = label_next(&s, &ln, &nl, &lv, &vl)) > 0)
        ;
    if (r < 0 || *s != '}' || s[1] || (size_t) (s - from) >= sizeof(o->labels))
        return 0;
    memcpy(o->labels, from, (size_t) (s - from));
    return 1;
}

typedef struct {
    selector_t sel;
    int on, count;
    double sum;
} series_t;

/* Add the sample on this line if the selector picks it. */
static void sample(const char *l, series_t *w) {
    int n = name_len(l);
    if (!w->on || !n || (size_t) n != strlen(w->sel.name) ||
        memcmp(l, w->sel.name, (size_t) n) != 0)
        return;
    l += n;
    l += strspn(l, " \t");
    const char *labels = "", *ln, *lv;
    int nl, vl, r;
    if (*l == '{') {
        labels = ++l;
        while ((r = label_next(&l, &ln, &nl, &lv, &vl)) > 0)
            ;
        if (r < 0 || *l++ != '}')
            return;
    }
    const char *want_l = w->sel.labels;
    while (label_next(&want_l, &ln, &nl, &lv, &vl) > 0) {
        const char *s = labels, *hn, *hv;
        int hnl, hvl, found = 0;
        while (!found && label_next(&s, &hn, &hnl, &hv, &hvl) > 0)
            found = hnl == nl && memcmp(hn, ln, (size_t) nl) == 0 && hvl == vl &&
                    memcmp(hv, lv, (size_t) vl) == 0;
        if (!found)
            return;
    }
    char *end;
    double d = strtod(l, &end);
    if (end == l)
        return;
    w->sum += d;
    w->count++;
}

typedef struct {
    int fd;
    SSL *ssl;
    long until;
} conn_t;

/* One step of SSL_connect, SSL_read or SSL_write: wait as it asks. 0 = give up. */
static int tls_wait(conn_t *c, int r) {
    int e = SSL_get_error(c->ssl, r);
    if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
        return 0;
    return wait_fd(c->fd, e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, c->until);
}

/* Octets read, 0 at the end, -1 on failure or timeout. */
static int conn_read(conn_t *c, char *b, int n) {
    for (;;) {
        if (c->ssl) {
            ERR_clear_error();
            int r = SSL_read(c->ssl, b, n);
            if (r > 0)
                return r;
            if (SSL_get_error(c->ssl, r) == SSL_ERROR_ZERO_RETURN)
                return 0;
            if (!tls_wait(c, r))
                return -1;
        } else {
            ssize_t r = recv(c->fd, b, (size_t) n, 0);
            if (r >= 0)
                return (int) r;
            if ((errno != EAGAIN && errno != EINTR) || !wait_fd(c->fd, POLLIN, c->until))
                return -1;
        }
    }
}
static int conn_write(conn_t *c, const char *b, int n) {
    while (n > 0) {
        int r;
        if (c->ssl) {
            ERR_clear_error();
            r = SSL_write(c->ssl, b, n);
            if (r <= 0) {
                if (!tls_wait(c, r))
                    return 0;
                continue;
            }
        } else {
            r = (int) send(c->fd, b, (size_t) n, MSG_NOSIGNAL);
            if (r < 0) {
                if ((errno != EAGAIN && errno != EINTR) || !wait_fd(c->fd, POLLOUT, c->until))
                    return 0;
                continue;
            }
        }
        b += r;
        n -= r;
    }
    return 1;
}

static SSL_CTX *tls_ctx(const char *ca_pem) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
        return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    int n = 0;
    if (ca_pem[0]) {
        BIO *b = BIO_new_mem_buf(ca_pem, -1);
        X509 *x;
        while (b && (x = PEM_read_bio_X509(b, NULL, NULL, NULL))) {
            n += X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), x) == 1;
            X509_free(x);
        }
        BIO_free(b);
        ERR_clear_error();
    } else {
        n = SSL_CTX_set_default_verify_paths(ctx) == 1;
    }
    if (!n) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

/* The page, line by line. Returns the HTTP status; 0 if there was no whole page. */
static int page_read(conn_t *c, series_t *w, int nw) {
    enum { LINE = 16384, PAGE = 16 << 20 };
    char *b = malloc(LINE + 1);
    int have = 0, status = 0, body = 0, skip = 0, done = 0;
    long total = 0, used = 0, size = -1; /* size: of header and body, if it was announced */
    while (b && !done) {
        int r = conn_read(c, b + have, LINE - have);
        if (r <= 0) {
            /* some close TLS without a word: fine if all that was announced is here */
            if (r < 0 || (size >= 0 && total < size))
                body = 0;
            done = 1;
            r = 0;
        }
        if ((total += r) > PAGE) {
            body = 0;
            break;
        }
        have += r;
        b[have] = 0;
        char *l = b;
        while (l < b + have) {
            char *nl = memchr(l, '\n', (size_t) (b + have - l));
            if (!nl && !done)
                break;
            char *next = nl ? nl + 1 : b + have;
            if (nl)
                *nl = 0;
            size_t n = strlen(l);
            if (n && l[n - 1] == '\r')
                l[n - 1] = 0;
            used += next - l;
            if (!status) {
                if (strncmp(l, "HTTP/1.", 7) != 0 || strlen(l) < 12 || l[8] != ' ')
                    goto out;
                status = atoi(l + 9);
                if (status < 100 || status > 599)
                    status = 0;
                if (status != 200)
                    goto out;
            } else if (!body) {
                if (strncasecmp(l, "Content-Length:", 15) == 0) {
                    size = strtol(l + 15, NULL, 10);
                    size = size < 0 || size > PAGE ? -1 : size;
                }
                if (!*l && !skip) {
                    body = 1;
                    size = size >= 0 ? size + used : -1;
                }
            } else if (!skip && *l != '#') {
                for (int i = 0; i < nw; i++)
                    sample(l, &w[i]);
            }
            skip = 0;
            l = next;
            if (body && size >= 0 && total >= size)
                done = 1; /* so the last line needs no end */
        }
        have = (int) (b + have - l);
        memmove(b, l, (size_t) have);
        if (have == LINE) { /* longer than any line we want: drop it */
            used += have;
            have = 0;
            skip = 1;
        }
    }
    if (status == 200 && !body)
        status = 0;
out:
    free(b);
    return status;
}

static void prom_probe(const lbl_target_t *t, const profile_t *p, lbl_result_t *res) {
    enum { LOAD, MAX, UP };
    series_t w[3];
    memset(w, 0, sizeof(w));
    double max = 100;
    const int node = !p->load[0] && !p->up[0]; /* node_exporter: load average by CPU */
    const int tls = strcmp(p->tls, "off") != 0;
    const char *path = p->path[0] ? p->path : "/metrics";
    const char *load = node ? "node_load1" : p->load;
    const char *cap = node && !p->max[0] ? "node_cpu_seconds_total{mode=\"idle\"}" : p->max;
    const int noauth = strcmp(p->auth, "none") == 0;

    if (tls && p->tls[0] && strcmp(p->tls, "on") != 0) {
        why(res, "profile: tls is on or off");
        return;
    }
    if (p->auth[0] && !noauth) {
        why(res, "profile: auth can only be none");
        return;
    }
    if (path[0] != '/' || strchr(path, ' ')) {
        why(res, "profile: path starts with / and has no spaces");
        return;
    }
    if (load[0] && !(w[LOAD].on = selector_parse(load, &w[LOAD].sel))) {
        why(res, "profile: load is not a metric");
        return;
    }
    if (cap[0] && !number(cap, &max) && !(w[MAX].on = selector_parse(cap, &w[MAX].sel))) {
        why(res, "profile: max is neither a number nor a metric");
        return;
    }
    if (p->up[0] && !(w[UP].on = selector_parse(p->up, &w[UP].sel))) {
        why(res, "profile: up is not a metric");
        return;
    }
    size_t sl = strcspn(t->secret, "\r\n");
    if (!noauth && !sl) {
        why(res, "no credentials, and the profile does not say auth none");
        return;
    }

    char req[4096], auth[2048] = "";
    conn_t c = {.fd = -1};
    SSL_CTX *ctx = NULL;
    if (!noauth && p->user[0]) {
        char up[512], b64[700];
        int n = snprintf(up, sizeof(up), "%s:%.*s", p->user, (int) sl, t->secret);
        if (n < 0 || n >= (int) sizeof(up)) {
            why(res, "the password is too long");
            goto out;
        }
        EVP_EncodeBlock((uint8_t *) b64, (const uint8_t *) up, n);
        snprintf(auth, sizeof(auth), "Authorization: Basic %s\r\n", b64);
        OPENSSL_cleanse(up, sizeof(up));
        OPENSSL_cleanse(b64, sizeof(b64));
    } else if (!noauth) {
        for (size_t i = 0; i < sl; i++)
            if (t->secret[i] <= ' ' || t->secret[i] == 0x7f || sl > 1900) {
                why(res, "the token is too long, or has characters that no token has");
                goto out;
            }
        snprintf(auth, sizeof(auth), "Authorization: Bearer %.*s\r\n", (int) sl, t->secret);
    }
    const int v6 = strchr(t->ip, ':') != NULL;
    char ipb[64];
    snprintf(ipb, sizeof(ipb), v6 ? "[%s]" : "%s", t->ip);
    const char *sni = p->server_name[0] ? p->server_name : t->name;
    const char *host = sni[0] == '*' ? ipb : sni;
    int rl = snprintf(req, sizeof(req),
                      "GET %s HTTP/1.0\r\nHost: %s:%d\r\nUser-Agent: dnsd\r\n"
                      "Accept: text/plain;version=0.0.4\r\n%sConnection: close\r\n\r\n",
                      path, host, t->port, auth);
    if (rl < 0 || rl >= (int) sizeof(req)) {
        why(res, "the request is too long");
        goto out;
    }

    c.until = now_ms() + t->timeout_ms;
    c.fd = dial(t, SOCK_STREAM);
    int err = errno;
    if (c.fd >= 0) {
        socklen_t el = sizeof(err);
        if (!wait_fd(c.fd, POLLOUT, c.until))
            err = ETIMEDOUT;
        else if (getsockopt(c.fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0)
            err = errno;
    }
    if (c.fd < 0 || err) {
        why(res, "cannot connect: %s", strerror(err));
        /* EMFILE and the like are our trouble, not the server's */
        if (w[UP].on && err != EMFILE && err != ENFILE && err != ENOMEM && err != ENOBUFS &&
            err != EAFNOSUPPORT && err != EINVAL)
            res->up = 0;
        goto out;
    }
    if (tls) {
        if (!(ctx = tls_ctx(t->ca_pem)) || !(c.ssl = SSL_new(ctx)) ||
            SSL_set_fd(c.ssl, c.fd) != 1) {
            why(res, "TLS: no CA certificates to check the server with");
            goto out;
        }
        X509_VERIFY_PARAM *vp = SSL_get0_param(c.ssl);
        X509_VERIFY_PARAM_set_hostflags(vp, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (sni[0] == '*') {
            X509_VERIFY_PARAM_set1_ip_asc(vp, t->ip);
        } else if (X509_VERIFY_PARAM_set1_host(vp, sni, 0) != 1 ||
                   SSL_set_tlsext_host_name(c.ssl, sni) != 1) {
            why(res, "TLS: the server name is not usable");
            goto out;
        }
        int r;
        ERR_clear_error();
        while ((r = SSL_connect(c.ssl)) != 1)
            if (!tls_wait(&c, r)) {
                long v = SSL_get_verify_result(c.ssl);
                if (v != X509_V_OK) {
                    why(res, "TLS: %s", X509_verify_cert_error_string(v));
                } else {
                    why(res, "TLS: no handshake");
                    res->up = w[UP].on ? 0 : -1;
                }
                goto out;
            }
    }
    int status = conn_write(&c, req, rl) ? page_read(&c, w, 3) : 0;
    if (status != 200) {
        if (status == 401 || status == 403) {
            why(res, "the server refuses our credentials (%d)", status);
            goto out; /* that says nothing about the application */
        }
        if (status)
            why(res, "HTTP status %d", status);
        else
            why(res, "no whole page within the timeout");
        res->up = w[UP].on ? 0 : -1;
        goto out;
    }
    if (w[UP].on) {
        res->up = w[UP].count && w[UP].sum > 0; /* not for NaN */
        if (!res->up)
            why(res, w[UP].count ? "%s says so" : "%s is not on the page", w[UP].sel.name);
    }
    if (w[LOAD].on) {
        const series_t *miss = !w[LOAD].count               ? &w[LOAD]
                               : w[MAX].on && !w[MAX].count ? &w[MAX]
                                                            : NULL;
        if (miss) {
            if (!res->why[0])
                why(res, "%s is not on the page", miss->sel.name);
        } else {
            if (w[MAX].on)
                max = node ? w[MAX].count : w[MAX].sum;
            lbl_result_t tmp = *res;
            res->load = load_of(w[LOAD].sum, max, &tmp);
            if (!res->why[0])
                memcpy(res->why, tmp.why, sizeof(res->why));
        }
    }
out:
    OPENSSL_cleanse(req, sizeof(req));
    OPENSSL_cleanse(auth, sizeof(auth));
    SSL_free(c.ssl);
    SSL_CTX_free(ctx);
    if (c.fd >= 0)
        close(c.fd);
    ERR_clear_error();
}

void lbl_probe(const lbl_target_t *t, lbl_result_t *res) {
    profile_t p;
    res->load = res->up = -1;
    res->why[0] = 0;
    if (!profile_read(t, &p, res))
        return;
    if (t->kind == LBL_SNMP)
        snmp_probe(t, &p, res);
    else
        prom_probe(t, &p, res);
}
