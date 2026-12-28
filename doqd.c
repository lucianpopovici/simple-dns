/* doqd.c — DNS-over-QUIC (RFC 9250) sidecar.
 *
 * Terminates QUIC/UDP 853 and relays the framed DNS message to dnsd's
 * loopback DNS port (UDP, TCP retry when dnsd's reply is truncated) — the
 * exact pattern apid already uses for DoH (libdnswire dns_relay_loopback,
 * with a PROXY v2 header carrying the QUIC peer's address).
 * doqd never parses the DNS payload itself; it only understands RFC 9250's
 * stream framing (a 2-octet length prefix, identical to DoT/TCP framing).
 *
 * Why a separate sidecar, not inside dnsd: dnsd is the trusted core holding
 * DNSSEC signing keys and the TSIG secret (CLAUDE.md "the authoritative
 * daemon ... stays small"). A QUIC/TLS state machine is a large untrusted-
 * input surface; a bug in it must not be a bug in the signer. doqd only
 * forwards opaque bytes over loopback, so it can at worst DoS the DoQ
 * transport, never forge an answer or touch a key.
 *
 * OpenSSL version: doqd needs OpenSSL >= 4.0. The server-side QUIC API
 * (SSL_new_listener/SSL_accept_connection/SSL_accept_stream) exists from 3.5,
 * SSL_get_peer_addr (the client's address, for dnsd) only from 4.0. This raises
 * the floor for *this one binary only* — dnsd/apid/certd/resolverd still
 * build against OpenSSL 3.0+. See the doqd-ossl-sanity Makefile check.
 *
 * Config (Valkey, read-only — doqd writes nothing):
 *   config:doq_enabled          "1" to start (default 0 — never on by accident)
 *   config:doq_port             UDP listen port (default 8853 in dev; 853 in prod)
 *   config:doq_dns_port         dnsd's loopback DNS port (default 5353 in dev)
 *   config:doq_max_conns        in-flight connection cap (default 1024)
 *   config:doq_max_streams      streams being answered, all connections
 *                               together (default 2048)
 * Listens on IPv4 and IPv6, one socket each.
 * TLS material: cert:current (written by certd), falling back to
 * config:tls_cert_pem/config:tls_key_pem — same contract as dnsd/apid.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <pthread.h>
#include <syslog.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/quic.h>

#include "dns_wire.h"
#include "sandbox.h"

#define MAX_PEM 65536
#define DOQ_MAX_MSG 65535 /* a DNS message's own 16-bit length ceiling */

/* RFC 9250 §4.3 application error codes — named once, no bare literals at
 * the close-stream/close-connection call sites (CLAUDE.md code-style rule). */
#define DOQ_NO_ERROR 0x0
#define DOQ_INTERNAL_ERROR 0x1
#define DOQ_PROTOCOL_ERROR 0x2
#define DOQ_REQUEST_CANCELLED 0x3
#define DOQ_EXCESSIVE_LOAD 0x4
#define DOQ_ERROR_UNSPECIFIED 0x5

#define DOQ_MAX_STREAMS_PER_CONN 16 /* answered in parallel (RFC 9250 §5.6) */
#define DOQ_MAX_STREAMS_DEFAULT 2048
#define DOQ_STREAM_READ_MS 5000 /* from accept; not restarted by each byte */
#define DOQ_STREAM_WRITE_MS 5000

/* ── Logging ─────────────────────────────────────────────────────────────── */
static void dns_log(int level, const char *fmt, ...) {
    static const char *names[] = {"EMERG",   "ALERT",  "CRIT", "ERR",
                                  "WARNING", "NOTICE", "INFO", "DEBUG"};
    char ts[32];
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tm);
    fprintf(stderr, "%s [%-6s] ", ts, level >= 0 && level <= 7 ? names[level] : "?");
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

/* ── Config / state ──────────────────────────────────────────────────────── */
static char g_valkey_host[256] = "127.0.0.1";
static int g_valkey_port = 6379;
static char g_valkey_pass[256] = "";
static int g_doq_enabled = 0;
static int g_doq_port = 8853;
static int g_dns_port = 5353; /* dnsd's UDP/TCP port on loopback */
static int g_doq_max_conns = 1024;
static char g_tls_cert_pem[MAX_PEM] = "";
static char g_tls_key_pem[MAX_PEM] = "";
static SSL_CTX *g_doq_ctx = NULL;
/* The certificate every new connection is given (doq_cert_cb). */
typedef struct {
    X509 *leaf;
    EVP_PKEY *key;
    STACK_OF(X509) * chain;
} doq_cert_t;
static doq_cert_t g_cert; /* guarded by g_tls_mutex */
static int g_doq_max_streams = DOQ_MAX_STREAMS_DEFAULT;
static int g_stream_count = 0; /* guarded by g_conn_count_mutex */
static pthread_mutex_t g_tls_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_conn_count_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_conn_count = 0;

static const char *cfgenv(const char *k, const char *def) {
    const char *v = getenv(k);
    return v ? v : def;
}

/* ── Valkey — thin wrappers over the shared libdnswire RESP client (see
 * dns_wire.h: vkc_connect_to/vkc_ensure_to/vkc_cmd). doqd used to carry its
 * own copy (same shape as certd.c/mdnsd.c/apid.c); repointed at the shared
 * version so a parser fix only has to happen once. ─────────────────────── */
static vkc_conn_t vk = {.fd = -1};
static pthread_mutex_t g_vk_mutex = PTHREAD_MUTEX_INITIALIZER;

static int vk_get(const char *key, char *out, int olen) {
    pthread_mutex_lock(&g_vk_mutex);
    if (vkc_ensure_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        return 0;
    }
    vkc_reply_t r;
    if (vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 2, "GET", key) < 0) {
        vkc_drop(&vk);
        pthread_mutex_unlock(&g_vk_mutex);
        return 0;
    }
    pthread_mutex_unlock(&g_vk_mutex);
    if (r.type != 2)
        return 0;
    safe_strcpy(out, r.str, olen);
    return 1;
}

/* ── RFC 9250 §4.2 stream framing — a pure function, fuzzed without a live
 * QUIC socket (make fuzz-doq). A DoQ stream carries exactly one 2-octet-
 * length-prefixed DNS message, then the client concludes its send side.
 * Fails closed on anything else: a length that disagrees with what's
 * actually on the stream (too little OR extra trailing bytes — RFC 9250
 * §4.2 forbids a second message on the same stream), or a length too short
 * to be a real DNS header. Never returns a partial message. */
static int doq_frame_next(const uint8_t *buf, int len, const uint8_t **msg, int *msglen) {
    if (len < 2)
        return -1;
    int declared = (buf[0] << 8) | buf[1];
    if (declared < 12)
        return -1;
    if (2 + declared != len)
        return -1;
    *msg = buf + 2;
    *msglen = declared;
    return 0;
}

/* ── TLS: QUIC-method SSL_CTX from cert:current ───────────────────────────
 * Deliberately NOT shared with libdnswire's tls_server_ctx_from_pem: that
 * function is TLS_server_method()-only and is linked by every daemon,
 * including ones that must keep building against OpenSSL 3.0+. Making it
 * QUIC-aware would need an unconditional `#include <openssl/quic.h>` in
 * dns_wire.c, which doesn't exist before OpenSSL 3.2 — that would silently
 * break the OpenSSL-3.0/3.1 build for dnsd/apid/certd/resolverd to serve
 * this one QUIC-only sidecar. The X.509/EVP_PKEY loading logic below is
 * otherwise identical; the QUIC method and ALPN token are the only real
 * difference, so a small doqd-local duplicate is the correct boundary, not
 * a shortcut. */
static int doq_alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                              const unsigned char *in, unsigned int inlen, void *arg) {
    (void) ssl;
    (void) arg;
    static const unsigned char doq_proto[] = {3, 'd', 'o', 'q'};
    if (SSL_select_next_proto((unsigned char **) out, outlen, doq_proto, sizeof(doq_proto), in,
                              inlen) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_NOACK;
    return SSL_TLSEXT_ERR_OK;
}

static int doq_cert_cb(SSL *ssl, void *arg) {
    (void) arg;
    pthread_mutex_lock(&g_tls_mutex);
    int ok =
        g_cert.leaf && SSL_use_cert_and_key(ssl, g_cert.leaf, g_cert.key, g_cert.chain, 1) == 1;
    pthread_mutex_unlock(&g_tls_mutex);
    return ok;
}

/* Create the QUIC server SSL_CTX's *fixed* configuration — ALPN callback and
 * concurrency-model domain flags — once, ever, at startup. It carries no
 * certificate: doq_cert_cb gives each connection the current one, so a
 * rotation never changes a context the listeners are using. */
static SSL_CTX *quic_ctx_new_base(void) {
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ctx)
        return NULL;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_alpn_select_cb(ctx, doq_alpn_select_cb, NULL);
    SSL_CTX_set_cert_cb(ctx, doq_cert_cb, NULL);
    /* Contentive Concurrency Model + explicit reliable blocking I/O: every
     * worker thread here spends its idle time blocked in
     * SSL_accept_stream/SSL_read_ex, so a QUIC domain that allows different
     * stream/connection SSL objects to be safely used concurrently from
     * different threads is required (openssl-quic-concurrency(7)) — the
     * legacy default (no explicit domain flags) is documented as unreliable
     * for multi-threaded use. NOTE: SSL_DOMAIN_FLAG_THREAD_ASSISTED (which
     * implies MULTI_THREAD+BLOCKING and additionally runs a background
     * assist thread for QUIC timer events) was tried first per the man
     * page's own recommendation, but empirically made SSL_accept_connection
     * return NULL immediately instead of blocking, on this OpenSSL 3.5.7
     * build — verified via a minimal standalone repro before landing this.
     * The explicit MULTI_THREAD|BLOCKING combination (without the assist
     * thread) blocks correctly; our worker-per-connection architecture is
     * always blocked in a QUIC call when idle, so we don't need an assist
     * thread to service timers between calls the way a callback-driven
     * application would. */
    if (SSL_CTX_set_domain_flags(ctx, SSL_DOMAIN_FLAG_MULTI_THREAD | SSL_DOMAIN_FLAG_BLOCKING) !=
        1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

static void doq_cert_free(doq_cert_t *c) {
    X509_free(c->leaf);
    EVP_PKEY_free(c->key);
    OSSL_STACK_OF_X509_free(c->chain);
    memset(c, 0, sizeof(*c));
}

/* Parse leaf, chain and key into *c. 1 on success; on 0 *c is empty and the
 * caller keeps what it had. */
static int doq_cert_parse(const char *cert_pem, const char *key_pem, doq_cert_t *c) {
    memset(c, 0, sizeof(*c));
    if (!cert_pem || !cert_pem[0] || !key_pem || !key_pem[0])
        return 0;
    BIO *bc = BIO_new_mem_buf(cert_pem, -1);
    BIO *bk = BIO_new_mem_buf(key_pem, -1);
    c->chain = sk_X509_new_null();
    int ok = bc && bk && c->chain;
    if (ok) {
        c->leaf = PEM_read_bio_X509_AUX(bc, NULL, NULL, NULL);
        c->key = PEM_read_bio_PrivateKey(bk, NULL, NULL, NULL);
        ok = c->leaf && c->key && X509_check_private_key(c->leaf, c->key) == 1;
    }
    X509 *ca;
    while (ok && (ca = PEM_read_bio_X509(bc, NULL, NULL, NULL)) != NULL)
        if (!sk_X509_push(c->chain, ca)) {
            X509_free(ca);
            ok = 0;
        }
    ERR_clear_error(); /* the end of the PEM blob is reported as an error */
    BIO_free(bc);
    BIO_free(bk);
    if (!ok)
        doq_cert_free(c);
    return ok;
}

/* Load TLS material: cert:current preferred, config:tls_*_pem fallback —
 * same contract dnsd/apid use. */
static int tls_material_load(void) {
    char blob[MAX_PEM];
    if (vk_get("cert:current", blob, sizeof(blob)) && blob[0] &&
        cert_current_split(blob, g_tls_cert_pem, sizeof(g_tls_cert_pem), g_tls_key_pem,
                           sizeof(g_tls_key_pem)) == 0)
        return 1;
    char cert[MAX_PEM] = "", key[MAX_PEM] = "";
    int have_cert = vk_get("config:tls_cert_pem", cert, sizeof(cert)) && cert[0];
    int have_key = vk_get("config:tls_key_pem", key, sizeof(key)) && key[0];
    if (have_cert && have_key) {
        safe_strcpy(g_tls_cert_pem, cert, sizeof(g_tls_cert_pem));
        safe_strcpy(g_tls_key_pem, key, sizeof(g_tls_key_pem));
        return 1;
    }
    return 0;
}

/* Make the published certificate the one new connections get, creating the
 * context on the first call. Safe from the keyspace-watch thread. */
static void tls_reload(void) {
    if (!tls_material_load()) {
        dns_log(LOG_WARNING, "[TLS] cert:current / config:tls_*_pem unavailable — keeping the "
                             "previous certificate (if any)\n");
        return;
    }
    doq_cert_t next;
    if (!doq_cert_parse(g_tls_cert_pem, g_tls_key_pem, &next)) {
        dns_log(LOG_ERR, "[TLS] certificate or key unusable — keeping the previous "
                         "certificate (if any)\n");
        return;
    }
    pthread_mutex_lock(&g_tls_mutex);
    if (!g_doq_ctx)
        g_doq_ctx = quic_ctx_new_base();
    doq_cert_t old = g_cert;
    g_cert = next;
    pthread_mutex_unlock(&g_tls_mutex);
    doq_cert_free(&old); /* connections hold their own references */
    dns_log(LOG_INFO, "[TLS] certificate (re)loaded\n");
}

/* Re-read the non-cert config:doq_* knobs that are safe to change without a
 * restart (no socket rebind involved): the connection cap and dnsd's
 * loopback forwarding port. config:doq_port is deliberately NOT reloaded
 * here — changing it would require rebinding the UDP listener socket, which
 * this simple accept-loop architecture does not support live. */
static void doq_config_set(const char *key, int *var) {
    char v[32];
    if (!vk_get(key, v, sizeof(v)) || !v[0])
        return;
    int n = atoi(v);
    if (n <= 0)
        return;
    pthread_mutex_lock(&g_conn_count_mutex); /* workers read these */
    *var = n;
    pthread_mutex_unlock(&g_conn_count_mutex);
}

static void doq_config_reload(void) {
    doq_config_set("config:doq_max_conns", &g_doq_max_conns);
    doq_config_set("config:doq_max_streams", &g_doq_max_streams);
    doq_config_set("config:doq_dns_port", &g_dns_port);
}

/* Live reload via the shared keyspace_watch_loop (dns_wire.h) — full
 * catch-up re-run after every reconnect so a Valkey restart never causes a
 * missed update. doqd only ever reads; it writes nothing to Valkey. */
#define KEYSPACE_DB 0
static void doqd_keyspace_catchup(void *ctx) {
    (void) ctx;
    tls_reload();
    doq_config_reload();
}
static void doqd_keyspace_on_key(const char *key, void *ctx) {
    (void) ctx;
    if (strstr(key, "cert:current") || strstr(key, "config:tls_"))
        tls_reload();
    else if (strstr(key, "config:doq_max_conns") || strstr(key, "config:doq_max_streams") ||
             strstr(key, "config:doq_dns_port"))
        doq_config_reload();
}

/* ── Per-stream / per-connection handling ─────────────────────────────────
 * One DNS exchange per client-initiated bidirectional QUIC stream (RFC 9250
 * §4.2), each on its own thread so that a slow one delays no other: read to
 * the client's FIN within DOQ_STREAM_READ_MS, validate, forward to dnsd and
 * relay the answer back. */

/* RFC 9250 §4.2.1: the Message ID on DoQ is 0. msg holds at least 12 octets
 * (doq_frame_next). */
static int doq_id_ok(const uint8_t *msg) {
    return msg[0] == 0 && msg[1] == 0;
}

static long doq_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Wait for events on a stream until the deadline; 0 once it has passed. */
static int doq_wait(SSL *stream, uint64_t events, long deadline) {
    long left = deadline - doq_now_ms();
    if (left <= 0)
        return 0;
    SSL_POLL_ITEM item = {.desc = SSL_as_poll_descriptor(stream),
                          .events = events | SSL_POLL_EVENT_ER};
    struct timeval tv = {.tv_sec = left / 1000, .tv_usec = (left % 1000) * 1000};
    size_t ready = 0;
    return SSL_poll(&item, 1, sizeof(item), &tv, 0, &ready);
}

static void doq_reset(SSL *stream, uint64_t code) {
    SSL_STREAM_RESET_ARGS args = {.quic_error_code = code};
    SSL_stream_reset(stream, &args, sizeof(args));
    SSL_handle_events(stream); /* send it now: a reset is otherwise only queued */
}

/* RFC 9250 §4.3: a protocol error closes the whole connection. */
static void doq_protocol_error(SSL *stream, const char *why) {
    SSL *conn = SSL_get0_connection(stream);
    SSL_SHUTDOWN_EX_ARGS args = {.quic_error_code = DOQ_PROTOCOL_ERROR, .quic_reason = why};
    if (conn)
        SSL_shutdown_ex(conn, SSL_SHUTDOWN_FLAG_RAPID, &args, sizeof(args));
}

typedef enum { DOQ_READ_FIN, DOQ_READ_GONE, DOQ_READ_LATE, DOQ_READ_TOO_BIG } doq_read_t;

static doq_read_t doq_read_query(SSL *stream, uint8_t *buf, int max, int *total) {
    long deadline = doq_now_ms() + DOQ_STREAM_READ_MS;
    *total = 0;
    for (;;) {
        /* checked here too, so that a trickle cannot outrun the deadline */
        if (doq_now_ms() >= deadline)
            return DOQ_READ_LATE;
        size_t got = 0;
        ERR_clear_error();
        int r = SSL_read_ex(stream, buf + *total, (size_t) (max - *total), &got);
        if (r > 0) {
            *total += (int) got;
            if (*total >= max)
                return DOQ_READ_TOO_BIG;
            continue;
        }
        int err = SSL_get_error(stream, r);
        if (err == SSL_ERROR_ZERO_RETURN)
            return DOQ_READ_FIN;
        if (err != SSL_ERROR_WANT_READ)
            return DOQ_READ_GONE; /* reset by the client, or no connection */
        if (!doq_wait(stream, SSL_POLL_EVENT_R, deadline))
            return DOQ_READ_LATE;
    }
}

/* Write all of buf on a non-blocking stream; 0 if the client will not take it
 * in time. */
static int doq_write_all(SSL *stream, const uint8_t *buf, size_t len) {
    long deadline = doq_now_ms() + DOQ_STREAM_WRITE_MS;
    for (;;) {
        size_t wrote = 0;
        ERR_clear_error();
        int r = SSL_write_ex(stream, buf, len, &wrote);
        if (r > 0)
            return wrote == len;
        if (SSL_get_error(stream, r) != SSL_ERROR_WANT_WRITE ||
            !doq_wait(stream, SSL_POLL_EVENT_W, deadline))
            return 0;
    }
}

/* Answer one stream. The caller frees it. */
static void doq_handle_stream(SSL *stream, const struct sockaddr *peer) {
    if (SSL_get_stream_type(stream) != SSL_STREAM_TYPE_BIDI) {
        /* RFC 9250 §4.2: unidirectional streams are reserved. */
        doq_protocol_error(stream, "unidirectional stream not permitted");
        return;
    }
    if (SSL_set_blocking_mode(stream, 0) != 1) {
        doq_reset(stream, DOQ_INTERNAL_ERROR);
        return;
    }
    static const int max_buf = 2 + DOQ_MAX_MSG;
    uint8_t *buf = malloc((size_t) max_buf);
    uint8_t *out = malloc((size_t) max_buf);
    if (!buf || !out) {
        doq_reset(stream, DOQ_INTERNAL_ERROR);
        goto done;
    }
    int total = 0;
    const uint8_t *msg = NULL;
    int msglen = 0;
    switch (doq_read_query(stream, buf, max_buf, &total)) {
        case DOQ_READ_FIN:
            break;
        case DOQ_READ_LATE:
            doq_reset(stream, DOQ_REQUEST_CANCELLED);
            goto done;
        case DOQ_READ_TOO_BIG:
            doq_protocol_error(stream, "message too large");
            goto done;
        default:
            goto done;
    }
    if (doq_frame_next(buf, total, &msg, &msglen) < 0) {
        doq_protocol_error(stream, "bad framing");
        goto done;
    }
    if (!doq_id_ok(msg)) {
        doq_protocol_error(stream, "message ID is not 0");
        goto done;
    }
    /* PROXY v2 header carries the QUIC peer so dnsd judges the real DoQ client
     * (CSA-AUTH-006); relay shared with apid in libdnswire. */
    pthread_mutex_lock(&g_conn_count_mutex);
    int dns_port = g_dns_port;
    pthread_mutex_unlock(&g_conn_count_mutex);
    int rlen = dns_relay_loopback(dns_port, peer, msg, msglen, out + 2, DOQ_MAX_MSG);
    if (rlen < 0) {
        doq_reset(stream, DOQ_INTERNAL_ERROR);
        goto done;
    }
    out[0] = (uint8_t) (rlen >> 8);
    out[1] = (uint8_t) (rlen & 0xFF);
    if (!doq_write_all(stream, out, (size_t) rlen + 2)) {
        doq_reset(stream, DOQ_REQUEST_CANCELLED);
        goto done;
    }
    SSL_stream_conclude(stream, 0); /* FIN our send side */
done:
    free(buf);
    free(out);
}

/* What a connection's stream workers share; lives on its thread's stack, which
 * waits for them before returning. */
typedef struct {
    struct sockaddr_storage peer;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    int inflight;
} doq_conn_t;

typedef struct {
    doq_conn_t *conn;
    SSL *stream;
} doq_job_t;

static int doq_stream_slot_take(void) {
    pthread_mutex_lock(&g_conn_count_mutex);
    int ok = g_stream_count < g_doq_max_streams;
    if (ok)
        g_stream_count++;
    pthread_mutex_unlock(&g_conn_count_mutex);
    return ok;
}

static void doq_stream_slot_give(void) {
    pthread_mutex_lock(&g_conn_count_mutex);
    g_stream_count--;
    pthread_mutex_unlock(&g_conn_count_mutex);
}

static void doq_job_done(doq_conn_t *c) {
    doq_stream_slot_give();
    pthread_mutex_lock(&c->mutex);
    c->inflight--;
    pthread_cond_signal(&c->cond);
    pthread_mutex_unlock(&c->mutex);
}

static void *doq_stream_thread(void *arg) {
    doq_job_t job = *(doq_job_t *) arg;
    free(arg);
    doq_handle_stream(job.stream, (struct sockaddr *) &job.conn->peer);
    SSL_free(job.stream);
    doq_job_done(job.conn);
    return NULL;
}

/* Hand an accepted stream to its own worker, or reset it. */
static void doq_dispatch(doq_conn_t *c, SSL *stream) {
    if (!doq_stream_slot_take()) {
        doq_reset(stream, DOQ_EXCESSIVE_LOAD);
        SSL_free(stream);
        return;
    }
    pthread_mutex_lock(&c->mutex);
    c->inflight++;
    pthread_mutex_unlock(&c->mutex);
    doq_job_t *job = malloc(sizeof(*job));
    pthread_t tid;
    if (job) {
        job->conn = c;
        job->stream = stream;
        if (pthread_create(&tid, NULL, doq_stream_thread, job) == 0) {
            pthread_detach(tid);
            return;
        }
        free(job);
    }
    dns_log(LOG_ERR, "[DoQ] failed to start stream worker\n");
    doq_reset(stream, DOQ_INTERNAL_ERROR);
    SSL_free(stream);
    doq_job_done(c);
}

/* The QUIC peer's address as a sockaddr (0 on failure). */
static int doq_peer_sockaddr(SSL *conn, struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof(*ss));
    BIO_ADDR *ba = BIO_ADDR_new();
    if (!ba)
        return 0;
    int ok = 0;
    if (SSL_get_peer_addr(conn, ba) == 1) {
        int fam = BIO_ADDR_family(ba);
        size_t alen = 0;
        if (fam == AF_INET) {
            struct sockaddr_in *s4 = (struct sockaddr_in *) ss;
            alen = sizeof(s4->sin_addr);
            if (BIO_ADDR_rawaddress(ba, &s4->sin_addr, &alen) == 1) {
                s4->sin_family = AF_INET;
                s4->sin_port = BIO_ADDR_rawport(ba);
                ok = 1;
            }
        } else if (fam == AF_INET6) {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *) ss;
            alen = sizeof(s6->sin6_addr);
            if (BIO_ADDR_rawaddress(ba, &s6->sin6_addr, &alen) == 1) {
                s6->sin6_family = AF_INET6;
                s6->sin6_port = BIO_ADDR_rawport(ba);
                ok = 1;
            }
        }
    }
    BIO_ADDR_free(ba);
    return ok;
}

/* One detached thread per accepted connection (same model as dnsd's
 * dot_thread); it accepts streams and hands each to a worker. */
static void *doq_conn_thread(void *arg) {
    SSL *conn = arg;
    SSL_set_incoming_stream_policy(conn, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0);
    doq_conn_t c = {.mutex = PTHREAD_MUTEX_INITIALIZER, .cond = PTHREAD_COND_INITIALIZER};
    /* Fail closed: without the peer address the relay would send no PROXY v2
     * header, and dnsd would judge the client as 127.0.0.1. */
    int have_peer = doq_peer_sockaddr(conn, &c.peer);
    if (!have_peer) {
        SSL_SHUTDOWN_EX_ARGS args = {.quic_error_code = DOQ_INTERNAL_ERROR,
                                     .quic_reason = "peer address unavailable"};
        SSL_shutdown_ex(conn, SSL_SHUTDOWN_FLAG_RAPID, &args, sizeof(args));
    }
    while (have_peer) {
        pthread_mutex_lock(&c.mutex);
        while (c.inflight >= DOQ_MAX_STREAMS_PER_CONN)
            pthread_cond_wait(&c.cond, &c.mutex);
        pthread_mutex_unlock(&c.mutex);
        SSL *stream = SSL_accept_stream(conn, 0);
        if (!stream)
            break; /* connection closed/terminated */
        doq_dispatch(&c, stream);
    }
    pthread_mutex_lock(&c.mutex);
    while (c.inflight > 0)
        pthread_cond_wait(&c.cond, &c.mutex);
    pthread_mutex_unlock(&c.mutex);
    pthread_cond_destroy(&c.cond);
    pthread_mutex_destroy(&c.mutex);
    SSL_free(conn);
    pthread_mutex_lock(&g_conn_count_mutex);
    g_conn_count--;
    pthread_mutex_unlock(&g_conn_count_mutex);
    return NULL;
}

/* Bound in main() before sandbox_apply() (853/udp needs root); a listener
 * thread only serves it. Returns the socket or -1. */
static int doq_bind(int family) {
    const char *name = family == AF_INET6 ? "IPv6" : "IPv4";
    int level = family == AF_INET6 ? LOG_WARNING : LOG_ERR;
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0) {
        dns_log(level, "[DoQ] %s socket failed: %s\n", name, strerror(errno));
        return -1;
    }
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_storage ss;
    socklen_t sslen;
    memset(&ss, 0, sizeof(ss));
    if (family == AF_INET6) {
        /* Separate sockets, as dnsd: IPv4 clients must not appear v4-mapped. */
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt)) < 0) {
            dns_log(level, "[DoQ] IPV6_V6ONLY failed: %s\n", strerror(errno));
            close(fd);
            return -1;
        }
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *) &ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_addr = in6addr_any;
        s6->sin6_port = htons((uint16_t) g_doq_port);
        sslen = sizeof(*s6);
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *) &ss;
        s4->sin_family = AF_INET;
        s4->sin_addr.s_addr = INADDR_ANY;
        s4->sin_port = htons((uint16_t) g_doq_port);
        sslen = sizeof(*s4);
    }
    if (bind(fd, (struct sockaddr *) &ss, sslen) < 0) {
        dns_log(level, "[DoQ] %s bind :%d/udp failed: %s\n", name, g_doq_port, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

static void *doq_listen_thread(void *arg) {
    int fd = (int) (intptr_t) arg;

    pthread_mutex_lock(&g_tls_mutex);
    SSL_CTX *ctx = g_doq_ctx;
    if (ctx)
        SSL_CTX_up_ref(ctx);
    pthread_mutex_unlock(&g_tls_mutex);
    if (!ctx) {
        dns_log(LOG_ERR, "[DoQ] no TLS context yet — listener not started (waiting for a cert)\n");
        close(fd);
        return NULL;
    }
    SSL *listener = SSL_new_listener(ctx, 0);
    SSL_CTX_free(ctx); /* listener holds its own ref now */
    if (!listener) {
        dns_log(LOG_ERR, "[DoQ] SSL_new_listener failed\n");
        close(fd);
        return NULL;
    }
    if (!SSL_set_fd(listener, fd) || !SSL_listen(listener)) {
        dns_log(LOG_ERR, "[DoQ] listener setup failed\n");
        SSL_free(listener);
        close(fd);
        return NULL;
    }
    struct sockaddr_storage ss;
    socklen_t sslen = sizeof(ss);
    int v6 = getsockname(fd, (struct sockaddr *) &ss, &sslen) == 0 && ss.ss_family == AF_INET6;
    dns_log(LOG_NOTICE, "[DoQ] listening on %s :%d/udp (ALPN doq)\n", v6 ? "IPv6" : "IPv4",
            g_doq_port);

    for (;;) {
        ERR_clear_error();
        SSL *conn = SSL_accept_connection(listener, 0);
        if (!conn) {
            /* Expected occasionally (e.g. a QUIC Initial that never
             * completes address validation) and should be rare given this
             * listener is configured for reliable blocking accept — but a
             * brief pause here is deliberate insurance against a busy-loop
             * if some future OpenSSL/config combination ever makes
             * SSL_accept_connection return NULL immediately instead of
             * blocking (this exact failure mode was hit and root-caused
             * once already during development — see the domain-flags
             * comment on quic_server_ctx_from_pem). */
            dns_log(LOG_WARNING, "[DoQ] SSL_accept_connection failed; continuing\n");
            usleep(50000);
            continue;
        }
        pthread_mutex_lock(&g_conn_count_mutex);
        int over = g_conn_count >= g_doq_max_conns;
        if (!over)
            g_conn_count++;
        pthread_mutex_unlock(&g_conn_count_mutex);
        if (over) {
            SSL_SHUTDOWN_EX_ARGS args = {.quic_error_code = DOQ_EXCESSIVE_LOAD,
                                         .quic_reason = "connection cap reached"};
            SSL_shutdown_ex(conn, SSL_SHUTDOWN_FLAG_RAPID, &args, sizeof(args));
            SSL_free(conn);
            continue;
        }
        pthread_t tid;
        if (pthread_create(&tid, NULL, doq_conn_thread, conn) == 0) {
            pthread_detach(tid);
        } else {
            dns_log(LOG_ERR, "[DoQ] failed to start connection worker\n");
            SSL_free(conn);
            pthread_mutex_lock(&g_conn_count_mutex);
            g_conn_count--;
            pthread_mutex_unlock(&g_conn_count_mutex);
        }
    }
    return NULL;
}

/* ── Config + main ──────────────────────────────────────────────────────── */
static int load_config(void) {
    safe_strcpy(g_valkey_host, cfgenv("DNS_VALKEY_HOST", "127.0.0.1"), sizeof(g_valkey_host));
    g_valkey_port = atoi(cfgenv("DNS_VALKEY_PORT", "6379"));
    safe_strcpy(g_valkey_pass, cfgenv("DNS_VALKEY_PASSWORD", ""), sizeof(g_valkey_pass));
    char val[512];
    if (!vk_get("config:doq_enabled", val, sizeof(val)) || atoi(val) != 1) {
        dns_log(LOG_NOTICE, "[DoQ] config:doq_enabled is not 1 — nothing to do\n");
        return -1;
    }
    g_doq_enabled = 1;
    if (vk_get("config:doq_port", val, sizeof(val)) && val[0])
        g_doq_port = atoi(val);
    if (vk_get("config:doq_dns_port", val, sizeof(val)) && val[0])
        g_dns_port = atoi(val);
    if (vk_get("config:doq_max_conns", val, sizeof(val)) && val[0])
        g_doq_max_conns = atoi(val);
    if (g_doq_max_conns <= 0)
        g_doq_max_conns = 1024;
    if (vk_get("config:doq_max_streams", val, sizeof(val)) && atoi(val) > 0)
        g_doq_max_streams = atoi(val);
    return 0;
}

static int schema_gate(void) {
    char sv[32] = "";
    vk_get("schema:version", sv, sizeof(sv));
    switch (schema_version_check(sv)) {
        case SCHEMA_OK:
        case SCHEMA_MINOR_DIFF:
        case SCHEMA_ABSENT:
            return 0;
        default:
            dns_log(LOG_ERR,
                    "[Schema] schema:version %s incompatible with compiled %s — "
                    "refusing to start\n",
                    sv[0] ? sv : "(unparseable)", SCHEMA_VERSION_STR);
            return -1;
    }
}

#ifndef UNIT_TEST
/* CSA-SBX-002: doqd terminates untrusted QUIC/TLS, so it confines itself
 * once its socket is bound: privilege drop (when started as root), optional
 * chroot/mountns, seccomp. Config: config:doqd_{chroot_dir,isolation_mode,
 * privdrop_user,privdrop_group,seccomp_mode}, env DOQD_{CHROOT,ISOLATION,
 * USER,GROUP,SECCOMP}, read before confinement. seccomp defaults to audit
 * until a syscall harvest validates enforce. */
static void apply_doqd_sandbox(void) {
    sandbox_config_t sb;
    sandbox_config_load(&sb, "doqd", "DOQD", vk_get);
    sb.seccomp_default = SANDBOX_SECCOMP_AUDIT;
    sb.extra_syscall_groups = SANDBOX_SYS_GETADDRINFO; /* hostname DNS_VALKEY_HOST */
    sb.log = dns_log;
    sb.tag = "doqd";
    sandbox_apply(&sb);
}

int main(int argc, char **argv) {
    (void) argc;
    (void) argv;
    if (load_config() < 0)
        return 1;
    if (schema_gate() != 0)
        return 1;
    tls_reload();
    if (!g_doq_ctx || !g_cert.leaf) {
        dns_log(LOG_ERR, "[DoQ] no usable TLS material at startup — exiting\n");
        return 1;
    }
    dns_log(LOG_NOTICE, "[doqd] Starting: DoQ :%d/udp, dnsd at 127.0.0.1:%d\n", g_doq_port,
            g_dns_port);
    int doq_fd = doq_bind(AF_INET);
    if (doq_fd < 0)
        return 1;
    int doq_fd6 = doq_bind(AF_INET6); /* optional, as in dnsd */
    /* Every thread starts after this, so all of them run confined. */
    apply_doqd_sandbox();
    pthread_t kt, lt, lt6;
    static keyspace_watch_config_t kcfg;
    memset(&kcfg, 0, sizeof(kcfg));
    kcfg.host = g_valkey_host;
    kcfg.port = g_valkey_port;
    kcfg.pass = g_valkey_pass;
    kcfg.db = KEYSPACE_DB;
    static const char *prefixes[] = {"cert:current",
                                     "config:tls_cert_pem",
                                     "config:tls_key_pem",
                                     "config:doq_max_conns",
                                     "config:doq_max_streams",
                                     "config:doq_dns_port",
                                     NULL};
    kcfg.prefixes = prefixes;
    kcfg.on_reconnect = doqd_keyspace_catchup;
    kcfg.on_key = doqd_keyspace_on_key;
    kcfg.log = dns_log;
    kcfg.tag = "doqd";
    if (pthread_create(&kt, NULL, keyspace_watch_loop, &kcfg) == 0)
        pthread_detach(kt);
    if (pthread_create(&lt, NULL, doq_listen_thread, (void *) (intptr_t) doq_fd) != 0) {
        dns_log(LOG_ERR, "[DoQ] failed to start listener thread\n");
        return 1;
    }
    int have6 = doq_fd6 >= 0 &&
                pthread_create(&lt6, NULL, doq_listen_thread, (void *) (intptr_t) doq_fd6) == 0;
    pthread_join(lt, NULL);
    if (have6)
        pthread_join(lt6, NULL);
    return 0;
}
#endif /* UNIT_TEST */
