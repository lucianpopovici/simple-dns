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
#include <signal.h>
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
#include "secret_vk.h"
#include "quic_srv.h"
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
static quic_cert_slot_t g_cert = QUIC_CERT_SLOT_INIT;
static int g_doq_max_streams = DOQ_MAX_STREAMS_DEFAULT;
static int g_stream_count = 0; /* guarded by g_conn_count_mutex */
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
/* Read a secret, sealed or not (secret_vk.h): 1 found, 0 absent, negative = cannot
 * be read or opened, which must never be taken for absent. */
static int vk_get_secret(const char *key, char *out, size_t olen) {
    sec_vk_t v = {&vk, &g_vk_mutex, g_valkey_host, g_valkey_port, g_valkey_pass, dns_log};
    return sec_vk_get(&v, key, out, olen, NULL);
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

/* ── TLS: the QUIC context and its certificate come from quic_srv.c ──────
 * Not shared with libdnswire's tls_server_ctx_from_pem, which every daemon
 * links, including those built against OpenSSL 3.0. */
static const unsigned char DOQ_ALPN[] = {3, 'd', 'o', 'q'};

/* Load TLS material: cert:current preferred, config:tls_*_pem fallback —
 * same contract dnsd/apid use. */
static int tls_material_load(void) {
    char blob[MAX_PEM];
    int got = vk_get_secret("cert:current", blob, sizeof(blob));
    if (got < 0)
        return 0; /* not a reason to fall back to an older certificate */
    if (got && blob[0] &&
        cert_current_split(blob, g_tls_cert_pem, sizeof(g_tls_cert_pem), g_tls_key_pem,
                           sizeof(g_tls_key_pem)) == 0)
        return 1;
    char cert[MAX_PEM] = "", key[MAX_PEM] = "";
    int have_cert = vk_get("config:tls_cert_pem", cert, sizeof(cert)) && cert[0];
    int have_key = vk_get_secret("config:tls_key_pem", key, sizeof(key)) == 1 && key[0];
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
    quic_cert_t next;
    if (!quic_cert_parse(g_tls_cert_pem, g_tls_key_pem, &next)) {
        dns_log(LOG_ERR, "[TLS] certificate or key unusable — keeping the previous "
                         "certificate (if any)\n");
        return;
    }
    quic_cert_set(&g_cert, &next);
    if (!g_doq_ctx) /* main only: before the other threads exist */
        g_doq_ctx = quic_srv_ctx_new(
            DOQ_ALPN, SSL_DOMAIN_FLAG_MULTI_THREAD | SSL_DOMAIN_FLAG_BLOCKING, &g_cert);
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

/* One detached thread per accepted connection (same model as dnsd's
 * dot_thread); it accepts streams and hands each to a worker. */
static void *doq_conn_thread(void *arg) {
    SSL *conn = arg;
    SSL_set_incoming_stream_policy(conn, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0);
    doq_conn_t c = {.mutex = PTHREAD_MUTEX_INITIALIZER, .cond = PTHREAD_COND_INITIALIZER};
    /* Fail closed: without the peer address the relay would send no PROXY v2
     * header, and dnsd would judge the client as 127.0.0.1. */
    int have_peer = quic_peer_sockaddr(conn, &c.peer);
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
    const char *what;
    int fd = quic_bind(family, NULL, g_doq_port, &what);
    if (fd < 0)
        dns_log(family == AF_INET6 ? LOG_WARNING : LOG_ERR, "[DoQ] %s %s failed (:%d/udp): %s\n",
                family == AF_INET6 ? "IPv6" : "IPv4", what, g_doq_port, strerror(errno));
    return fd;
}

/* The addresses of config:doqd_listen / DOQD_LISTEN: their number, 0 for no
 * list (the wildcard), -1 if the list is refused or cannot be read. */
static int doq_listen_list(svc_addr_t *out) {
    char list[2048] = "";
    const char *env = getenv("DOQD_LISTEN");
    if (!env || !*env) {
        pthread_mutex_lock(&g_vk_mutex);
        int rc = vkc_get3(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, "config:doqd_listen",
                          list, sizeof(list));
        pthread_mutex_unlock(&g_vk_mutex);
        if (rc < 0) {
            dns_log(LOG_ERR, "[DoQ] config:doqd_listen cannot be read\n");
            return -1;
        }
    }
    return svc_listen_load("DOQD_LISTEN", "config:doqd_listen", list, out, SVC_ADDR_MAX, dns_log);
}

static void *doq_listen_thread(void *arg) {
    int fd = (int) (intptr_t) arg;

    SSL_CTX *ctx = g_doq_ctx;
    if (ctx)
        SSL_CTX_up_ref(ctx);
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
    vkc_log = dns_log;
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
    /* as every other daemon: a peer closing a socket is an error, not the end */
    signal(SIGPIPE, SIG_IGN);
    if (sec_startup("doqd", dns_log) != 0 || load_config() < 0)
        return 1;
    if (schema_gate() != 0)
        return 1;
    tls_reload();
    if (!g_doq_ctx || !quic_cert_loaded(&g_cert)) {
        dns_log(LOG_ERR, "[DoQ] no usable TLS material at startup — exiting\n");
        return 1;
    }
    dns_log(LOG_NOTICE, "[doqd] Starting: DoQ :%d/udp, dnsd at 127.0.0.1:%d\n", g_doq_port,
            g_dns_port);
    /* one socket, and one listener thread, for each address */
    svc_addr_t list[SVC_ADDR_MAX];
    int listed = doq_listen_list(list);
    if (listed < 0)
        return 1;
    int fds[SVC_ADDR_MAX];
    int nfds = 0;
    for (int i = 0; i < listed; i++) {
        const char *what = "";
        char text[INET6_ADDRSTRLEN];
        svc_addr_text(&list[i], text);
        int fd = quic_bind(list[i].family, &list[i], g_doq_port, &what);
        if (fd < 0) {
            dns_log(LOG_ERR, "[DoQ] cannot listen on %s :%d/udp (%s): %s\n", text, g_doq_port, what,
                    strerror(errno));
            return 1;
        }
        dns_log(LOG_NOTICE, "[doqd] listening on %s :%d/udp\n", text, g_doq_port);
        fds[nfds++] = fd;
    }
    if (listed == 0) {
        int fd4 = doq_bind(AF_INET);
        if (fd4 < 0)
            return 1;
        fds[nfds++] = fd4;
        int fd6 = doq_bind(AF_INET6); /* optional, as in dnsd */
        if (fd6 >= 0)
            fds[nfds++] = fd6;
    }
    /* Every thread starts after this, so all of them run confined. */
    apply_doqd_sandbox();
    pthread_t kt;
    pthread_t threads[SVC_ADDR_MAX];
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
    int started = 0;
    for (int i = 0; i < nfds; i++) {
        if (pthread_create(&threads[started], NULL, doq_listen_thread,
                           (void *) (intptr_t) fds[i]) == 0) {
            started++;
        } else if (i == 0 || listed > 0) {
            dns_log(LOG_ERR, "[DoQ] failed to start listener thread\n");
            return 1;
        }
    }
    for (int i = 0; i < started; i++)
        pthread_join(threads[i], NULL);
    return 0;
}
#endif /* UNIT_TEST */
