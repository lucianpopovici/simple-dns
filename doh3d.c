/* doh3d.c — DNS over HTTP/3 (RFC 8484 over RFC 9114) in front of resolverd
 * (CLAUDE-DoH3.md Add 3).
 *
 * One thread owns every QUIC and HTTP/3 object: nghttp3 has no locking. It
 * waits in poll(2) on the UDP sockets and on the relay pool's eventfd. Worker
 * threads (relay_pool) carry each query to resolverd's loopback port, with the
 * client's address in a PROXY v2 header, and never see an SSL or nghttp3
 * object. The DNS message is never parsed here.
 *
 * Config (Valkey, read-only — doh3d writes nothing):
 *   config:doh3_enabled           "1" to start (default 0)
 *   config:doh3_port              UDP port (default 8444; 443 in production)
 *   config:doh3_dns_port          resolverd's loopback port (default 5354)
 *   config:doh3_adn               host name clients connect to (required)
 *   config:doh3_max_conns         open connections (default 1024)
 *   config:doh3_workers           relay threads (default 64)
 *   config:doh3_relay_timeout_ms  wait for resolverd (default 8000)
 *   config:doh3d_* / env DOH3D_*  libsandbox settings
 * TLS: cert:current (else config:tls_*_pem), or the files DOH3D_CERT_PEM and
 * DOH3D_KEY_PEM, read once at start. The certificate must cover the ADN. */
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <nghttp3/nghttp3.h>
#include <openssl/err.h>
#include <openssl/quic.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "dns_wire.h"
#include "secret_vk.h"
#include "doh3_req.h"
#include "policy_live.h"
#include "quic_srv.h"
#include "relay_pool.h"
#include "sandbox.h"

#define MAX_PEM 65536
#define H3_MAX_REQUESTS 100 /* in progress per connection */
#define H3_MAX_STREAMS 128  /* with the client's unidirectional ones */
#define H3_CONN_SLOTS 16384
#define H3_QUEUE_LEN 1024
#define H3_REQUEST_MS 5000   /* to receive a whole request */
#define H3_RESPONSE_MS 10000 /* to get the response accepted */
#define H3_CLOSE_MS 2000
#define H3_SHUTDOWN_MS 5000
#define H3_VECS 8
#define H3_POLL_ITEMS (1 + H3_MAX_STREAMS)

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

/* ── Config and certificate ──────────────────────────────────────────────── */
static char g_valkey_host[256] = "127.0.0.1";
static int g_valkey_port = 6379;
static char g_valkey_pass[256] = "";
static int g_port = 8444;
static int g_workers = 64;
static char g_adn[256] = "";
static int g_cert_from_files = 0;
/* changed by the watcher thread, read by the loop */
static pthread_mutex_t g_cfg_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_dns_port = 5354;
static int g_max_conns = 1024;
static int g_relay_timeout_ms = 8000;
static quic_cert_slot_t g_cert = QUIC_CERT_SLOT_INIT;
static const unsigned char H3_ALPN[] = {2, 'h', '3'};

static vkc_conn_t vk = {.fd = -1};
static pthread_mutex_t g_vk_mutex = PTHREAD_MUTEX_INITIALIZER;

static int vk_get(const char *key, char *out, int olen) {
    pthread_mutex_lock(&g_vk_mutex);
    vkc_reply_t r;
    if (vkc_ensure_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass) < 0 ||
        vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 2, "GET", key) < 0) {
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

static int config_int(const char *key, int def, int lo, int hi) {
    char v[32];
    if (!vk_get(key, v, sizeof(v)) || !v[0])
        return def;
    int n = atoi(v);
    return n >= lo && n <= hi ? n : def;
}

static void config_reload(void) {
    int dns = config_int("config:doh3_dns_port", 5354, 1, 65535);
    int conns = config_int("config:doh3_max_conns", 1024, 1, H3_CONN_SLOTS);
    int ms = config_int("config:doh3_relay_timeout_ms", 8000, 100, 60000);
    pthread_mutex_lock(&g_cfg_mutex);
    g_dns_port = dns;
    g_max_conns = conns;
    g_relay_timeout_ms = ms;
    pthread_mutex_unlock(&g_cfg_mutex);
}

static int read_file(const char *path, char *out, size_t cap) {
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    size_t n = fread(out, 1, cap - 1, f);
    int whole = feof(f);
    fclose(f);
    out[n] = 0;
    return n > 0 && whole;
}

/* cert:current, else config:tls_*_pem, as the other daemons. */
static int cert_from_valkey(char *cert, size_t ccap, char *key, size_t kcap) {
    char blob[MAX_PEM];
    int got = vk_get_secret("cert:current", blob, sizeof(blob));
    if (got < 0)
        return 0; /* not a reason to fall back to an older certificate */
    if (got && blob[0] && cert_current_split(blob, cert, ccap, key, kcap) == 0)
        return 1;
    return vk_get("config:tls_cert_pem", cert, (int) ccap) && cert[0] &&
           vk_get_secret("config:tls_key_pem", key, kcap) == 1 && key[0];
}

/* Parse, require that the certificate covers the ADN, and only then put it in
 * use: otherwise the previous one stays. */
static void cert_load(const char *cert_pem, const char *key_pem) {
    quic_cert_t next;
    if (!quic_cert_parse(cert_pem, key_pem, &next)) {
        dns_log(LOG_ERR, "[TLS] certificate or key unusable — keeping the previous one\n");
        return;
    }
    if (X509_check_host(next.leaf, g_adn, 0, 0, NULL) != 1) {
        dns_log(LOG_ERR, "[TLS] certificate does not cover config:doh3_adn %s — rejected\n", g_adn);
        quic_cert_free(&next);
        return;
    }
    quic_cert_set(&g_cert, &next);
    dns_log(LOG_INFO, "[TLS] certificate (re)loaded\n");
}

static void cert_reload(void) {
    char cert[MAX_PEM], key[MAX_PEM];
    if (g_cert_from_files)
        return;
    if (cert_from_valkey(cert, sizeof(cert), key, sizeof(key)))
        cert_load(cert, key);
    else
        dns_log(LOG_WARNING, "[TLS] no usable certificate in Valkey — keeping the previous one\n");
    OPENSSL_cleanse(key, sizeof(key));
}

static void on_reconnect(void *ctx) {
    (void) ctx;
    cert_reload();
    config_reload();
}

static void on_key(const char *key, void *ctx) {
    (void) ctx;
    if (strstr(key, "cert:current") || strstr(key, "config:tls_"))
        cert_reload();
    else
        config_reload();
}

/* ── Connections and streams ─────────────────────────────────────────────── */
typedef struct {
    int64_t id;
    SSL *ssl;
    int ours; /* one of our unidirectional streams */
    int bidi; /* a request */
    apid_h2req_t req;
    int read_done;
    int complete;  /* the whole request has arrived */
    int handled;   /* answered or handed to the relay */
    int submitted; /* response given to nghttp3 */
    int concluded;
    int blocked;
    int dead;
    uint64_t dead_code;
    uint64_t serial; /* of the relay job awaited, 0 if none */
    long deadline;
    uint8_t *resp;
    size_t resp_len;
    int resp_given;
} h3_stream_t;

typedef struct {
    SSL *ssl;
    nghttp3_conn *h3;
    struct sockaddr_storage peer;
    int slot;
    h3_stream_t *streams[H3_MAX_STREAMS];
    int nstreams;
    int closing;
    uint64_t close_code;
    long close_deadline;
    int dirty; /* may have something to write */
} h3_conn_t;

static h3_conn_t *g_conns[H3_CONN_SLOTS];
static int g_nconns;
static int g_slot_top; /* one past the highest slot used */
static relay_pool_t *g_pool;
static relay_cq_t *g_cq;
static uint64_t g_serial;
static volatile sig_atomic_t g_stop;
static int g_stop_fd = -1;

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static h3_stream_t *stream_find(h3_conn_t *c, int64_t id) {
    for (int i = 0; i < c->nstreams; i++)
        if (c->streams[i]->id == id)
            return c->streams[i];
    return NULL;
}

static h3_stream_t *stream_add(h3_conn_t *c, SSL *ssl) {
    if (c->nstreams >= H3_MAX_STREAMS)
        return NULL;
    h3_stream_t *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    s->ssl = ssl;
    s->id = (int64_t) SSL_get_stream_id(ssl);
    SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    c->streams[c->nstreams++] = s;
    return s;
}

static void stream_reset(SSL *ssl, uint64_t code) {
    SSL_STREAM_RESET_ARGS args = {.quic_error_code = code};
    SSL_stream_reset(ssl, &args, sizeof(args));
}

static void stream_drop(h3_conn_t *c, int i) {
    h3_stream_t *s = c->streams[i];
    SSL_free(s->ssl);
    apid_h2req_free(&s->req);
    free(s->resp);
    free(s);
    c->streams[i] = c->streams[--c->nstreams];
}

static void conn_free(h3_conn_t *c) {
    while (c->nstreams)
        stream_drop(c, 0);
    nghttp3_conn_del(c->h3);
    SSL_free(c->ssl);
    g_conns[c->slot] = NULL;
    free(c);
    g_nconns--;
}

/* Send CONNECTION_CLOSE; the connection is freed once that is done. */
static void conn_close(h3_conn_t *c, uint64_t code) {
    if (c->closing)
        return;
    c->closing = 1;
    c->close_code = code;
    c->close_deadline = now_ms() + H3_CLOSE_MS;
}

/* 1 once it may be freed. */
static int conn_closing_step(h3_conn_t *c) {
    /* A close sent before the handshake is done does not reach the client. */
    if (!SSL_is_init_finished(c->ssl) && now_ms() < c->close_deadline) {
        SSL_CONN_CLOSE_INFO info;
        return SSL_get_conn_close_info(c->ssl, &info, sizeof(info)) == 1;
    }
    SSL_SHUTDOWN_EX_ARGS args = {.quic_error_code = c->close_code};
    int r = SSL_shutdown_ex(c->ssl, SSL_SHUTDOWN_FLAG_RAPID | SSL_SHUTDOWN_FLAG_NO_BLOCK, &args,
                            sizeof(args));
    return r != 0 || now_ms() >= c->close_deadline;
}

static void conn_h3_error(h3_conn_t *c, int rv) {
    conn_close(c, nghttp3_err_infer_quic_app_error_code(rv));
}

/* ── nghttp3 callbacks ───────────────────────────────────────────────────── */
static int cb_recv_header(nghttp3_conn *h3, int64_t id, int32_t token, nghttp3_rcbuf *name,
                          nghttp3_rcbuf *value, uint8_t flags, void *cu, void *su) {
    (void) h3;
    (void) token;
    (void) flags;
    (void) su;
    h3_stream_t *s = stream_find(cu, id);
    if (s && s->bidi && !s->handled) {
        nghttp3_vec n = nghttp3_rcbuf_get_buf(name);
        nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
        doh3_req_header(&s->req, n.base, n.len, v.base, v.len);
    }
    return 0;
}

static int cb_recv_data(nghttp3_conn *h3, int64_t id, const uint8_t *data, size_t len, void *cu,
                        void *su) {
    (void) h3;
    (void) su;
    h3_stream_t *s = stream_find(cu, id);
    if (s && s->bidi && !s->handled)
        doh3_req_data(&s->req, data, len);
    return 0;
}

static int cb_end_stream(nghttp3_conn *h3, int64_t id, void *cu, void *su) {
    (void) h3;
    (void) su;
    h3_stream_t *s = stream_find(cu, id);
    if (s && s->bidi)
        s->complete = 1;
    return 0;
}

/* nghttp3 asks us to reset a stream (a malformed request, say). */
static int cb_reset_stream(nghttp3_conn *h3, int64_t id, uint64_t code, void *cu, void *su) {
    (void) h3;
    (void) su;
    h3_stream_t *s = stream_find(cu, id);
    if (s && !s->dead) {
        s->dead = 1;
        s->dead_code = code;
        stream_reset(s->ssl, code);
    }
    return 0;
}

static nghttp3_ssize cb_read_data(nghttp3_conn *h3, int64_t id, nghttp3_vec *vec, size_t n,
                                  uint32_t *flags, void *cu, void *su) {
    (void) h3;
    (void) su;
    (void) n;
    h3_stream_t *s = stream_find(cu, id);
    if (!s)
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    *flags |= NGHTTP3_DATA_FLAG_EOF;
    if (s->resp_given || !s->resp_len)
        return 0;
    s->resp_given = 1;
    vec[0].base = s->resp;
    vec[0].len = s->resp_len;
    return 1;
}

/* ── Responses ───────────────────────────────────────────────────────────── */
static void respond(h3_conn_t *c, h3_stream_t *s, int code, const char *ctype, const uint8_t *body,
                    size_t len) {
    s->handled = 1;
    s->serial = 0;
    s->resp = malloc(len ? len : 1);
    if (!s->resp) {
        s->dead = 1;
        s->dead_code = NGHTTP3_H3_INTERNAL_ERROR;
        stream_reset(s->ssl, s->dead_code);
        return;
    }
    memcpy(s->resp, body, len);
    s->resp_len = len;
    char status[4], clen[24];
    snprintf(status, sizeof(status), "%d", code);
    snprintf(clen, sizeof(clen), "%zu", len);
    /* max-age=0 is always within RFC 8484 §5.1 without reading the answer; an
     * answer that depends on who asked is not to be stored at all. */
    const char *cc = pol_live_enabled() ? "no-store" : "max-age=0";
#define NV(n, v)                                                                                   \
    {                                                                                              \
        (uint8_t *) (n), (uint8_t *) (v), strlen(n), strlen(v), NGHTTP3_NV_FLAG_NONE               \
    }
    const nghttp3_nv nva[] = {NV(":status", status), NV("content-type", ctype),
                              NV("content-length", clen), NV("cache-control", cc)};
#undef NV
    const nghttp3_data_reader reader = {cb_read_data};
    if (nghttp3_conn_submit_response(c->h3, s->id, nva, 4, &reader) != 0) {
        s->dead = 1;
        s->dead_code = NGHTTP3_H3_INTERNAL_ERROR;
        stream_reset(s->ssl, s->dead_code);
        return;
    }
    s->submitted = 1;
    s->deadline = now_ms() + H3_RESPONSE_MS;
    c->dirty = 1;
}

static void respond_text(h3_conn_t *c, h3_stream_t *s, const api_resp_t *rs) {
    respond(c, s, rs->code, "text/plain", rs->body, (size_t) rs->blen);
}

/* A request has arrived in full, or has been refused while arriving. */
static void handle_request(h3_conn_t *c, h3_stream_t *s) {
    static uint8_t msg[DOH3_MAX_DNS]; /* the loop thread only */
    api_resp_t rs = {0};
    const char *token = NULL;
    proxy_identity_t id;
    s->handled = 1;
    int n = doh3_req_dns(&s->req, msg, &token, &rs);
    if (n >= 0 && token) {
        int code = pol_live_identify(token, &id);
        if (code != 200) {
            if (code == 503)
                dns_log(LOG_ERR, "[doh3d] a token was used but config:policy_token_key is not "
                                 "set\n");
            api_send(&rs, code, code == 404 ? "unknown endpoint\n" : "tokens are not configured\n");
            n = -1;
        }
    }
    if (n >= 0) {
        pthread_mutex_lock(&g_cfg_mutex);
        int port = g_dns_port, ms = g_relay_timeout_ms;
        pthread_mutex_unlock(&g_cfg_mutex);
        s->serial = ++g_serial;
        uint64_t tag = (uint64_t) c->slot << 48 | s->serial;
        if (relay_pool_submit_id(g_pool, g_cq, tag, port, (struct sockaddr *) &c->peer,
                                 token ? &id : NULL, msg, n, ms) == 0) {
            api_resp_free(&rs);
            return;
        }
        api_send(&rs, 503, "busy\n");
    }
    respond_text(c, s, &rs);
    api_resp_free(&rs);
}

static void relay_done(void) {
    relay_result_t *r;
    while ((r = relay_cq_pop(g_cq)) != NULL) {
        /* look the connection and stream up again: either may be gone */
        h3_conn_t *c = g_conns[(r->tag >> 48) % H3_CONN_SLOTS];
        uint64_t serial = r->tag & 0xFFFFFFFFFFFFull;
        for (int i = 0; c && !c->closing && i < c->nstreams; i++) {
            h3_stream_t *s = c->streams[i];
            if (s->serial != serial || s->dead)
                continue;
            if (r->len < 0) {
                api_resp_t rs = {0};
                api_send(&rs, 502, "no answer from the resolver\n");
                respond_text(c, s, &rs);
                api_resp_free(&rs);
            } else {
                respond(c, s, 200, "application/dns-message", r->msg, (size_t) r->len);
            }
            break;
        }
        relay_result_free(r);
    }
}

/* ── Connection I/O ──────────────────────────────────────────────────────── */
static int open_uni(h3_conn_t *c, int64_t *id) {
    SSL *u = SSL_new_stream(c->ssl, SSL_STREAM_FLAG_UNI | SSL_STREAM_FLAG_NO_BLOCK);
    if (!u)
        return 0;
    h3_stream_t *s = stream_add(c, u);
    if (!s) {
        SSL_free(u);
        return 0;
    }
    s->ours = 1;
    s->read_done = 1;
    *id = s->id;
    return 1;
}

/* Once the handshake is done: nghttp3 and our control and QPACK streams. */
static int conn_h3_setup(h3_conn_t *c) {
    static const nghttp3_callbacks cbs = {.recv_header = cb_recv_header,
                                          .recv_data = cb_recv_data,
                                          .end_stream = cb_end_stream,
                                          .reset_stream = cb_reset_stream};
    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    settings.max_field_section_size = DOH3_MAX_HEADERS;
    /* the QPACK dynamic table stays at its default, none */
    if (nghttp3_conn_server_new(&c->h3, &cbs, &settings, NULL, c) != 0)
        return 0;
    nghttp3_conn_set_max_client_streams_bidi(c->h3, H3_MAX_REQUESTS);
    int64_t ctrl, qenc, qdec;
    return open_uni(c, &ctrl) && open_uni(c, &qenc) && open_uni(c, &qdec) &&
           nghttp3_conn_bind_control_stream(c->h3, ctrl) == 0 &&
           nghttp3_conn_bind_qpack_streams(c->h3, qenc, qdec) == 0;
}

static void accept_streams(h3_conn_t *c) {
    SSL *ssl;
    while ((ssl = SSL_accept_stream(c->ssl, SSL_ACCEPT_STREAM_NO_BLOCK)) != NULL) {
        int bidi = SSL_get_stream_type(ssl) == SSL_STREAM_TYPE_BIDI;
        int requests = 0;
        for (int i = 0; i < c->nstreams; i++)
            requests += c->streams[i]->bidi;
        h3_stream_t *s = bidi && requests >= H3_MAX_REQUESTS ? NULL : stream_add(c, ssl);
        if (!s) {
            if (bidi)
                stream_reset(ssl, NGHTTP3_H3_REQUEST_REJECTED);
            SSL_free(ssl);
            if (!bidi) {
                conn_close(c, NGHTTP3_H3_EXCESSIVE_LOAD);
                return;
            }
            continue;
        }
        s->bidi = bidi;
        s->deadline = bidi ? now_ms() + H3_REQUEST_MS : 0;
    }
}

static void read_stream(h3_conn_t *c, h3_stream_t *s) {
    static uint8_t buf[16384]; /* the loop thread only */
    while (!s->read_done && !s->dead && !c->closing) {
        size_t got = 0;
        ERR_clear_error();
        int r = SSL_read_ex(s->ssl, buf, sizeof(buf), &got);
        if (r > 0) {
            nghttp3_ssize n = nghttp3_conn_read_stream(c->h3, s->id, buf, got, 0);
            if (n < 0)
                conn_h3_error(c, (int) n);
            c->dirty = 1;
            continue;
        }
        int err = SSL_get_error(s->ssl, r);
        if (err == SSL_ERROR_WANT_READ)
            return;
        s->read_done = 1;
        c->dirty = 1;
        if (err == SSL_ERROR_ZERO_RETURN) {
            nghttp3_ssize n = nghttp3_conn_read_stream(c->h3, s->id, NULL, 0, 1);
            if (n < 0)
                conn_h3_error(c, (int) n);
        } else if (SSL_get_stream_read_state(s->ssl) == SSL_STREAM_STATE_RESET_REMOTE) {
            /* the client gave up; a reset control stream is fatal */
            s->dead = 1;
            s->dead_code = NGHTTP3_H3_REQUEST_CANCELLED;
            if (!s->bidi) {
                int rv = nghttp3_conn_close_stream(c->h3, s->id, s->dead_code);
                if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND)
                    conn_h3_error(c, rv);
            }
        }
    }
}

/* Hand nghttp3's output to QUIC until it has no more or nothing is accepted. */
static void write_streams(h3_conn_t *c) {
    for (int i = 0; i < c->nstreams; i++)
        if (c->streams[i]->blocked) {
            c->streams[i]->blocked = 0;
            nghttp3_conn_unblock_stream(c->h3, c->streams[i]->id);
        }
    while (!c->closing) {
        nghttp3_vec vec[H3_VECS];
        int64_t id = -1;
        int fin = 0;
        nghttp3_ssize n = nghttp3_conn_writev_stream(c->h3, &id, &fin, vec, H3_VECS);
        if (n < 0) {
            conn_h3_error(c, (int) n);
            return;
        }
        if (id < 0)
            return;
        h3_stream_t *s = stream_find(c, id);
        if (!s || s->dead) {
            nghttp3_conn_shutdown_stream_write(c->h3, id);
            continue;
        }
        size_t total = 0, done = 0;
        int stuck = 0;
        for (nghttp3_ssize i = 0; i < n && !stuck; i++) {
            size_t off = 0;
            total += vec[i].len;
            while (off < vec[i].len) {
                size_t wrote = 0;
                ERR_clear_error();
                int r = SSL_write_ex(s->ssl, vec[i].base + off, vec[i].len - off, &wrote);
                if (r <= 0) {
                    int err = SSL_get_error(s->ssl, r);
                    if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
                        stuck = 1;
                    } else { /* the client stopped reading */
                        s->dead = 1;
                        s->dead_code = NGHTTP3_H3_REQUEST_CANCELLED;
                        stuck = 2;
                    }
                    break;
                }
                off += wrote;
                done += wrote;
            }
        }
        if (stuck == 2) {
            nghttp3_conn_shutdown_stream_write(c->h3, id);
            continue;
        }
        /* OpenSSL has copied the data, so it counts as acknowledged */
        if (nghttp3_conn_add_write_offset(c->h3, id, done) != 0 ||
            nghttp3_conn_add_ack_offset(c->h3, id, done) != 0) {
            conn_close(c, NGHTTP3_H3_INTERNAL_ERROR);
            return;
        }
        if (stuck || done < total) {
            s->blocked = 1;
            nghttp3_conn_block_stream(c->h3, id);
        } else if (fin) {
            SSL_stream_conclude(s->ssl, 0);
            s->concluded = 1;
        }
    }
}

/* Is there anything to do on this connection? Cheap for an idle one. */
static int conn_ready(h3_conn_t *c) {
    SSL_POLL_ITEM items[H3_POLL_ITEMS];
    size_t n = 0;
    items[n].desc = SSL_as_poll_descriptor(c->ssl);
    items[n].events = SSL_POLL_EVENT_EC | SSL_POLL_EVENT_ECD | SSL_POLL_EVENT_IS;
    n++;
    for (int i = 0; i < c->nstreams; i++) {
        h3_stream_t *s = c->streams[i];
        uint64_t ev = s->read_done ? 0 : SSL_POLL_EVENT_R | SSL_POLL_EVENT_ER;
        if (s->blocked)
            ev |= SSL_POLL_EVENT_W | SSL_POLL_EVENT_EW;
        if (!ev || s->dead)
            continue;
        items[n].desc = SSL_as_poll_descriptor(s->ssl);
        items[n].events = ev;
        n++;
    }
    struct timeval zero = {0, 0};
    size_t ready = 0;
    if (!SSL_poll(items, n, sizeof(items[0]), &zero, SSL_POLL_FLAG_NO_HANDLE_EVENTS, &ready))
        return -1;
    if (items[0].revents & (SSL_POLL_EVENT_EC | SSL_POLL_EVENT_ECD))
        return -1;
    return ready > 0;
}

static void conn_step(h3_conn_t *c) {
    if (c->closing) {
        if (conn_closing_step(c))
            conn_free(c);
        return;
    }
    if (!c->h3) {
        SSL_CONN_CLOSE_INFO info;
        if (SSL_get_conn_close_info(c->ssl, &info, sizeof(info)) == 1) {
            conn_free(c);
            return;
        }
        if (!SSL_is_init_finished(c->ssl))
            return;
        if (!conn_h3_setup(c)) {
            conn_close(c, NGHTTP3_H3_INTERNAL_ERROR);
            return;
        }
        c->dirty = 1;
    }
    int ready = conn_ready(c);
    if (ready < 0) {
        conn_free(c);
        return;
    }
    if (ready) {
        c->dirty = 1;
        accept_streams(c);
        /* the client's control stream may be newer than a request */
        for (int i = 0; i < c->nstreams && !c->closing; i++)
            read_stream(c, c->streams[i]);
    }
    long now = now_ms();
    for (int i = 0; i < c->nstreams && !c->closing; i++) {
        h3_stream_t *s = c->streams[i];
        if (!s->bidi)
            continue;
        if (!s->handled && !s->dead && (s->complete || s->req.status))
            handle_request(c, s);
        if (!s->dead && s->deadline && now >= s->deadline) {
            if (!s->handled) { /* never finished its request */
                s->dead = 1;
                s->dead_code = NGHTTP3_H3_REQUEST_INCOMPLETE;
            } else if (s->submitted && !s->concluded) {
                s->dead = 1;
                s->dead_code = NGHTTP3_H3_REQUEST_CANCELLED;
            } else if (s->concluded) {
                s->read_done = 1; /* answered early and still being sent to */
            }
            if (s->dead) {
                stream_reset(s->ssl, s->dead_code);
                c->dirty = 1;
            }
        }
    }
    if (c->dirty && !c->closing) {
        c->dirty = 0;
        write_streams(c);
    }
    for (int i = c->nstreams - 1; i >= 0 && !c->closing; i--) {
        h3_stream_t *s = c->streams[i];
        if (!s->bidi || !(s->dead || (s->concluded && s->read_done)))
            continue;
        int rv =
            nghttp3_conn_close_stream(c->h3, s->id, s->dead ? s->dead_code : NGHTTP3_H3_NO_ERROR);
        if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND)
            conn_h3_error(c, rv);
        stream_drop(c, i);
    }
}

static void accept_conns(SSL *listener) {
    SSL *ssl;
    while ((ssl = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK)) != NULL) {
        pthread_mutex_lock(&g_cfg_mutex);
        int max = g_max_conns;
        pthread_mutex_unlock(&g_cfg_mutex);
        int slot = 0;
        while (slot < H3_CONN_SLOTS && g_conns[slot])
            slot++;
        h3_conn_t *c = slot < H3_CONN_SLOTS ? calloc(1, sizeof(*c)) : NULL;
        if (!c) {
            SSL_free(ssl);
            continue;
        }
        c->ssl = ssl;
        c->slot = slot;
        g_conns[slot] = c;
        g_nconns++;
        if (slot >= g_slot_top)
            g_slot_top = slot + 1;
        SSL_set_blocking_mode(ssl, 0);
        SSL_set_default_stream_mode(ssl, SSL_DEFAULT_STREAM_MODE_NONE);
        SSL_set_incoming_stream_policy(ssl, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0);
        if (g_nconns > max) {
            conn_close(c, NGHTTP3_H3_EXCESSIVE_LOAD);
        } else if (!quic_peer_sockaddr(ssl, &c->peer)) {
            /* never relay without the client: it would pass as loopback */
            conn_close(c, NGHTTP3_H3_INTERNAL_ERROR);
        }
    }
}

/* ── The loop ────────────────────────────────────────────────────────────── */
static void timeout_min(SSL *ssl, long *ms) {
    struct timeval tv;
    int infinite = 1;
    if (SSL_get_event_timeout(ssl, &tv, &infinite) != 1 || infinite)
        return;
    long t = tv.tv_sec * 1000 + (tv.tv_usec + 999) / 1000;
    if (t < *ms)
        *ms = t;
}

static void deadline_min(long deadline, long now, long *ms) {
    long t = deadline > now ? deadline - now : 0;
    if (t < *ms)
        *ms = t;
}

static void conns_step(void) {
    for (int i = 0; i < g_slot_top; i++)
        if (g_conns[i])
            conn_step(g_conns[i]);
    while (g_slot_top > 0 && !g_conns[g_slot_top - 1])
        g_slot_top--;
}

/* GOAWAY: no new requests; those in progress are finished. */
static void goaway_all(void) {
    for (int i = 0; i < g_slot_top; i++) {
        h3_conn_t *c = g_conns[i];
        if (!c || !c->h3 || c->closing)
            continue;
        nghttp3_conn_submit_shutdown_notice(c->h3);
        write_streams(c);
        nghttp3_conn_shutdown(c->h3);
        write_streams(c);
    }
}

static int requests_open(void) {
    for (int i = 0; i < g_slot_top; i++)
        for (int k = 0; g_conns[i] && k < g_conns[i]->nstreams; k++)
            if (g_conns[i]->streams[k]->bidi)
                return 1;
    return 0;
}

static void serve(SSL **listeners, const int *fds, int nl) {
    int stopping = 0;
    long stop_deadline = 0;
    for (;;) {
        long now = now_ms();
        long ms = 60000;
        /* every listener, the relay's completion queue and the stop signal */
        struct pollfd pfd[SVC_ADDR_MAX + 2];
        int n = 0;
        for (int i = 0; i < nl; i++) {
            pfd[n].fd = fds[i];
            pfd[n].events = (short) (POLLIN | (SSL_net_write_desired(listeners[i]) ? POLLOUT : 0));
            n++;
            timeout_min(listeners[i], &ms);
        }
        pfd[n].fd = relay_cq_fd(g_cq);
        pfd[n++].events = POLLIN;
        pfd[n].fd = stopping ? -1 : g_stop_fd;
        pfd[n++].events = POLLIN;
        for (int i = 0; i < g_slot_top; i++) {
            h3_conn_t *c = g_conns[i];
            if (!c)
                continue;
            timeout_min(c->ssl, &ms);
            if (c->closing)
                deadline_min(c->close_deadline, now, &ms);
            for (int k = 0; k < c->nstreams; k++)
                if (c->streams[k]->deadline && !c->streams[k]->serial)
                    deadline_min(c->streams[k]->deadline, now, &ms);
        }
        if (stopping)
            deadline_min(stop_deadline, now, &ms);
        if (poll(pfd, (nfds_t) n, (int) ms) < 0 && errno != EINTR) {
            dns_log(LOG_ERR, "[doh3d] poll failed: %s\n", strerror(errno));
            return;
        }
        for (int i = 0; i < nl; i++) {
            SSL_handle_events(listeners[i]);
            if (!stopping)
                accept_conns(listeners[i]);
        }
        relay_done();
        conns_step();
        for (int i = 0; i < nl; i++)
            SSL_handle_events(listeners[i]); /* send what was just written */

        if (g_stop && !stopping) {
            stopping = 1;
            stop_deadline = now_ms() + H3_SHUTDOWN_MS;
            dns_log(LOG_NOTICE, "[doh3d] shutting down\n");
            goaway_all();
        } else if (stopping && (!requests_open() || now_ms() >= stop_deadline)) {
            for (int i = 0; i < g_slot_top; i++)
                if (g_conns[i])
                    conn_close(g_conns[i], NGHTTP3_H3_NO_ERROR);
            for (int round = 0; g_nconns && round < 20; round++) {
                conns_step();
                for (int i = 0; i < nl; i++)
                    SSL_handle_events(listeners[i]);
                usleep(10000);
            }
            return;
        }
        /* a stream freed or data written may have left work behind */
        for (int i = 0; i < g_slot_top; i++)
            if (g_conns[i] && g_conns[i]->dirty)
                conns_step();
    }
}

static void on_signal(int sig) {
    (void) sig;
    g_stop = 1;
    uint64_t one = 1;
    ssize_t ignored = write(g_stop_fd, &one, sizeof(one));
    (void) ignored;
}

/* ── main ────────────────────────────────────────────────────────────────── */
static int startup_config(void) {
    vkc_log = dns_log;
    const char *host = getenv("DNS_VALKEY_HOST");
    const char *port = getenv("DNS_VALKEY_PORT");
    const char *pass = getenv("DNS_VALKEY_PASSWORD");
    safe_strcpy(g_valkey_host, host ? host : "127.0.0.1", sizeof(g_valkey_host));
    g_valkey_port = port ? atoi(port) : 6379;
    safe_strcpy(g_valkey_pass, pass ? pass : "", sizeof(g_valkey_pass));
    char v[64];
    if (!vk_get("config:doh3_enabled", v, sizeof(v)) || strcmp(v, "1")) {
        dns_log(LOG_NOTICE, "[doh3d] config:doh3_enabled is not 1 — nothing to do\n");
        return -1;
    }
    char sv[32] = "";
    vk_get("schema:version", sv, sizeof(sv));
    int sr = schema_version_check(sv);
    if (sr != SCHEMA_OK && sr != SCHEMA_MINOR_DIFF && sr != SCHEMA_ABSENT) {
        dns_log(LOG_ERR, "[Schema] schema:version %s incompatible with %s — refusing to start\n",
                sv, SCHEMA_VERSION_STR);
        return -1;
    }
    if (!vk_get("config:doh3_adn", g_adn, sizeof(g_adn)) || !g_adn[0]) {
        dns_log(LOG_ERR, "[doh3d] config:doh3_adn is required\n");
        return -1;
    }
    g_port = config_int("config:doh3_port", 8444, 1, 65535);
    g_workers = config_int("config:doh3_workers", 64, 1, 256);
    /* One https:// origin must not answer authoritatively over TCP and
     * recursively over QUIC (CLAUDE-DoH3.md D4). */
    int https = config_int("config:https_port", 8443, 1, 65535);
    int doh_tls = config_int("config:doh_tls_port", 0, 1, 65535);
    char backend[32] = "dnsd";
    vk_get("config:doh_backend", backend, sizeof(backend));
    /* With a management address of its own apid's https_port is another origin
     * (CLAUDE-anycast.md Add 4). */
    char mgmt[8] = "";
    const char *env = getenv("APID_MGMT_LISTEN");
    int separate =
        (env && *env) || (vk_get("config:apid_mgmt_listen", mgmt, sizeof(mgmt)) && mgmt[0]);
    if ((g_port == https && !separate) || (g_port == doh_tls && strcmp(backend, "resolverd"))) {
        dns_log(LOG_ERR, "[doh3d] config:doh3_port %d is a port apid answers from dnsd\n", g_port);
        return -1;
    }
    config_reload();
    return 0;
}

static void apply_doh3d_sandbox(void) {
    sandbox_config_t sb;
    sandbox_config_load(&sb, "doh3d", "DOH3D", vk_get);
    sb.seccomp_default = SANDBOX_SECCOMP_AUDIT;
    sb.extra_syscall_groups = SANDBOX_SYS_GETADDRINFO; /* hostname DNS_VALKEY_HOST */
    sb.log = dns_log;
    sb.tag = "doh3d";
    sandbox_apply(&sb);
}

/* The addresses of config:doh3d_listen / DOH3D_LISTEN: their number, 0 for no
 * list (the wildcard), -1 if the list is refused or cannot be read. */
static int listen_list(svc_addr_t *out) {
    char list[2048] = "";
    const char *env = getenv("DOH3D_LISTEN");
    if (!env || !*env) {
        pthread_mutex_lock(&g_vk_mutex);
        int rc = vkc_get3(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, "config:doh3d_listen",
                          list, sizeof(list));
        pthread_mutex_unlock(&g_vk_mutex);
        if (rc < 0) {
            dns_log(LOG_ERR, "[doh3d] config:doh3d_listen cannot be read\n");
            return -1;
        }
    }
    return svc_listen_load("DOH3D_LISTEN", "config:doh3d_listen", list, out, SVC_ADDR_MAX, dns_log);
}

static SSL *listener_new(SSL_CTX *ctx, int fd) {
    SSL *l = SSL_new_listener(ctx, 0);
    if (!l || !BIO_socket_nbio(fd, 1) || !SSL_set_fd(l, fd) || !SSL_set_blocking_mode(l, 0) ||
        !SSL_listen(l)) {
        SSL_free(l);
        return NULL;
    }
    return l;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    if (sec_startup("doh3d", dns_log) != 0 || startup_config() < 0)
        return 1;
    /* Certificate files are read now: the sandbox may hide them. */
    const char *cf = getenv("DOH3D_CERT_PEM");
    const char *kf = getenv("DOH3D_KEY_PEM");
    if ((cf && cf[0]) || (kf && kf[0])) {
        static char cert[MAX_PEM], key[MAX_PEM];
        if (!cf || !kf || !read_file(cf, cert, sizeof(cert)) || !read_file(kf, key, sizeof(key))) {
            dns_log(LOG_ERR, "[TLS] DOH3D_CERT_PEM and DOH3D_KEY_PEM must both be readable\n");
            return 1;
        }
        g_cert_from_files = 1;
        cert_load(cert, key);
        OPENSSL_cleanse(key, sizeof(key));
    } else {
        cert_reload();
    }
    if (!quic_cert_loaded(&g_cert)) {
        dns_log(LOG_ERR, "[doh3d] no usable certificate for %s — exiting\n", g_adn);
        return 1;
    }
    svc_addr_t addrs[SVC_ADDR_MAX];
    int listed = listen_list(addrs);
    if (listed < 0)
        return 1;
    int fds[SVC_ADDR_MAX], nl = 0;
    char names[SVC_ADDR_MAX][INET6_ADDRSTRLEN];
    const char *what = "";
    for (int i = 0; i < listed; i++) {
        svc_addr_text(&addrs[i], names[nl]);
        int fd = quic_bind(addrs[i].family, &addrs[i], g_port, &what);
        if (fd < 0) {
            dns_log(LOG_ERR, "[doh3d] cannot listen on %s :%d/udp (%s): %s\n", names[nl], g_port,
                    what, strerror(errno));
            return 1;
        }
        fds[nl++] = fd;
    }
    if (listed == 0) {
        int fd4 = quic_bind(AF_INET, NULL, g_port, &what);
        if (fd4 < 0) {
            dns_log(LOG_ERR, "[doh3d] IPv4 %s failed (:%d/udp): %s\n", what, g_port,
                    strerror(errno));
            return 1;
        }
        safe_strcpy(names[nl], "IPv4", sizeof(names[nl]));
        fds[nl++] = fd4;
        int fd6 = quic_bind(AF_INET6, NULL, g_port, &what);
        if (fd6 < 0) {
            dns_log(LOG_WARNING, "[doh3d] IPv6 %s failed (:%d/udp): %s\n", what, g_port,
                    strerror(errno));
        } else {
            safe_strcpy(names[nl], "IPv6", sizeof(names[nl]));
            fds[nl++] = fd6;
        }
    }
    /* eventfds before the sandbox: eventfd2 is not in its allow-list */
    g_cq = relay_cq_new();
    g_stop_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    SSL_CTX *ctx = quic_srv_ctx_new(H3_ALPN, SSL_DOMAIN_FLAG_SINGLE_THREAD, &g_cert);
    if (!g_cq || g_stop_fd < 0 || !ctx) {
        dns_log(LOG_ERR, "[doh3d] setup failed\n");
        return 1;
    }
    struct sigaction sa = {.sa_handler = on_signal};
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    apply_doh3d_sandbox();

    /* Every thread starts after this, so all of them run confined. */
    pol_live_cfg_t pcfg = {.daemon = "doh3d",
                           .host = g_valkey_host,
                           .port = g_valkey_port,
                           .pass = g_valkey_pass,
                           .log = dns_log,
                           .lookup_only = 1};
    pol_live_start(&pcfg);
    g_pool = relay_pool_new(g_workers, H3_QUEUE_LEN);
    if (!g_pool) {
        dns_log(LOG_ERR, "[doh3d] failed to start the relay workers\n");
        return 1;
    }
    static const char *prefixes[] = {"cert:current",
                                     "config:tls_cert_pem",
                                     "config:tls_key_pem",
                                     "config:doh3_dns_port",
                                     "config:doh3_max_conns",
                                     "config:doh3_relay_timeout_ms",
                                     NULL};
    static keyspace_watch_config_t kcfg;
    kcfg.host = g_valkey_host;
    kcfg.port = g_valkey_port;
    kcfg.pass = g_valkey_pass;
    kcfg.prefixes = prefixes;
    kcfg.on_reconnect = on_reconnect;
    kcfg.on_key = on_key;
    kcfg.log = dns_log;
    kcfg.tag = "doh3d";
    pthread_t kt;
    if (pthread_create(&kt, NULL, keyspace_watch_loop, &kcfg) == 0)
        pthread_detach(kt);

    SSL *listeners[SVC_ADDR_MAX];
    for (int i = 0; i < nl; i++) {
        listeners[i] = listener_new(ctx, fds[i]);
        if (!listeners[i]) {
            dns_log(LOG_ERR, "[doh3d] listener setup failed\n");
            return 1;
        }
        dns_log(LOG_NOTICE, "[doh3d] listening on %s :%d/udp (h3), for %s\n", names[i], g_port,
                g_adn);
    }
    serve(listeners, fds, nl);
    for (int i = 0; i < nl; i++)
        SSL_free(listeners[i]);
    SSL_CTX_free(ctx);
    return 0;
}
