/* apid_h2.c — see apid_h2.h. Neither the nghttp2 session nor the SSL object is
 * ever touched by a relay worker: results come back through the completion
 * queue and are submitted here. */
#include "apid_h2.h"

#include <errno.h>
#include <fcntl.h>
#include <nghttp2/nghttp2.h>
#include <openssl/err.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define H2_MAX_STREAMS 100
#define H2_REQUEST_MS 10000                  /* to receive a request, not restarted by data */
#define H2_RESPONSE_MS 30000                 /* to answer it and get the answer out */
#define H2_IDLE_MS 30000                     /* with no stream open */
#define H2_CONN_BYTES (1024 * 1024)          /* request data held per connection */
#define H2_MGMT_CONN_BYTES (5 * 1024 * 1024) /* room for one policy upload */
#define H2_RESET_BURST 100
#define H2_RESET_RATE 10
#define H2_IN_BUF 16384
#define H2_OUT_BUF (16384 + 1024) /* one maximum frame and its header */

typedef struct h2_stream {
    struct h2_stream *next;
    int32_t id;
    apid_h2req_t req;
    int dispatched;
    int alt_svc;
    api_resp_t rs;
    int sent;
    long long deadline;
} h2_stream_t;

typedef struct {
    int fd;
    SSL *ssl;
    int is_mgmt;
    const apid_h2_cfg_t *cfg;
    nghttp2_session *session;
    relay_cq_t *cq;
    struct sockaddr_storage peer;
    h2_stream_t *streams;
    int nstreams;
    int relays; /* jobs in the pool, including those of reset streams */
    size_t held;
    long long idle_since;
    uint8_t out[H2_OUT_BUF];
    int out_len;
    int out_off;
    long long out_since; /* when pending output last moved */
    int want_write;      /* TLS needs the socket writable to go on */
} h2_conn_t;

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static h2_stream_t *stream_find(h2_conn_t *c, int32_t id) {
    for (h2_stream_t *s = c->streams; s; s = s->next)
        if (s->id == id)
            return s;
    return NULL;
}

static size_t conn_bytes(const h2_conn_t *c) {
    return c->is_mgmt ? H2_MGMT_CONN_BYTES : H2_CONN_BYTES;
}

static void stream_free(h2_conn_t *c, h2_stream_t *s) {
    h2_stream_t **pp = &c->streams;
    while (*pp && *pp != s)
        pp = &(*pp)->next;
    if (*pp)
        *pp = s->next;
    c->held -= s->req.held;
    apid_h2req_free(&s->req);
    api_resp_free(&s->rs);
    free(s);
    if (--c->nstreams == 0)
        c->idle_since = now_ms();
}

static ssize_t body_read(nghttp2_session *session, int32_t id, uint8_t *buf, size_t length,
                         uint32_t *flags, nghttp2_data_source *source, void *user) {
    (void) session;
    (void) id;
    (void) user;
    h2_stream_t *s = source->ptr;
    size_t left = (size_t) (s->rs.blen - s->sent);
    size_t n = left < length ? left : length;
    if (n)
        memcpy(buf, s->rs.body + s->sent, n);
    s->sent += (int) n;
    if (s->sent >= s->rs.blen)
        *flags |= NGHTTP2_DATA_FLAG_EOF;
    return (ssize_t) n;
}

static nghttp2_nv nv(const char *name, const char *value) {
    nghttp2_nv h = {(uint8_t *) name, (uint8_t *) value, strlen(name), strlen(value),
                    NGHTTP2_NV_FLAG_NONE};
    return h;
}

static void respond(h2_conn_t *c, h2_stream_t *s) {
    char status[8];
    char length[16];
    snprintf(status, sizeof(status), "%d", s->rs.code);
    snprintf(length, sizeof(length), "%d", s->rs.blen);
    char alt[48];
    nghttp2_nv h[5];
    size_t n = 0;
    h[n++] = nv(":status", status);
    h[n++] = nv("content-type", s->rs.ctype);
    h[n++] = nv("content-length", length);
    if (!strcmp(s->rs.ctype, "application/dns-message"))
        h[n++] = nv("cache-control", c->cfg->answers_private && c->cfg->answers_private()
                                         ? "no-store"
                                         : "max-age=0"); /* RFC 8484 §5.1 */
    if (s->alt_svc) {
        snprintf(alt, sizeof(alt), "h3=\":%d\"; ma=3600", c->cfg->alt_svc_port);
        h[n++] = nv("alt-svc", alt);
    }
    nghttp2_data_provider body = {.source = {.ptr = s}, .read_callback = body_read};
    if (nghttp2_submit_response(c->session, s->id, h, n, &body) != 0)
        nghttp2_submit_rst_stream(c->session, NGHTTP2_FLAG_NONE, s->id, NGHTTP2_INTERNAL_ERROR);
}

static void refuse(h2_conn_t *c, h2_stream_t *s, int code, const char *text) {
    s->dispatched = 1;
    s->deadline = now_ms() + H2_RESPONSE_MS;
    api_send(&s->rs, code, text);
    respond(c, s);
}

/* A request is complete: answer it, or hand its query to the relay pool. */
static void dispatch(h2_conn_t *c, h2_stream_t *s) {
    api_req_t rq = {.is_mgmt = c->is_mgmt, .have_peer = 1, .peer = c->peer};
    s->dispatched = 1;
    s->deadline = now_ms() + H2_RESPONSE_MS;
    if (apid_h2req_finish(&s->req, &rq) != 0) {
        refuse(c, s, 400, "bad request\n");
        return;
    }
    if (!api_doh_path(rq.path)) {
        if (c->cfg->doh_only && strcmp(rq.path, "/health")) {
            refuse(c, s, 404, "unknown endpoint\n");
            return;
        }
        c->cfg->handle(&rq, &s->rs);
        respond(c, s);
        return;
    }
    s->alt_svc = c->cfg->alt_svc_port && api_authority_is(s->req.authority, c->cfg->alt_svc_host);
    /* A token is a credential: it is not accepted in clear. */
    const char *token = api_doh_token(rq.path);
    proxy_identity_t id;
    if (token && (!c->ssl || !c->cfg->identify)) {
        refuse(c, s, 404, "unknown endpoint\n");
        return;
    }
    if (token && c->cfg->identify(token, &id, &s->rs) != 0) {
        respond(c, s);
        return;
    }
    uint8_t pkt[APID_MAX_DNS];
    int len = doh_extract(&rq, pkt, c->cfg->max_dns, &s->rs);
    if (len < 0) {
        respond(c, s);
        return;
    }
    if (c->relays >= H2_MAX_STREAMS ||
        relay_pool_submit_id(c->cfg->pool, c->cq, (uint64_t) s->id, c->cfg->dns_port,
                             (const struct sockaddr *) &c->peer, token ? &id : NULL, pkt, len,
                             c->cfg->relay_timeout_ms) != 0) {
        refuse(c, s, 503, "busy\n");
        return;
    }
    c->relays++;
}

static int on_begin_headers(nghttp2_session *session, const nghttp2_frame *frame, void *user) {
    h2_conn_t *c = user;
    if (frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_REQUEST)
        return 0;
    h2_stream_t *s = calloc(1, sizeof(*s));
    if (!s)
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    s->id = frame->hd.stream_id;
    s->req.mgmt = c->is_mgmt;
    s->deadline = now_ms() + H2_REQUEST_MS;
    s->next = c->streams;
    c->streams = s;
    c->nstreams++;
    nghttp2_session_set_stream_user_data(session, s->id, s);
    return 0;
}

static int on_header(nghttp2_session *session, const nghttp2_frame *frame, const uint8_t *name,
                     size_t nlen, const uint8_t *value, size_t vlen, uint8_t flags, void *user) {
    (void) flags;
    h2_conn_t *c = user;
    h2_stream_t *s = nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);
    if (!s || s->dispatched)
        return 0;
    size_t before = s->req.held;
    apid_h2req_header(&s->req, name, nlen, value, vlen);
    c->held += s->req.held - before;
    return 0;
}

static int on_data(nghttp2_session *session, uint8_t flags, int32_t id, const uint8_t *data,
                   size_t len, void *user) {
    (void) flags;
    h2_conn_t *c = user;
    h2_stream_t *s = nghttp2_session_get_stream_user_data(session, id);
    if (!s || s->dispatched)
        return 0;
    size_t before = s->req.held;
    apid_h2req_data(&s->req, data, len);
    c->held += s->req.held - before;
    if (s->req.status == 413)
        refuse(c, s, 413, "request body too large\n");
    else if (c->held > conn_bytes(c))
        refuse(c, s, 503, "too much request data in flight\n");
    return 0;
}

static int on_frame_recv(nghttp2_session *session, const nghttp2_frame *frame, void *user) {
    h2_conn_t *c = user;
    if (frame->hd.type != NGHTTP2_HEADERS && frame->hd.type != NGHTTP2_DATA)
        return 0;
    h2_stream_t *s = nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);
    if (!s || s->dispatched)
        return 0;
    if (s->req.status)
        refuse(c, s, s->req.status, "request refused\n");
    else if (c->held > conn_bytes(c))
        refuse(c, s, 503, "too much request data in flight\n");
    else if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)
        dispatch(c, s);
    return 0;
}

static int on_stream_close(nghttp2_session *session, int32_t id, uint32_t error, void *user) {
    (void) error;
    h2_conn_t *c = user;
    h2_stream_t *s = nghttp2_session_get_stream_user_data(session, id);
    if (s)
        stream_free(c, s);
    return 0;
}

static int session_new(h2_conn_t *c) {
    nghttp2_session_callbacks *cb = NULL;
    nghttp2_option *opt = NULL;
    int ok = -1;
    if (nghttp2_session_callbacks_new(&cb) != 0 || nghttp2_option_new(&opt) != 0)
        goto done;
    nghttp2_session_callbacks_set_on_begin_headers_callback(cb, on_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(cb, on_header);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, on_data);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cb, on_frame_recv);
    nghttp2_session_callbacks_set_on_stream_close_callback(cb, on_stream_close);
    nghttp2_option_set_stream_reset_rate_limit(opt, H2_RESET_BURST, H2_RESET_RATE);
    if (nghttp2_session_server_new2(&c->session, cb, c, opt) != 0)
        goto done;
    nghttp2_settings_entry settings[] = {
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, H2_MAX_STREAMS},
        {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, APID_MAX_HEADER_LIST},
    };
    ok = nghttp2_submit_settings(c->session, NGHTTP2_FLAG_NONE, settings,
                                 sizeof(settings) / sizeof(settings[0]));
done:
    nghttp2_session_callbacks_del(cb);
    nghttp2_option_del(opt);
    return ok;
}

/* Write what is pending and whatever nghttp2 has next. -1 when the connection
 * is lost. */
static int flush_out(h2_conn_t *c) {
    c->want_write = 0;
    for (;;) {
        if (c->out_off == c->out_len) {
            const uint8_t *data;
            ssize_t n = nghttp2_session_mem_send(c->session, &data);
            if (n < 0)
                return -1;
            if (n == 0) {
                c->out_len = c->out_off = 0;
                return 0;
            }
            /* a frame is at most 16 KiB of payload plus its 9-octet header */
            if (n > (ssize_t) sizeof(c->out))
                return -1; /* larger than the peer may ask for: fail closed */
            memcpy(c->out, data, (size_t) n);
            c->out_len = (int) n;
            c->out_off = 0;
            c->out_since = now_ms();
        }
        int left = c->out_len - c->out_off;
        int w;
        if (c->ssl) {
            ERR_clear_error();
            w = SSL_write(c->ssl, c->out + c->out_off, left);
            if (w <= 0) {
                int e = SSL_get_error(c->ssl, w);
                if (e == SSL_ERROR_WANT_WRITE) {
                    c->want_write = 1;
                    return 0;
                }
                return e == SSL_ERROR_WANT_READ ? 0 : -1;
            }
        } else {
            w = (int) send(c->fd, c->out + c->out_off, (size_t) left, MSG_NOSIGNAL);
            if (w < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    c->want_write = 1;
                    return 0;
                }
                return -1;
            }
        }
        c->out_off += w;
        c->out_since = now_ms();
    }
}

/* Feed everything readable to nghttp2. -1 on end of stream or error. */
static int drain_in(h2_conn_t *c) {
    uint8_t buf[H2_IN_BUF];
    /* bounded so that a fast sender cannot starve the deadlines */
    for (int i = 0; i < 16; i++) {
        int n;
        if (c->ssl) {
            ERR_clear_error();
            n = SSL_read(c->ssl, buf, sizeof(buf));
            if (n <= 0) {
                int e = SSL_get_error(c->ssl, n);
                if (e == SSL_ERROR_WANT_WRITE)
                    c->want_write = 1;
                return e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE ? 0 : -1;
            }
        } else {
            n = (int) recv(c->fd, buf, sizeof(buf), 0);
            if (n <= 0)
                return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
        }
        if (nghttp2_session_mem_recv(c->session, buf, (size_t) n) < 0)
            return -1;
    }
    return 0;
}

static void collect_relays(h2_conn_t *c) {
    relay_result_t *r;
    while ((r = relay_cq_pop(c->cq)) != NULL) {
        c->relays--;
        h2_stream_t *s = stream_find(c, (int32_t) r->tag);
        if (s) { /* else the client reset it */
            if (r->len < 0)
                api_send(&s->rs, 502, "dns relay failed\n");
            else
                api_reply(&s->rs, 200, "application/dns-message", r->msg, r->len);
            respond(c, s);
        }
        relay_result_free(r);
    }
}

/* Reset streams past their deadline; return the time of the next one. */
static long long expire(h2_conn_t *c, long long now) {
    long long next = c->nstreams ? 0 : c->idle_since + H2_IDLE_MS;
    for (h2_stream_t *s = c->streams; s; s = s->next) {
        if (s->deadline && s->deadline <= now) {
            nghttp2_submit_rst_stream(c->session, NGHTTP2_FLAG_NONE, s->id, NGHTTP2_CANCEL);
            s->deadline = 0;
            s->dispatched = 1;
        }
        if (s->deadline && (!next || s->deadline < next))
            next = s->deadline;
    }
    return next ? next : now + 1000;
}

void apid_h2_serve(int fd, SSL *ssl, int is_mgmt, const apid_h2_cfg_t *cfg) {
    h2_conn_t *c = calloc(1, sizeof(*c));
    if (!c)
        return;
    c->fd = fd;
    c->ssl = ssl;
    c->is_mgmt = is_mgmt;
    c->cfg = cfg;
    c->idle_since = now_ms();
    socklen_t pl = sizeof(c->peer);
    int fl = fcntl(fd, F_GETFL, 0);
    /* Without the peer a query could only be relayed as apid's own: close. */
    if (getpeername(fd, (struct sockaddr *) &c->peer, &pl) != 0 || fl < 0 ||
        fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0 || (c->cq = relay_cq_new()) == NULL ||
        session_new(c) != 0)
        goto done;

    int closing = 0;
    for (;;) {
        collect_relays(c);
        if (flush_out(c) != 0)
            break;
        int pending = c->out_off < c->out_len;
        if (!pending && !nghttp2_session_want_read(c->session) &&
            !nghttp2_session_want_write(c->session))
            break;
        long long now = now_ms();
        if (pending && now - c->out_since > H2_RESPONSE_MS)
            break; /* the client stopped reading */
        if (!closing && !c->nstreams && now - c->idle_since >= H2_IDLE_MS) {
            nghttp2_session_terminate_session(c->session, NGHTTP2_NO_ERROR); /* GOAWAY */
            closing = 1;
            continue;
        }
        long long next = expire(c, now);
        if (nghttp2_session_want_write(c->session) && !pending)
            continue; /* a reset was just queued */
        if (closing && !pending)
            break;
        struct pollfd p[2] = {{.fd = fd, .events = POLLIN},
                              {.fd = relay_cq_fd(c->cq), .events = POLLIN}};
        if (c->want_write || (pending && !c->ssl))
            p[0].events |= POLLOUT;
        long long wait = next - now;
        if (wait > 1000)
            wait = 1000;
        if (wait < 1)
            wait = 1;
        if (!(c->ssl && SSL_pending(c->ssl))) {
            if (poll(p, 2, (int) wait) < 0 && errno != EINTR)
                break;
            if (p[0].revents & (POLLERR | POLLNVAL))
                break;
            if (!(p[0].revents & (POLLIN | POLLHUP)) && !c->want_write)
                continue;
        }
        if (drain_in(c) != 0)
            break;
    }

done:
    if (c->session)
        nghttp2_session_del(c->session); /* does not call on_stream_close */
    while (c->streams)
        stream_free(c, c->streams);
    relay_cq_close(c->cq);
    free(c);
}
