/* apid_h2.h — apid's HTTP/2 front end (CLAUDE-apid-http2.md Add 2). One
 * non-blocking loop per connection, on the connection's own thread. DoH goes to
 * the relay pool so that one slow query does not hold up the others; everything
 * else runs inline through the handler. */
#ifndef APID_H2_H
#define APID_H2_H

#include <openssl/ssl.h>

#include "apid_req.h"
#include "relay_pool.h"

typedef struct {
    void (*handle)(const api_req_t *rq, api_resp_t *rs); /* everything but DoH */
    relay_pool_t *pool;
    int dns_port;         /* DoH backend on loopback */
    int relay_timeout_ms; /* for that backend */
    int max_dns;          /* largest query it takes */
    int doh_only;         /* 404 for everything but DoH and /health */
    /* Advertise HTTP/3 on DoH responses whose :authority names alt_svc_host;
     * alt_svc_port 0 turns it off. */
    int alt_svc_port;
    const char *alt_svc_host;
    /* For /dns-query/<token>, over TLS: 0 and the identity to relay, or -1 with
     * the refusal in rs. NULL = no tokens. */
    int (*identify)(const char *token, proxy_identity_t *id, api_resp_t *rs);
    /* 1 while answers depend on who asks: they must not be cached. */
    int (*answers_private)(void);
} apid_h2_cfg_t;

/* Serve one connection until it ends. ssl is NULL for cleartext prior
 * knowledge; otherwise the handshake is done and ALPN selected h2. Does not
 * close fd or free ssl. */
void apid_h2_serve(int fd, SSL *ssl, int is_mgmt, const apid_h2_cfg_t *cfg);

#endif
