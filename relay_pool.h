/* relay_pool.h — relay DNS messages to a loopback backend off the calling
 * thread (CLAUDE-DoH3.md Add 2). dns_relay_loopback_to() blocks while the
 * backend answers; an HTTP/2 or HTTP/3 event loop must not.
 *
 * A pool is a set of worker threads behind a bounded job queue. Results land
 * on a completion queue, whose eventfd becomes readable; a consumer polls it
 * next to its sockets. Jobs own copies of everything they need, so a consumer
 * may drop its completion queue while jobs are still running: the queue is
 * reference-counted and late results are discarded.
 *
 * Uses only libdnswire. Linux only (eventfd).
 */
#ifndef RELAY_POOL_H
#define RELAY_POOL_H

#include <stdint.h>
#include <sys/socket.h>

#include "dns_wire.h"

typedef struct relay_pool relay_pool_t;
typedef struct relay_cq relay_cq_t;

typedef struct relay_result {
    uint64_t tag; /* the caller's, from relay_pool_submit */
    int len;      /* response length, or -1 if the relay failed */
    uint8_t *msg; /* len octets; NULL when len < 0 */
    struct relay_result *next;
} relay_result_t;

/* NULL on failure. Threads inherit the caller's sandbox, so create the pool
 * after sandbox_apply(). There is no destructor: a pool lives as long as its
 * daemon. */
relay_pool_t *relay_pool_new(int workers, int queue_len);

relay_cq_t *relay_cq_new(void);
int relay_cq_fd(const relay_cq_t *cq);
/* Drop the consumer's reference. */
void relay_cq_close(relay_cq_t *cq);
/* The next finished job, or NULL. Also clears the eventfd when it returns
 * NULL. Free with relay_result_free. */
relay_result_t *relay_cq_pop(relay_cq_t *cq);
void relay_result_free(relay_result_t *r);

/* Queue one query for the backend on 127.0.0.1:port. `client` is mandatory:
 * without it the backend would judge the request as loopback. 0, or -1 if the
 * queue is full, the arguments are bad or memory ran out. */
int relay_pool_submit(relay_pool_t *p, relay_cq_t *cq, uint64_t tag, int port,
                      const struct sockaddr *client, const uint8_t *q, int qlen, int timeout_ms);
/* The same, vouching for a token (dns_relay_loopback_id); id is copied. */
int relay_pool_submit_id(relay_pool_t *p, relay_cq_t *cq, uint64_t tag, int port,
                         const struct sockaddr *client, const proxy_identity_t *id,
                         const uint8_t *q, int qlen, int timeout_ms);

#endif
