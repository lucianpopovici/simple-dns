/* Unit test for relay_pool + dns_relay_loopback_to (make check-relay-pool).
 * A stub UDP backend on loopback echoes each query as a response; a query
 * whose first octet is 'S' (slow) is held back, one with 'X' is never
 * answered. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "dns_wire.h"
#include "relay_pool.h"

static int g_fail = 0;
static void check(int cond, const char *what) {
    printf("  %s  %s\n", cond ? "PASS" : "FAIL", what);
    if (!cond)
        g_fail = 1;
}

typedef struct {
    int fd;
    int n;
    uint8_t buf[512];
    struct sockaddr_in from;
} reply_t;

static void *send_reply(void *arg) {
    reply_t *r = arg;
    client_addr_t c;
    int hl = proxy_v2_parse(r->buf, r->n, &c);
    if (hl > 0 && r->n - hl >= 12) {
        uint8_t *m = r->buf + hl;
        if (m[0] == 'S')
            usleep(600 * 1000);
        if (m[0] != 'X') {
            m[2] |= 0x80;
            sendto(r->fd, m, (size_t) (r->n - hl), 0, (struct sockaddr *) &r->from,
                   sizeof(r->from));
        }
    }
    free(r);
    return NULL;
}

static void *stub(void *arg) {
    int fd = *(int *) arg;
    for (;;) {
        reply_t *r = calloc(1, sizeof(*r));
        socklen_t sl = sizeof(r->from);
        r->fd = fd;
        r->n = (int) recvfrom(fd, r->buf, sizeof(r->buf), 0, (struct sockaddr *) &r->from, &sl);
        pthread_t t;
        if (r->n <= 0 || pthread_create(&t, NULL, send_reply, r) != 0)
            free(r);
        else
            pthread_detach(t);
    }
    return NULL;
}

static relay_result_t *wait_result(relay_cq_t *cq, int ms) {
    for (;;) {
        relay_result_t *r = relay_cq_pop(cq);
        if (r)
            return r;
        struct pollfd p = {.fd = relay_cq_fd(cq), .events = POLLIN};
        if (poll(&p, 1, ms) <= 0)
            return NULL;
    }
}

int main(void) {
    static int fd;
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = {.sin_family = AF_INET};
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    socklen_t sl = sizeof(sa);
    if (bind(fd, (struct sockaddr *) &sa, sizeof(sa)) != 0 ||
        getsockname(fd, (struct sockaddr *) &sa, &sl) != 0)
        return 2;
    pthread_t st;
    pthread_create(&st, NULL, stub, &fd);
    int port = ntohs(sa.sin_port);

    struct sockaddr_in client = {.sin_family = AF_INET, .sin_port = htons(4000)};
    inet_pton(AF_INET, "198.51.100.7", &client.sin_addr);
    const struct sockaddr *cl = (struct sockaddr *) &client;
    uint8_t q[16] = {'F', 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4};
    uint8_t slow[16], lost[16];
    memcpy(slow, q, 16);
    memcpy(lost, q, 16);
    slow[0] = 'S';
    lost[0] = 'X';

    relay_pool_t *p = relay_pool_new(4, 8);
    relay_cq_t *cq = relay_cq_new();
    check(p && cq, "pool and completion queue created");

    check(relay_pool_submit(p, cq, 1, port, NULL, q, 16, 2000) == -1,
          "a job without a client address is refused");
    check(relay_pool_submit(p, cq, 1, port, cl, q, 11, 2000) == -1, "a short message is refused");

    check(relay_pool_submit(p, cq, 1, port, cl, slow, 16, 2000) == 0 &&
              relay_pool_submit(p, cq, 2, port, cl, q, 16, 2000) == 0,
          "two jobs queued");
    relay_result_t *r = wait_result(cq, 3000);
    check(r && r->tag == 2 && r->len == 16 && (r->msg[2] & 0x80),
          "the fast answer arrives while the slow one is still pending");
    relay_result_free(r);
    r = wait_result(cq, 3000);
    check(r && r->tag == 1 && r->len == 16, "then the slow one");
    relay_result_free(r);

    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    check(relay_pool_submit(p, cq, 3, port, cl, lost, 16, 300) == 0, "job with a 300 ms timeout");
    r = wait_result(cq, 3000);
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    check(r && r->tag == 3 && r->len == -1 && !r->msg && ms >= 250 && ms < 1500,
          "a silent backend is a failure after the requested timeout");
    relay_result_free(r);

    /* Queue bound: one worker busy, then only queue_len more fit. */
    relay_pool_t *p1 = relay_pool_new(1, 2);
    int accepted = 0;
    for (int i = 0; i < 8; i++)
        if (relay_pool_submit(p1, cq, 10, port, cl, slow, 16, 2000) == 0)
            accepted++;
    check(accepted >= 2 && accepted <= 3, "the job queue is bounded");

    /* A consumer that goes away with jobs in flight: late results are dropped
     * (ASan reports any use of the freed queue). */
    relay_cq_t *gone = relay_cq_new();
    check(relay_pool_submit(p, gone, 4, port, cl, slow, 16, 2000) == 0, "job for a closing queue");
    relay_cq_close(gone);
    usleep(2500 * 1000);
    relay_cq_close(cq);
    check(1, "closing a queue with jobs in flight is safe");

    printf(g_fail ? "  FAILED\n" : "  OK  relay pool\n");
    return g_fail;
}
