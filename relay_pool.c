/* relay_pool.c — see relay_pool.h. */
#include "relay_pool.h"

#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include "dns_wire.h"

#define RELAY_MAX_MSG 65535
#define RELAY_MAX_WORKERS 256

struct relay_cq {
    pthread_mutex_t mutex;
    int efd;
    int refs; /* the consumer, plus one per job in flight */
    int closed;
    relay_result_t *head;
    relay_result_t *tail;
};

typedef struct relay_job {
    struct relay_job *next;
    relay_cq_t *cq;
    uint64_t tag;
    int port;
    int timeout_ms;
    int qlen;
    struct sockaddr_storage client;
    int has_id;
    proxy_identity_t id;
    uint8_t q[];
} relay_job_t;

struct relay_pool {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    relay_job_t *head;
    relay_job_t *tail;
    int queued;
    int queue_len;
};

relay_cq_t *relay_cq_new(void) {
    relay_cq_t *cq = calloc(1, sizeof(*cq));
    if (!cq)
        return NULL;
    cq->efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (cq->efd < 0) {
        free(cq);
        return NULL;
    }
    pthread_mutex_init(&cq->mutex, NULL);
    cq->refs = 1;
    return cq;
}

int relay_cq_fd(const relay_cq_t *cq) {
    return cq->efd;
}

void relay_result_free(relay_result_t *r) {
    if (r) {
        free(r->msg);
        free(r);
    }
}

/* Called with cq->mutex held; releases it and frees cq on the last reference. */
static void cq_unref_locked(relay_cq_t *cq) {
    int last = --cq->refs == 0;
    pthread_mutex_unlock(&cq->mutex);
    if (!last)
        return;
    while (cq->head) {
        relay_result_t *r = cq->head;
        cq->head = r->next;
        relay_result_free(r);
    }
    pthread_mutex_destroy(&cq->mutex);
    close(cq->efd);
    free(cq);
}

void relay_cq_close(relay_cq_t *cq) {
    if (!cq)
        return;
    pthread_mutex_lock(&cq->mutex);
    cq->closed = 1;
    cq_unref_locked(cq);
}

static relay_result_t *cq_take(relay_cq_t *cq) {
    pthread_mutex_lock(&cq->mutex);
    relay_result_t *r = cq->head;
    if (r) {
        cq->head = r->next;
        if (!cq->head)
            cq->tail = NULL;
        r->next = NULL;
    }
    pthread_mutex_unlock(&cq->mutex);
    return r;
}

relay_result_t *relay_cq_pop(relay_cq_t *cq) {
    relay_result_t *r = cq_take(cq);
    if (r)
        return r;
    /* Drain the signal outside the lock, then look again: a result pushed
     * before the read is picked up here, one pushed after it signals anew. */
    uint64_t n;
    ssize_t ignored = read(cq->efd, &n, sizeof(n));
    (void) ignored; /* EAGAIN when nothing was signalled */
    return cq_take(cq);
}

/* Hand a job's outcome to its queue and drop the job's reference. */
static void cq_push(relay_cq_t *cq, relay_result_t *r) {
    pthread_mutex_lock(&cq->mutex);
    if (cq->closed) {
        relay_result_free(r);
    } else if (r) {
        if (cq->tail)
            cq->tail->next = r;
        else
            cq->head = r;
        cq->tail = r;
        uint64_t one = 1;
        ssize_t ignored = write(cq->efd, &one, sizeof(one));
        (void) ignored; /* only fails when the counter is already huge */
    }
    cq_unref_locked(cq);
}

static void *relay_worker(void *arg) {
    relay_pool_t *p = arg;
    uint8_t *resp = malloc(RELAY_MAX_MSG);
    for (;;) {
        pthread_mutex_lock(&p->mutex);
        while (!p->head)
            pthread_cond_wait(&p->cond, &p->mutex);
        relay_job_t *j = p->head;
        p->head = j->next;
        if (!p->head)
            p->tail = NULL;
        p->queued--;
        pthread_mutex_unlock(&p->mutex);

        int len = -1;
        if (resp)
            len = dns_relay_loopback_id(j->port, (const struct sockaddr *) &j->client,
                                        j->has_id ? &j->id : NULL, j->q, j->qlen, resp,
                                        RELAY_MAX_MSG, j->timeout_ms);
        relay_result_t *r = calloc(1, sizeof(*r));
        if (r) {
            r->tag = j->tag;
            r->len = -1;
            if (len >= 0 && (r->msg = malloc((size_t) len)) != NULL) {
                memcpy(r->msg, resp, (size_t) len);
                r->len = len;
            }
        }
        cq_push(j->cq, r);
        free(j);
    }
    return NULL;
}

relay_pool_t *relay_pool_new(int workers, int queue_len) {
    if (workers < 1 || workers > RELAY_MAX_WORKERS || queue_len < 1)
        return NULL;
    relay_pool_t *p = calloc(1, sizeof(*p));
    if (!p)
        return NULL;
    pthread_mutex_init(&p->mutex, NULL);
    pthread_cond_init(&p->cond, NULL);
    p->queue_len = queue_len;
    int started = 0;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    for (int i = 0; i < workers; i++) {
        pthread_t tid;
        if (pthread_create(&tid, &attr, relay_worker, p) == 0)
            started++;
    }
    pthread_attr_destroy(&attr);
    if (!started) {
        pthread_cond_destroy(&p->cond);
        pthread_mutex_destroy(&p->mutex);
        free(p);
        return NULL;
    }
    return p;
}

int relay_pool_submit(relay_pool_t *p, relay_cq_t *cq, uint64_t tag, int port,
                      const struct sockaddr *client, const uint8_t *q, int qlen, int timeout_ms) {
    return relay_pool_submit_id(p, cq, tag, port, client, NULL, q, qlen, timeout_ms);
}

int relay_pool_submit_id(relay_pool_t *p, relay_cq_t *cq, uint64_t tag, int port,
                         const struct sockaddr *client, const proxy_identity_t *id,
                         const uint8_t *q, int qlen, int timeout_ms) {
    if (!p || !cq || !client || !q || qlen < 12 || qlen > RELAY_MAX_MSG)
        return -1;
    socklen_t cl;
    if (client->sa_family == AF_INET)
        cl = sizeof(struct sockaddr_in);
    else if (client->sa_family == AF_INET6)
        cl = sizeof(struct sockaddr_in6);
    else
        return -1;
    relay_job_t *j = calloc(1, sizeof(*j) + (size_t) qlen);
    if (!j)
        return -1;
    j->cq = cq;
    j->tag = tag;
    j->port = port;
    j->timeout_ms = timeout_ms;
    j->qlen = qlen;
    memcpy(&j->client, client, cl);
    memcpy(j->q, q, (size_t) qlen);
    if (id) {
        j->has_id = 1;
        j->id = *id;
    }

    pthread_mutex_lock(&p->mutex);
    if (p->queued >= p->queue_len) {
        pthread_mutex_unlock(&p->mutex);
        free(j);
        return -1;
    }
    pthread_mutex_lock(&cq->mutex);
    cq->refs++;
    pthread_mutex_unlock(&cq->mutex);
    if (p->tail)
        p->tail->next = j;
    else
        p->head = j;
    p->tail = j;
    p->queued++;
    pthread_cond_signal(&p->cond);
    pthread_mutex_unlock(&p->mutex);
    return 0;
}
