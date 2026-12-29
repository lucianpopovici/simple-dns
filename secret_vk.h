/* secret_vk.h — read a secret from Valkey, sealed or not (secret.h).
 * Shared by every daemon (CLAUDE-key-custody.md, Add 2). */
#ifndef SECRET_VK_H
#define SECRET_VK_H

#include <pthread.h>
#include <stddef.h>

#include "dns_wire.h"
#include "secret.h"

typedef void (*sec_log_t)(int level, const char *fmt, ...);

typedef struct {
    vkc_conn_t *c;
    pthread_mutex_t *mu; /* held around the request; NULL if c has a single user */
    const char *host;
    int port;
    const char *pass;
    sec_log_t log;
} sec_vk_t;

enum {
    SEC_READ_OK = 1,
    SEC_READ_ABSENT = 0,   /* Valkey says there is no such key */
    SEC_READ_UNKNOWN = -1, /* Valkey unreachable or refuses the read: may pass */
    SEC_READ_BAD = -2,     /* a value is there but cannot be opened: will not pass */
};

/* Read vk_key and open it. out is an empty string unless the result is
 * SEC_READ_OK; it is never the sealed text. *sealed (may be NULL) tells whether the
 * stored value was sealed. A value that cannot be opened is logged when that starts
 * and when it ends, by name and key id, never with its content. */
int sec_vk_get(const sec_vk_t *v, const char *vk_key, char *out, size_t outsz, int *sealed);

/* Load the key file named by DNS_SECRETS_FILE. Call first thing in main(), before the
 * sandbox and any thread. 0 = go on, -1 = set but unusable: do not start. */
int sec_startup(sec_log_t log);

#endif
