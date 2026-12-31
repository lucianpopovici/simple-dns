/* svc_listen — listen address lists (CLAUDE-anycast.md Add 1).
 *
 * The one place that parses a list of addresses to listen on, and binds them.
 * No Valkey access, no globals. */
#ifndef SVC_LISTEN_H
#define SVC_LISTEN_H

#include <netinet/in.h>
#include <sys/socket.h>

#define SVC_ADDR_MAX 16

typedef struct {
    int family; /* AF_INET or AF_INET6 */
    union {
        struct in_addr v4;
        struct in6_addr v6;
    } u;
} svc_addr_t;

typedef void (*svc_log_fn)(int level, const char *fmt, ...);

/* "192.0.2.53, 2001:db8::53" -> count; 0 for an empty list; -1 for any bad entry,
 * and `why` says which kind. */
int svc_listen_parse(const char *list, svc_addr_t *out, int max, const char **why);

/* The list of one daemon: the environment variable `var` if it is set and not
 * empty, else `value` (the content of the config key `key`; both may be NULL).
 * Returns the count, 0 = no list is set, or -1 (logged). Warns about an address
 * that this host does not have. */
int svc_listen_load(const char *var, const char *key, const char *value, svc_addr_t *out, int max,
                    svc_log_fn log);

/* type: SOCK_DGRAM or SOCK_STREAM. A stream socket is listening on return.
 * IP_FREEBIND, IPV6_V6ONLY, and no SO_REUSEADDR for a datagram socket: with it,
 * a second daemon on the same address would take the packets. -1: see errno;
 * `what` names the step that failed. */
int svc_bind(const svc_addr_t *a, int port, int type, int backlog, int reuseport,
             const char **what);

/* "192.0.2.53" or "2001:db8::53" */
const char *svc_addr_text(const svc_addr_t *a, char out[INET6_ADDRSTRLEN]);
int svc_addr_is_loopback(const svc_addr_t *a);
int svc_addr_equal(const svc_addr_t *a, const svc_addr_t *b);

#endif /* SVC_LISTEN_H */
