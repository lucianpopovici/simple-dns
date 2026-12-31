/* svc_listen.c — see svc_listen.h */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "svc_listen.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#ifndef IPV6_FREEBIND
#define IPV6_FREEBIND 78
#endif

int svc_addr_equal(const svc_addr_t *a, const svc_addr_t *b) {
    if (a->family != b->family)
        return 0;
    size_t n = a->family == AF_INET ? sizeof(a->u.v4) : sizeof(a->u.v6);
    return memcmp(&a->u, &b->u, n) == 0;
}

int svc_addr_is_loopback(const svc_addr_t *a) {
    if (a->family == AF_INET)
        return (ntohl(a->u.v4.s_addr) >> 24) == 127;
    return IN6_IS_ADDR_LOOPBACK(&a->u.v6);
}

const char *svc_addr_text(const svc_addr_t *a, char out[INET6_ADDRSTRLEN]) {
    if (!inet_ntop(a->family, &a->u, out, INET6_ADDRSTRLEN))
        memcpy(out, "?", 2);
    return out;
}

/* NULL if a daemon may listen on `a` by name, else why not */
static const char *refused(const svc_addr_t *a) {
    if (a->family == AF_INET) {
        uint32_t v = ntohl(a->u.v4.s_addr);
        if (v == INADDR_ANY)
            return "a wildcard";
        if (IN_MULTICAST(v) || v == INADDR_BROADCAST)
            return "a multicast or broadcast address";
        if ((v >> 16) == 0xA9FE) /* 169.254/16 */
            return "a link-local address";
        return NULL;
    }
    if (IN6_IS_ADDR_UNSPECIFIED(&a->u.v6))
        return "a wildcard";
    if (IN6_IS_ADDR_MULTICAST(&a->u.v6))
        return "a multicast or broadcast address";
    if (IN6_IS_ADDR_LINKLOCAL(&a->u.v6))
        return "a link-local address";
    if (IN6_IS_ADDR_V4MAPPED(&a->u.v6))
        return "a v4-mapped address";
    return NULL;
}

int svc_listen_parse(const char *list, svc_addr_t *out, int max, const char **why) {
    static const char sep[] = ", \t\r\n";
    const char *bad = NULL;
    int n = 0;
    if (why)
        *why = "";
    if (!list || !list[strspn(list, " \t\r\n")])
        return 0;
    char *copy = strdup(list), *save = NULL;
    if (!copy) {
        if (why)
            *why = "out of memory";
        return -1;
    }
    for (char *t = strtok_r(copy, sep, &save); t && !bad; t = strtok_r(NULL, sep, &save)) {
        svc_addr_t a;
        memset(&a, 0, sizeof(a));
        a.family = strchr(t, ':') ? AF_INET6 : AF_INET;
        /* inet_pton takes no name, port, prefix length, bracket or zone id */
        if (inet_pton(a.family, t, &a.u) != 1) {
            bad = "not an address (no name, port or prefix length)";
            break;
        }
        bad = refused(&a);
        for (int i = 0; i < n && !bad; i++)
            if (svc_addr_equal(&out[i], &a))
                bad = "an address twice";
        if (!bad && n >= max)
            bad = "too many addresses";
        if (!bad)
            out[n++] = a;
    }
    free(copy);
    if (!bad && n == 0)
        bad = "no address in it"; /* "," is not "not set": that would be the wildcard */
    if (bad) {
        if (why)
            *why = bad;
        return -1;
    }
    return n;
}

static void warn_absent(const char *from, const svc_addr_t *a, int n, svc_log_fn log) {
    struct ifaddrs *ifs = NULL;
    if (getifaddrs(&ifs) != 0)
        return;
    for (int i = 0; i < n; i++) {
        /* lo has all of 127/8, and getifaddrs names only one of them */
        int found = a[i].family == AF_INET && svc_addr_is_loopback(&a[i]);
        for (struct ifaddrs *f = ifs; f && !found; f = f->ifa_next) {
            if (!f->ifa_addr || f->ifa_addr->sa_family != a[i].family)
                continue;
            svc_addr_t h;
            memset(&h, 0, sizeof(h));
            h.family = a[i].family;
            if (h.family == AF_INET)
                h.u.v4 = ((const struct sockaddr_in *) (const void *) f->ifa_addr)->sin_addr;
            else
                h.u.v6 = ((const struct sockaddr_in6 *) (const void *) f->ifa_addr)->sin6_addr;
            found = svc_addr_equal(&h, &a[i]);
        }
        char text[INET6_ADDRSTRLEN];
        if (!found)
            log(LOG_WARNING,
                "[Listen] %s: this host does not have %s (yet). Listening for it all the same\n",
                from, svc_addr_text(&a[i], text));
    }
    freeifaddrs(ifs);
}

int svc_listen_load(const char *var, const char *key, const char *value, svc_addr_t *out, int max,
                    svc_log_fn log) {
    const char *env = var ? getenv(var) : NULL;
    const char *from = env && *env ? var : key;
    const char *list = env && *env ? env : value;
    const char *why = "";
    int n = svc_listen_parse(list, out, max, &why);
    if (n < 0)
        log(LOG_ERR, "[Listen] %s: \"%s\" is refused: %s\n", from, list, why);
    else if (n > 0)
        warn_absent(from, out, n, log);
    return n;
}

int svc_bind(const svc_addr_t *a, int port, int type, int backlog, int reuseport,
             const char **what) {
    const int one = 1;
    const char *step = "socket";
    int v6 = a->family == AF_INET6;
    int s = socket(a->family, type | SOCK_CLOEXEC, 0);
    if (s < 0)
        goto fail;
    step = "IPV6_V6ONLY";
    if (v6 && setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) < 0)
        goto fail;
    step = "IP_FREEBIND";
    if (setsockopt(s, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_FREEBIND : IP_FREEBIND, &one,
                   sizeof(one)) < 0)
        goto fail;
    step = "SO_REUSEADDR";
    if (type == SOCK_STREAM && setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0)
        goto fail;
    step = "SO_REUSEPORT";
    if (type == SOCK_DGRAM && reuseport &&
        setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0)
        goto fail;
    struct sockaddr_storage ss;
    socklen_t len;
    memset(&ss, 0, sizeof(ss));
    if (v6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *) &ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons((uint16_t) port);
        s6->sin6_addr = a->u.v6;
        len = sizeof(*s6);
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *) &ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons((uint16_t) port);
        s4->sin_addr = a->u.v4;
        len = sizeof(*s4);
    }
    step = "bind";
    if (bind(s, (const struct sockaddr *) &ss, len) < 0)
        goto fail;
    step = "listen";
    if (type == SOCK_STREAM && listen(s, backlog) < 0)
        goto fail;
    return s;
fail:;
    int e = errno;
    if (s >= 0)
        close(s);
    errno = e;
    if (what)
        *what = step;
    return -1;
}
