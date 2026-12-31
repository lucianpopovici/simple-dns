/* tests/test_svc_listen.c — svc_listen (CLAUDE-anycast.md Add 1; make check-svc-listen) */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../svc_listen.h"

static int g_fail = 0;
static int g_logged = 0;

static void check(int ok, const char *what) {
    printf("  %s  %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok)
        g_fail = 1;
}

static void count_log(int level, const char *fmt, ...) {
    va_list ap;
    (void) level;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    g_logged++;
}

static int parse(const char *list, int max) {
    svc_addr_t a[SVC_ADDR_MAX];
    const char *why = NULL;
    return svc_listen_parse(list, a, max, &why);
}

static int bound_port(int fd) {
    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *) &ss, &len) != 0)
        return -1;
    return ntohs(ss.ss_family == AF_INET6 ? ((struct sockaddr_in6 *) &ss)->sin6_port
                                          : ((struct sockaddr_in *) &ss)->sin_port);
}

/* a second datagram socket on the address and port of `a` must be refused */
static void binds(const char *text, const char *name) {
    svc_addr_t a;
    const char *what = "";
    char label[160];
    if (svc_listen_parse(text, &a, 1, &what) != 1) {
        check(0, name);
        return;
    }
    int u = -1, port = -1;
    /* A port that is free for UDP may be in use for TCP by another program. */
    for (int i = 0; i < 100; i++) {
        u = svc_bind(&a, 0, SOCK_DGRAM, 0, 0, &what);
        port = u >= 0 ? bound_port(u) : -1;
        int probe = port > 0 ? svc_bind(&a, port, SOCK_STREAM, 8, 0, &what) : -1;
        if (probe >= 0)
            close(probe);
        if (u < 0 || probe >= 0)
            break;
        if (i < 99)
            close(u);
    }
    snprintf(label, sizeof(label), "%s: UDP binds", name);
    check(u >= 0, label);
    int u2 = svc_bind(&a, port, SOCK_DGRAM, 0, 0, &what);
    snprintf(label, sizeof(label), "%s: a second UDP bind to it fails", name);
    check(u2 < 0 && errno == EADDRINUSE && strcmp(what, "bind") == 0, label);
    int t = svc_bind(&a, port, SOCK_STREAM, 8, 0, &what);
    snprintf(label, sizeof(label), "%s: TCP listens on the same port", name);
    int on = 0;
    socklen_t ol = sizeof(on);
    check(t >= 0 && getsockopt(t, SOL_SOCKET, SO_ACCEPTCONN, &on, &ol) == 0 && on, label);
    snprintf(label, sizeof(label), "%s: a second TCP listener fails", name);
    check(svc_bind(&a, port, SOCK_STREAM, 8, 0, &what) < 0 && errno == EADDRINUSE, label);
    if (u >= 0)
        close(u);
    if (t >= 0)
        close(t);
    /* SO_REUSEPORT: a group of the same program's sockets */
    int g1 = svc_bind(&a, 0, SOCK_DGRAM, 0, 1, &what);
    int g2 = g1 >= 0 ? svc_bind(&a, bound_port(g1), SOCK_DGRAM, 0, 1, &what) : -1;
    snprintf(label, sizeof(label), "%s: two sockets with reuseport share a port", name);
    check(g1 >= 0 && g2 >= 0, label);
    snprintf(label, sizeof(label), "%s: one without it is refused there", name);
    check(g1 >= 0 && svc_bind(&a, bound_port(g1), SOCK_DGRAM, 0, 0, &what) < 0, label);
    if (g1 >= 0)
        close(g1);
    if (g2 >= 0)
        close(g2);
}

int main(void) {
    svc_addr_t a[SVC_ADDR_MAX];
    const char *why = NULL;
    char text[INET6_ADDRSTRLEN];

    printf("-- parse\n");
    check(svc_listen_parse("192.0.2.53, 2001:db8::53", a, SVC_ADDR_MAX, &why) == 2 &&
              a[0].family == AF_INET && a[1].family == AF_INET6 &&
              strcmp(svc_addr_text(&a[1], text), "2001:db8::53") == 0,
          "a list of both families");
    check(parse("127.0.0.2 ::1", SVC_ADDR_MAX) == 2, "spaces separate, loopback is allowed here");
    check(parse(NULL, SVC_ADDR_MAX) == 0 && parse("", SVC_ADDR_MAX) == 0 &&
              parse("  \n", SVC_ADDR_MAX) == 0,
          "an empty list is 0");
    check(parse(" , ", SVC_ADDR_MAX) == -1, "only commas is not an empty list");
    static const char *const bad[] = {
        "ns1.example.com",
        "localhost",
        "192.0.2.53:53",
        "[2001:db8::53]",
        "192.0.2.0/24",
        "2001:db8::/64",
        "0.0.0.0",
        "::",
        "224.0.0.251",
        "255.255.255.255",
        "ff02::fb",
        "169.254.1.1",
        "fe80::1",
        "fe80::1%lo",
        "::ffff:192.0.2.1",
        "192.0.2.1,192.0.2.1",
        "2001:db8::1,2001:DB8:0::1",
        "192.0.2.1,nonsense",
        "192.0.2",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char label[120];
        snprintf(label, sizeof(label), "refused: %s", bad[i]);
        check(svc_listen_parse(bad[i], a, SVC_ADDR_MAX, &why) == -1 && why[0], label);
    }
    check(parse("192.0.2.1 192.0.2.2", 2) == 2 && parse("192.0.2.1 192.0.2.2 192.0.2.3", 2) == -1,
          "refused: more than the maximum");

    printf("-- the variable and the key\n");
    unsetenv("T_LISTEN");
    check(svc_listen_load("T_LISTEN", "config:t", "127.0.0.3", a, SVC_ADDR_MAX, count_log) == 1 &&
              g_logged == 0,
          "the key, when the variable is not set");
    setenv("T_LISTEN", "127.0.0.4 127.0.0.5", 1);
    check(svc_listen_load("T_LISTEN", "config:t", "127.0.0.3", a, SVC_ADDR_MAX, count_log) == 2,
          "the variable wins");
    setenv("T_LISTEN", "", 1);
    check(svc_listen_load("T_LISTEN", "config:t", "", a, SVC_ADDR_MAX, count_log) == 0,
          "neither: no list");
    check(svc_listen_load(NULL, "config:t", "0.0.0.0", a, SVC_ADDR_MAX, count_log) == -1 &&
              g_logged == 1,
          "a bad list is logged");
    check(svc_listen_load(NULL, "config:t", "192.0.2.199", a, SVC_ADDR_MAX, count_log) == 1 &&
              g_logged == 2,
          "an address that the host does not have is warned about");

    printf("-- bind\n");
    binds("127.0.0.1", "IPv4");
    const char *what = "";
    svc_addr_t absent;
    svc_listen_parse("192.0.2.199", &absent, 1, &why);
    int fd = svc_bind(&absent, 0, SOCK_DGRAM, 0, 0, &what);
    check(fd >= 0, "an address that is not there yet can be bound (IP_FREEBIND)");
    if (fd >= 0)
        close(fd);
    int probe = socket(AF_INET6, SOCK_DGRAM, 0);
    if (probe < 0) {
        printf("  SKIP  IPv6: none here\n");
    } else {
        close(probe);
        binds("::1", "IPv6");
        svc_listen_parse("2001:db8::199", &absent, 1, &why);
        fd = svc_bind(&absent, 0, SOCK_STREAM, 1, 0, &what);
        check(fd >= 0, "IPv6: an address that is not there yet can be bound");
        int v6only = 0;
        socklen_t ol = sizeof(v6only);
        check(fd >= 0 && getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &ol) == 0 && v6only,
              "IPv6 sockets take no IPv4");
        if (fd >= 0)
            close(fd);
    }
    printf("%s\n", g_fail ? "FAILURES" : "ALL TESTS PASSED");
    return g_fail;
}
