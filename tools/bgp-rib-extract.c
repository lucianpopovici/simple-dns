/* bgp-rib-extract — routing tables as lines for tools/bgp-asn-build
 * (CLAUDE-policy.md Add 8).
 *
 *   bgp-rib-extract [--mark-asn N] [--text] [FILE...]
 *
 * FILE is an uncompressed MRT table dump, or with --text lines of
 * "prefix asn"; standard input without one. It streams: one record is held at
 * a time. Output:
 *
 *   # time <seconds>                       when the table of a file was taken
 *   P <prefix> <marked> [<asn>:<peers>:<upstream>,...]...
 *
 * peers 0 means the line did not come from a routing table. Exit 1 on anything
 * malformed or cut short: the output is then not to be used. */
#include <arpa/inet.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "mrt.h"

static void print_prefix(int family, const uint8_t *addr, int plen, int marked) {
    char ip[INET6_ADDRSTRLEN];
    if (!inet_ntop(family, addr, ip, sizeof(ip)))
        ip[0] = 0;
    printf("P %s/%d %d", ip, plen, marked);
}

static void print_route(const mrt_route_t *r) {
    print_prefix(r->family, r->addr, r->plen, r->marked);
    for (int k = 0; k < r->norigins; k++) {
        const mrt_origin_t *o = &r->origin[k];
        printf(" %u:%u:", o->asn, o->peers);
        for (int i = 0; i < o->nup; i++)
            printf("%s%u", i ? "," : "", o->up[i]);
    }
    putchar('\n');
}

static uint32_t be32(const uint8_t *b) {
    return (uint32_t) b[0] << 24 | (uint32_t) b[1] << 16 | (uint32_t) b[2] << 8 | b[3];
}

static int extract_mrt(FILE *f, const char *name, mrt_parser_t *p) {
    uint8_t *body = malloc(MRT_MAX_RECORD);
    mrt_route_t *route = malloc(sizeof(*route));
    int rc = -1;
    int timed = 0;
    unsigned long n = 0;
    if (!body || !route) {
        fprintf(stderr, "bgp-rib-extract: out of memory\n");
        goto out;
    }
    for (;;) {
        uint8_t h[MRT_HEADER_LEN];
        size_t got = fread(h, 1, sizeof(h), f);
        if (got == 0 && feof(f))
            break;
        n++;
        if (got != sizeof(h)) {
            fprintf(stderr, "bgp-rib-extract: %s: record %lu is cut short\n", name, n);
            goto out;
        }
        unsigned type = (unsigned) h[4] << 8 | h[5];
        uint16_t subtype = (uint16_t) (h[6] << 8 | h[7]);
        uint32_t len = be32(h + 8);
        if (type != MRT_TABLE_DUMP_V2 || len > MRT_MAX_RECORD) {
            fprintf(stderr, "bgp-rib-extract: %s: record %lu is not a table dump record\n", name,
                    n);
            goto out;
        }
        if (fread(body, 1, len, f) != len) {
            fprintf(stderr, "bgp-rib-extract: %s: record %lu is cut short\n", name, n);
            goto out;
        }
        int got_route = mrt_parse_record(p, subtype, body, len, route);
        if (got_route < 0) {
            fprintf(stderr, "bgp-rib-extract: %s: record %lu is malformed\n", name, n);
            goto out;
        }
        if (!got_route)
            continue;
        if (!timed) {
            printf("# time %u\n", be32(h));
            timed = 1;
        }
        print_route(route);
    }
    rc = 0;
out:
    free(body);
    free(route);
    return rc;
}

/* "prefix asn" lines, '#' comments. */
static int extract_text(FILE *f, const char *name) {
    struct stat st;
    long long when = fstat(fileno(f), &st) == 0 && S_ISREG(st.st_mode) ? (long long) st.st_mtime
                                                                       : (long long) time(NULL);
    printf("# time %lld\n", when);
    char line[256];
    unsigned long n = 0;
    while (fgets(line, sizeof(line), f)) {
        n++;
        if (!strchr(line, '\n') && !feof(f))
            goto bad;
        line[strcspn(line, "#\r\n")] = 0;
        char *save = NULL;
        char *prefix = strtok_r(line, " \t", &save);
        if (!prefix)
            continue;
        char *asn = strtok_r(NULL, " \t", &save);
        char *slash = strchr(prefix, '/');
        if (!asn || !slash || strtok_r(NULL, " \t", &save))
            goto bad;
        *slash++ = 0;
        uint8_t addr[16] = {0};
        int family = strchr(prefix, ':') ? AF_INET6 : AF_INET;
        char *end = NULL;
        long plen = strtol(slash, &end, 10);
        if (inet_pton(family, prefix, addr) != 1 || !*slash || *end || plen < 0 ||
            plen > (family == AF_INET ? 32 : 128))
            goto bad;
        for (long bit = plen; bit < (family == AF_INET ? 32 : 128); bit++)
            if (addr[bit / 8] & (0x80 >> (bit % 8)))
                goto bad;
        if (!strncmp(asn, "AS", 2))
            asn += 2;
        unsigned long long as = strtoull(asn, &end, 10);
        if (*asn < '0' || *asn > '9' || *end || !as || as > 0xFFFFFFFFull)
            goto bad;
        print_prefix(family, addr, (int) plen, 0);
        printf(" %llu:0:\n", as);
    }
    if (!ferror(f))
        return 0;
bad:
    fprintf(stderr, "bgp-rib-extract: %s: line %lu is not \"prefix asn\"\n", name, n);
    return -1;
}

int main(int argc, char **argv) {
    static const struct option opts[] = {{"mark-asn", required_argument, NULL, 'm'},
                                         {"text", no_argument, NULL, 't'},
                                         {NULL, 0, NULL, 0}};
    uint32_t mark = 0;
    int text = 0;
    int c;
    while ((c = getopt_long(argc, argv, "", opts, NULL)) != -1) {
        if (c == 'm') {
            char *end = NULL;
            unsigned long long v = strtoull(optarg, &end, 10);
            if (!*optarg || *end || v > 0xFFFFFFFFull) {
                fprintf(stderr, "bgp-rib-extract: bad AS number\n");
                return 2;
            }
            mark = (uint32_t) v;
        } else if (c == 't') {
            text = 1;
        } else {
            fprintf(stderr, "usage: bgp-rib-extract [--mark-asn N] [--text] [FILE...]\n");
            return 2;
        }
    }
    mrt_parser_t *p = mrt_parser_new(mark);
    if (!p) {
        fprintf(stderr, "bgp-rib-extract: out of memory\n");
        return 1;
    }
    int rc = 0;
    for (int i = optind; rc == 0 && (i < argc || i == optind); i++) {
        const char *name = i < argc ? argv[i] : "standard input";
        FILE *f = i < argc ? fopen(argv[i], "rb") : stdin;
        if (!f) {
            perror(name);
            rc = -1;
            break;
        }
        rc = text ? extract_text(f, name) : extract_mrt(f, name, p);
        if (f != stdin)
            fclose(f);
        if (i >= argc)
            break;
    }
    mrt_parser_free(p);
    if (fflush(stdout) != 0 || ferror(stdout))
        rc = -1;
    return rc == 0 ? 0 : 1;
}
