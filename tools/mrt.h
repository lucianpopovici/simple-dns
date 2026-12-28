/* mrt.h — the part of MRT (RFC 6396, TABLE_DUMP_V2, and the ADD-PATH subtypes
 * of RFC 8050) that says who announces what (CLAUDE-policy.md Add 8). The input
 * is untrusted: every length is checked and a malformed record is an error,
 * never skipped. */
#ifndef MRT_H
#define MRT_H

#include <stddef.h>
#include <stdint.h>

#define MRT_HEADER_LEN 12
#define MRT_MAX_RECORD (16u * 1024 * 1024)
#define MRT_TABLE_DUMP_V2 13
#define MRT_MAX_ORIGINS 32 /* per prefix; more are not recorded */
#define MRT_MAX_UPSTREAMS 8

typedef struct {
    uint32_t asn;
    uint32_t peers; /* distinct peers that see this origin */
    int nup;
    uint32_t up[MRT_MAX_UPSTREAMS];
} mrt_origin_t;

typedef struct {
    int family; /* AF_INET or AF_INET6 */
    uint8_t addr[16];
    int plen;
    int marked; /* a route carries the large community (mark_asn, 1, 0) */
    int norigins;
    mrt_origin_t origin[MRT_MAX_ORIGINS];
} mrt_route_t;

typedef struct mrt_parser mrt_parser_t;

/* mark_asn 0: nothing marks a prefix. NULL if out of memory. */
mrt_parser_t *mrt_parser_new(uint32_t mark_asn);
void mrt_parser_free(mrt_parser_t *p);

/* The body of one TABLE_DUMP_V2 record. 1 and *out filled, 0 a subtype with no
 * unicast routes, -1 malformed. */
int mrt_parse_record(mrt_parser_t *p, uint16_t subtype, const uint8_t *body, size_t len,
                     mrt_route_t *out);

#endif
