/* mrt.c — see mrt.h. */
#include "mrt.h"

#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define SUB_PEER_INDEX 1
#define SUB_IPV4_UNICAST 2
#define SUB_IPV6_UNICAST 4
#define SUB_IPV4_UNICAST_ADDPATH 8
#define SUB_IPV6_UNICAST_ADDPATH 10

#define ATTR_EXTENDED 0x10
#define ATTR_AS_PATH 2
#define ATTR_LARGE_COMMUNITY 32

#define SEG_AS_SET 1
#define SEG_AS_SEQUENCE 2
#define SEG_CONFED_SEQUENCE 3
#define SEG_CONFED_SET 4

struct mrt_parser {
    uint32_t mark_asn;
    uint32_t record; /* tells which peers[] entries belong to this record */
    struct {
        uint32_t record;
        uint32_t origins; /* bit per origin slot already counted */
    } peers[65536];
};

typedef struct {
    const uint8_t *p;
    size_t n;
} cur_t;

static int take(cur_t *c, size_t n, const uint8_t **out) {
    if (c->n < n)
        return -1;
    *out = c->p;
    c->p += n;
    c->n -= n;
    return 0;
}

static int take_u8(cur_t *c, uint8_t *v) {
    const uint8_t *b;
    if (take(c, 1, &b) != 0)
        return -1;
    *v = b[0];
    return 0;
}

static int take_u16(cur_t *c, uint16_t *v) {
    const uint8_t *b;
    if (take(c, 2, &b) != 0)
        return -1;
    *v = (uint16_t) (b[0] << 8 | b[1]);
    return 0;
}

static uint32_t be32(const uint8_t *b) {
    return (uint32_t) b[0] << 24 | (uint32_t) b[1] << 16 | (uint32_t) b[2] << 8 | b[3];
}

mrt_parser_t *mrt_parser_new(uint32_t mark_asn) {
    mrt_parser_t *p = calloc(1, sizeof(*p));
    if (p)
        p->mark_asn = mark_asn;
    return p;
}

void mrt_parser_free(mrt_parser_t *p) {
    free(p);
}

/* What one AS_PATH says: the origin and the AS next to it, 0 for none. In
 * TABLE_DUMP_V2 AS numbers are always four octets (RFC 6396 section 4.3.4). */
typedef struct {
    uint32_t origin;
    uint32_t upstream;
} path_t;

static int parse_as_path(cur_t c, path_t *out) {
    uint32_t last = 0;   /* the AS before the position, 0 if unknown */
    uint32_t before = 0; /* the nearest different one before `last` */
    out->origin = 0;
    out->upstream = 0;
    while (c.n) {
        uint8_t type, count;
        const uint8_t *asns;
        if (take_u8(&c, &type) != 0 || take_u8(&c, &count) != 0 ||
            take(&c, (size_t) count * 4, &asns) != 0)
            return -1;
        if (type == SEG_CONFED_SEQUENCE || type == SEG_CONFED_SET)
            continue;
        if (type != SEG_AS_SET && type != SEG_AS_SEQUENCE)
            return -1;
        if (!count)
            continue;
        if (type == SEG_AS_SET) {
            last = 0; /* which of them is next to what follows is not known */
            before = 0;
            continue;
        }
        for (int i = 0; i < count; i++) {
            uint32_t as = be32(asns + 4 * i);
            if (as != last) {
                before = last;
                last = as;
            }
        }
    }
    /* a path that ends in an AS_SET, or is empty, has no origin */
    out->origin = last;
    out->upstream = last ? before : 0;
    return 0;
}

static int parse_attributes(mrt_parser_t *p, cur_t c, path_t *path, int *marked) {
    int have_path = 0;
    path->origin = 0;
    path->upstream = 0;
    while (c.n) {
        uint8_t flags, type, len8;
        uint16_t len;
        const uint8_t *val;
        if (take_u8(&c, &flags) != 0 || take_u8(&c, &type) != 0)
            return -1;
        if (flags & ATTR_EXTENDED) {
            if (take_u16(&c, &len) != 0)
                return -1;
        } else {
            if (take_u8(&c, &len8) != 0)
                return -1;
            len = len8;
        }
        if (take(&c, len, &val) != 0)
            return -1;
        if (type == ATTR_AS_PATH) {
            if (have_path++ || parse_as_path((cur_t) {val, len}, path) != 0)
                return -1;
        } else if (type == ATTR_LARGE_COMMUNITY) {
            if (len % 12)
                return -1;
            for (size_t i = 0; p->mark_asn && i < len; i += 12)
                if (be32(val + i) == p->mark_asn && be32(val + i + 4) == 1 &&
                    be32(val + i + 8) == 0)
                    *marked = 1;
        }
    }
    return 0;
}

static void add_path(mrt_parser_t *p, mrt_route_t *r, uint16_t peer, const path_t *path) {
    int k = 0;
    while (k < r->norigins && r->origin[k].asn != path->origin)
        k++;
    if (k == r->norigins) {
        if (k == MRT_MAX_ORIGINS)
            return;
        memset(&r->origin[k], 0, sizeof(r->origin[k]));
        r->origin[k].asn = path->origin;
        r->norigins++;
    }
    mrt_origin_t *o = &r->origin[k];
    if (p->peers[peer].record != p->record) {
        p->peers[peer].record = p->record;
        p->peers[peer].origins = 0;
    }
    if (!(p->peers[peer].origins & (1u << k))) {
        p->peers[peer].origins |= 1u << k;
        o->peers++;
    }
    if (!path->upstream)
        return;
    for (int i = 0; i < o->nup; i++)
        if (o->up[i] == path->upstream)
            return;
    if (o->nup < MRT_MAX_UPSTREAMS)
        o->up[o->nup++] = path->upstream;
}

int mrt_parse_record(mrt_parser_t *p, uint16_t subtype, const uint8_t *body, size_t len,
                     mrt_route_t *out) {
    int addpath = subtype == SUB_IPV4_UNICAST_ADDPATH || subtype == SUB_IPV6_UNICAST_ADDPATH;
    int v4 = subtype == SUB_IPV4_UNICAST || subtype == SUB_IPV4_UNICAST_ADDPATH;
    int v6 = subtype == SUB_IPV6_UNICAST || subtype == SUB_IPV6_UNICAST_ADDPATH;
    if (!v4 && !v6)
        return 0; /* the peer index, multicast and generic tables */
    cur_t c = {body, len};
    const uint8_t *seq, *pre;
    uint8_t plen;
    uint16_t count;
    if (take(&c, 4, &seq) != 0 || take_u8(&c, &plen) != 0 || plen > (v4 ? 32 : 128) ||
        take(&c, (size_t) (plen + 7) / 8, &pre) != 0 || take_u16(&c, &count) != 0)
        return -1;
    memset(out, 0, offsetof(mrt_route_t, origin));
    out->family = v4 ? AF_INET : AF_INET6;
    out->plen = plen;
    memcpy(out->addr, pre, (size_t) (plen + 7) / 8);
    if (plen % 8)
        out->addr[plen / 8] &= (uint8_t) (0xFF << (8 - plen % 8));
    if (++p->record == 0) { /* wrapped: forget every mark */
        memset(p->peers, 0, sizeof(p->peers));
        p->record = 1;
    }
    for (int i = 0; i < count; i++) {
        uint16_t peer, alen;
        const uint8_t *skip, *attrs;
        if (take_u16(&c, &peer) != 0 || take(&c, 4, &skip) != 0 || /* originated time */
            (addpath && take(&c, 4, &skip) != 0) || take_u16(&c, &alen) != 0 ||
            take(&c, alen, &attrs) != 0)
            return -1;
        path_t path;
        if (parse_attributes(p, (cur_t) {attrs, alen}, &path, &out->marked) != 0)
            return -1;
        if (path.origin)
            add_path(p, out, peer, &path);
    }
    return c.n ? -1 : 1;
}
