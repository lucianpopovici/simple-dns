/* Unit tests for name_from_wire compression handling.
 *
 * Builds against resolverd.c (all three copies of the function are
 * byte-identical until the libdnswire extraction). Verifies that:
 *   - uncompressed and legitimately compressed (backward-pointer) names parse;
 *   - forward pointers, self-pointers, and pointer loops are rejected;
 *   - truncated packets and over-long names are rejected.
 *
 * Compile:  cc -DUNIT_TEST -I. tests/test_name_from_wire.c -lssl -lcrypto -lpthread
 */
#define UNIT_TEST 1
#include "resolverd.c"

#include <assert.h>

static int g_fail = 0;

static void check(int cond, const char *what) {
    printf("  %s  %s\n", cond ? "PASS" : "FAIL", what);
    if (!cond) {
        g_fail = 1;
    }
}

int main(void) {
    char out[256];

    /* Plain uncompressed name at offset 0: "www.example.com" */
    {
        const uint8_t pkt[] = {3,   'w', 'w', 'w', 7,   'e', 'x', 'a', 'm',
                               'p', 'l', 'e', 3,   'c', 'o', 'm', 0};
        int r = name_from_wire(pkt, sizeof(pkt), 0, out, sizeof(out));
        check(r == (int) sizeof(pkt) && strcmp(out, "www.example.com") == 0,
              "uncompressed name parses");
    }

    /* Legitimate compression: name at 0, pointer to it from a later offset. */
    {
        uint8_t pkt[64] = {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
        /* "www." + pointer back to offset 0 */
        pkt[20] = 3;
        pkt[21] = 'w';
        pkt[22] = 'w';
        pkt[23] = 'w';
        pkt[24] = 0xC0;
        pkt[25] = 0x00;
        int r = name_from_wire(pkt, sizeof(pkt), 20, out, sizeof(out));
        check(r == 26 && strcmp(out, "www.example.com") == 0,
              "backward compression pointer parses");
    }

    /* Forward pointer: pointer at 0 targets offset 2 (> 0) — must reject. */
    {
        const uint8_t pkt[] = {0xC0, 0x02, 3, 'f', 'o', 'o', 0};
        int r = name_from_wire(pkt, sizeof(pkt), 0, out, sizeof(out));
        check(r == -1, "forward pointer rejected");
    }

    /* Self-pointer: pointer at 0 targets offset 0 — must reject. */
    {
        const uint8_t pkt[] = {0xC0, 0x00};
        int r = name_from_wire(pkt, sizeof(pkt), 0, out, sizeof(out));
        check(r == -1, "self-pointer rejected");
    }

    /* Two-pointer loop: 0 -> 2 -> 0. The first hop is already forward. */
    {
        const uint8_t pkt[] = {0xC0, 0x02, 0xC0, 0x00};
        int r = name_from_wire(pkt, sizeof(pkt), 0, out, sizeof(out));
        check(r == -1, "pointer loop rejected");
        /* Starting at the second pointer: 2 -> 0 -> (0xC0 at 0) -> 2 would
           loop, but the hop 0 -> 2 is forward from offset 0 — reject. */
        r = name_from_wire(pkt, sizeof(pkt), 2, out, sizeof(out));
        check(r == -1, "pointer loop rejected (second entry point)");
    }

    /* Pointer target out of bounds (beyond plen). */
    {
        const uint8_t pkt[] = {3, 'f', 'o', 'o', 0, 0xC0, 0x3F};
        int r = name_from_wire(pkt, sizeof(pkt), 5, out, sizeof(out));
        check(r == -1, "pointer past end of packet rejected");
    }

    /* Truncated: label length runs past plen. */
    {
        const uint8_t pkt[] = {7, 'e', 'x', 'a'};
        int r = name_from_wire(pkt, sizeof(pkt), 0, out, sizeof(out));
        check(r == -1, "truncated label rejected");
    }

    /* Missing terminating zero. */
    {
        const uint8_t pkt[] = {3, 'f', 'o', 'o'};
        int r = name_from_wire(pkt, sizeof(pkt), 0, out, sizeof(out));
        check(r == -1, "missing root label rejected");
    }

    /* Output buffer too small for the name. */
    {
        const uint8_t pkt[] = {3,   'w', 'w', 'w', 7,   'e', 'x', 'a', 'm',
                               'p', 'l', 'e', 3,   'c', 'o', 'm', 0};
        char tiny[8];
        int r = name_from_wire(pkt, sizeof(pkt), 0, tiny, sizeof(tiny));
        check(r == -1, "name longer than output buffer rejected");
    }

    /* Long pointer chain, each hop strictly backward — must still parse
       (the steps cap is a backstop, not the primary limit). Layout:
       label at 0, then pointers at 8,10,12,... each targeting the previous. */
    {
        uint8_t pkt[128] = {3, 'a', 'b', 'c', 0};
        int n = 8;
        pkt[n] = 0xC0;
        pkt[n + 1] = 0x00;
        for (int i = 1; i < 20; i++) {
            pkt[n + 2 * i] = 0xC0;
            pkt[n + 2 * i + 1] = (uint8_t) (n + 2 * (i - 1));
        }
        int r = name_from_wire(pkt, sizeof(pkt), n + 2 * 19, out, sizeof(out));
        check(r == n + 2 * 19 + 2 && strcmp(out, "abc") == 0,
              "monotonically backward pointer chain parses");
    }

    /* name_to_wire must reject a label > 63 octets (RFC 1035 §3.1) — a longer
       length octet collides with the 0xC0 compression-pointer marker on re-parse
       (CSA-WIRE-001). */
    {
        char longlabel[80];
        memset(longlabel, 'a', 64);
        longlabel[64] = '.';
        memcpy(longlabel + 65, "com", 3);
        longlabel[68] = 0; /* 64-octet label — over the limit */
        uint8_t wbuf[256];
        int r = name_to_wire(longlabel, wbuf, sizeof(wbuf));
        check(r == -1, "name_to_wire rejects label > 63 octets");
        int r2 = name_to_wire("www.example.com", wbuf, sizeof(wbuf));
        check(r2 > 0, "name_to_wire accepts a valid name");
    }

    /* ── ADR-003 TLV codec: round-trip, skip-unknown, fail-closed framing ───── */
    {
        uint8_t blob[64];
        int off = tlv_begin(blob, sizeof(blob), 1);
        check(off == 1, "tlv_begin writes version byte");
        off = tlv_put_u16(blob, sizeof(blob), off, 1 /*tag*/, 0x1234);
        off = tlv_put_u8(blob, sizeof(blob), off, 2 /*tag*/, 0x7F);
        const uint8_t hint[4] = {1, 2, 3, 4};
        off = tlv_put(blob, sizeof(blob), off, 3 /*tag*/, hint, 4);
        check(off > 0, "tlv_put items succeed within buffer");
        int total = off;

        /* Read it back; also prove an unknown tag in the middle is skipped. */
        check(tlv_version(blob, total) == 1, "tlv_version reads version");
        int roff = 1;
        uint8_t tag = 0;
        const uint8_t *val = NULL;
        uint16_t vlen = 0;
        int seen_u16 = 0, seen_u8 = 0, seen_blob = 0;
        int r;
        while ((r = tlv_next(blob, total, &roff, &tag, &val, &vlen)) == 1) {
            if (tag == 1 && vlen == 2 && get16(val, 0) == 0x1234)
                seen_u16 = 1;
            else if (tag == 2 && vlen == 1 && val[0] == 0x7F)
                seen_u8 = 1;
            else if (tag == 3 && vlen == 4 && memcmp(val, hint, 4) == 0)
                seen_blob = 1;
        }
        check(r == 0, "tlv_next reaches a clean end (returns 0)");
        check(seen_u16 && seen_u8 && seen_blob, "tlv round-trips every item");

        /* Overflow: a value that does not fit must fail closed, not truncate. */
        uint8_t small[4];
        int o2 = tlv_begin(small, sizeof(small), 1);
        check(tlv_put(small, sizeof(small), o2, 9, hint, 4) == -1,
              "tlv_put rejects an item that overflows the buffer");

        /* Malformed framing: a length that runs past the blob must be rejected. */
        uint8_t bad[] = {1 /*ver*/, 5 /*tag*/, 0x00, 0x10 /*len=16*/, 0xAA};
        int boff = 1;
        check(tlv_next(bad, sizeof(bad), &boff, &tag, &val, &vlen) == -1,
              "tlv_next rejects a length running past the buffer");
    }

    /* ── ADR-003 schema version comparator ──────────────────────────────────── */
    {
        check(schema_version_check(SCHEMA_VERSION_STR) == SCHEMA_OK,
              "schema_version_check accepts the compiled version");
        check(schema_version_check("") == SCHEMA_ABSENT, "empty schema version is ABSENT");
        check(schema_version_check(NULL) == SCHEMA_ABSENT, "NULL schema version is ABSENT");
        check(schema_version_check("1.7") == SCHEMA_MINOR_DIFF, "newer minor warns (MINOR_DIFF)");
        check(schema_version_check("2.3") == SCHEMA_OK, "2.x (sealed secrets) is accepted");
        check(schema_version_check("2.0") == SCHEMA_MINOR_DIFF, "with the minors of 1.x");
        check(schema_version_check("4.0") == SCHEMA_MAJOR_DIFF,
              "major bump fails closed (MAJOR_DIFF)");
        check(schema_version_check("9") == SCHEMA_MALFORMED, "missing minor is MALFORMED");
        check(schema_version_check("1.x") == SCHEMA_MALFORMED, "non-numeric minor is MALFORMED");
        check(schema_version_check("1.0.3") == SCHEMA_MALFORMED, "trailing junk is MALFORMED");
    }

    /* ── NSEC type bitmap (type_bitmap_encode, RFC 4034 §4.1.2) ─────────────── */
    {
        uint8_t bm[64];
        uint16_t t1[] = {DNS_TYPE_NSEC, DNS_TYPE_A, DNS_TYPE_RRSIG, DNS_TYPE_A};
        int n1 = type_bitmap_encode(t1, 4, bm, sizeof(bm));
        /* A=1, RRSIG=46, NSEC=47 -> window 0, 6 octets: 40 00 00 00 00 03 */
        uint8_t e1[] = {0x00, 0x06, 0x40, 0x00, 0x00, 0x00, 0x00, 0x03};
        check(n1 == (int) sizeof(e1) && memcmp(bm, e1, sizeof(e1)) == 0,
              "bitmap: A RRSIG NSEC (unsorted, duplicate) -> one window-0 block");
        uint16_t t2[] = {DNS_TYPE_CAA, DNS_TYPE_NXNAME, DNS_TYPE_RRSIG};
        int n2 = type_bitmap_encode(t2, 3, bm, sizeof(bm));
        /* window 0: RRSIG(46) + NXNAME(128) -> 17 octets; window 1: CAA(257) -> 01 01 40 */
        check(n2 == 2 + 17 + 3 && bm[0] == 0 && bm[1] == 17 && bm[2 + 5] == 0x02 &&
                  bm[2 + 16] == 0x80 && bm[19] == 1 && bm[20] == 1 && bm[21] == 0x40,
              "bitmap: types >= 256 go to window 1 (CAA), NXNAME sets bit 128");
        check(type_bitmap_encode(NULL, 0, bm, sizeof(bm)) == 0, "bitmap: empty list -> 0 octets");
        check(type_bitmap_encode(t2, 3, bm, 10) == -1, "bitmap: overflow fails closed");
    }

    /* ── PROXY v2 header (CSA-AUTH-006) ─────────────────────────────────────── */
    {
        uint8_t h[128];
        client_addr_t c;
        struct sockaddr_in s4;
        memset(&s4, 0, sizeof(s4));
        s4.sin_family = AF_INET;
        s4.sin_port = htons(4444);
        inet_pton(AF_INET, "198.51.100.7", &s4.sin_addr);
        int hl = proxy_v2_build(h, sizeof(h), (struct sockaddr *) &s4, 1);
        check(hl == 28 && proxy_v2_parse(h, hl, &c) == 28 && c.family == AF_INET &&
                  c.u.v4.s_addr == s4.sin_addr.s_addr,
              "proxy v2: UDP4 build/parse round trip");
        struct sockaddr_in6 s6;
        memset(&s6, 0, sizeof(s6));
        s6.sin6_family = AF_INET6;
        inet_pton(AF_INET6, "2001:db8::42", &s6.sin6_addr);
        hl = proxy_v2_build(h, sizeof(h), (struct sockaddr *) &s6, 0);
        check(hl == 52 && proxy_v2_parse(h, hl, &c) == 52 && c.family == AF_INET6 &&
                  memcmp(&c.u.v6, &s6.sin6_addr, 16) == 0,
              "proxy v2: TCP6 build/parse round trip");
        inet_pton(AF_INET6, "::ffff:192.0.2.9", &s6.sin6_addr);
        hl = proxy_v2_build(h, sizeof(h), (struct sockaddr *) &s6, 1);
        check(proxy_v2_parse(h, hl, &c) == hl && c.family == AF_INET,
              "proxy v2: v4-mapped v6 normalised to v4");
        uint8_t dns[12] = {0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
        check(proxy_v2_parse(dns, sizeof(dns), &c) == 0, "proxy v2: plain DNS has no signature");
        hl = proxy_v2_build(h, sizeof(h), (struct sockaddr *) &s4, 1);
        check(proxy_v2_parse(h, hl - 1, &c) == -1, "proxy v2: truncated header rejected");
        h[12] = 0x11; /* version 1 */
        check(proxy_v2_parse(h, hl, &c) == -1, "proxy v2: wrong version rejected");
        h[12] = 0x21;
        h[14] = 0xFF;
        h[15] = 0xFF; /* length past PROXY_V2_MAX_HDR */
        check(proxy_v2_parse(h, hl, &c) == -1, "proxy v2: oversized length rejected");
        h[14] = 0;
        h[15] = 12 + 5; /* addresses + one 5-octet TLV */
        uint8_t tl[64];
        memcpy(tl, h, 28);
        memset(tl + 28, 0xEE, 5);
        check(proxy_v2_parse(tl, 33, &c) == 33 && c.family == AF_INET, "proxy v2: TLVs skipped");
        h[12] = 0x20; /* LOCAL */
        h[15] = 12;
        check(proxy_v2_parse(h, 28, &c) == 28 && c.family == 0,
              "proxy v2: LOCAL command carries no client address");
    }

    /* ── PROXY v2 receiving side (dnsd + resolverd) ─────────────────────────── */
    {
        struct sockaddr_in lo, far, claimed;
        memset(&lo, 0, sizeof(lo));
        lo.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &lo.sin_addr);
        far = lo;
        inet_pton(AF_INET, "192.0.2.1", &far.sin_addr);
        claimed = lo;
        inet_pton(AF_INET, "203.0.113.9", &claimed.sin_addr);
        const uint8_t dns[12] = {0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0};
        uint8_t m[64];
        int hl = proxy_v2_build(m, sizeof(m), (struct sockaddr *) &claimed, 1);
        memcpy(m + hl, dns, sizeof(dns));
        const uint8_t *p = m;
        int n = hl + 12;
        client_addr_t c;
        check(proxy_v2_resolve_dgram(&p, &n, (struct sockaddr *) &lo, &c, 1) == 0 && p == m + hl &&
                  n == 12 && c.u.v4.s_addr == claimed.sin_addr.s_addr,
              "proxy v2 dgram: loopback header honoured and stripped");
        p = m;
        n = hl + 12;
        check(proxy_v2_resolve_dgram(&p, &n, (struct sockaddr *) &far, &c, 1) == 0 && p == m &&
                  n == hl + 12 && c.u.v4.s_addr == far.sin_addr.s_addr,
              "proxy v2 dgram: header from a non-loopback source ignored");
        p = m;
        n = hl - 1;
        check(proxy_v2_resolve_dgram(&p, &n, (struct sockaddr *) &lo, &c, 1) == -1,
              "proxy v2 dgram: malformed header from loopback dropped");
        m[12] = 0x20; /* LOCAL */
        p = m;
        n = hl + 12;
        check(proxy_v2_resolve_dgram(&p, &n, (struct sockaddr *) &lo, &c, 1) == 0 && c.family == 0,
              "proxy v2 dgram: unnamed client is unknown (resolverd)");
        p = m;
        n = hl + 12;
        check(proxy_v2_resolve_dgram(&p, &n, (struct sockaddr *) &lo, &c, 0) == 0 && n == 12 &&
                  client_is_loopback(&c),
              "proxy v2 dgram: unnamed client keeps the source (dnsd)");

        /* Stream side over a socketpair: header consumed, message left intact;
         * a 14-octet plain message is not held back; a short one is closed. */
        int sv[2];
        uint8_t in[64];
        hl = proxy_v2_build(m, sizeof(m), (struct sockaddr *) &claimed, 0);
        m[hl] = 0;
        m[hl + 1] = 12;
        memcpy(m + hl + 2, dns, sizeof(dns));
        check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "proxy v2 stream: socketpair");
        client_from_sockaddr(&c, (struct sockaddr *) &lo);
        check(write(sv[0], m, (size_t) hl + 14) == hl + 14 &&
                  proxy_v2_resolve_stream(sv[1], &c, 1) == 0 &&
                  c.u.v4.s_addr == claimed.sin_addr.s_addr && read(sv[1], in, sizeof(in)) == 14 &&
                  memcmp(in, m + hl, 14) == 0,
              "proxy v2 stream: header consumed, message intact");
        client_from_sockaddr(&c, (struct sockaddr *) &lo);
        check(write(sv[0], m + hl, 14) == 14 && proxy_v2_resolve_stream(sv[1], &c, 1) == 0 &&
                  client_is_loopback(&c) && read(sv[1], in, sizeof(in)) == 14,
              "proxy v2 stream: shortest plain message passes untouched");
        client_from_sockaddr(&c, (struct sockaddr *) &far);
        check(write(sv[0], m, (size_t) hl + 14) == hl + 14 &&
                  proxy_v2_resolve_stream(sv[1], &c, 1) == 0 &&
                  c.u.v4.s_addr == far.sin_addr.s_addr && read(sv[1], in, sizeof(in)) == hl + 14,
              "proxy v2 stream: header from a non-loopback source not consumed");
        client_from_sockaddr(&c, (struct sockaddr *) &lo);
        check(write(sv[0], m, 5) == 5 && close(sv[0]) == 0 &&
                  proxy_v2_resolve_stream(sv[1], &c, 1) == -1,
              "proxy v2 stream: connection that ends early is closed");
        close(sv[1]);
    }

    /* ── DDNS suffix ACL (dns_name_in_suffix, CSA-AUTH-004) ──────────────────── */
    {
        check(dns_name_in_suffix("h1.dyn.example.local", "dyn.example.local") == 1,
              "suffix: child name matches");
        check(dns_name_in_suffix("dyn.example.local", "dyn.example.local") == 1,
              "suffix: the suffix itself matches");
        check(dns_name_in_suffix("H1.DYN.Example.local", "dyn.example.LOCAL") == 1,
              "suffix: case-insensitive");
        check(dns_name_in_suffix("h1.dyn.example.local", ".dyn.example.local") == 1,
              "suffix: leading dot on the suffix is ignored");
        check(dns_name_in_suffix("xdyn.example.local", "dyn.example.local") == 0,
              "suffix: look-alike sibling (no label boundary) rejected");
        check(dns_name_in_suffix("www.example.local", "dyn.example.local") == 0,
              "suffix: unrelated name rejected");
        check(dns_name_in_suffix("example.local", "dyn.example.local") == 0,
              "suffix: parent of the suffix rejected");
        check(dns_name_in_suffix(".dyn.example.local", "dyn.example.local") == 0,
              "suffix: empty first label rejected");
        check(dns_name_in_suffix("anything.test", "") == 1, "suffix: empty suffix matches all");
        check(dns_name_in_suffix("anything.test", "...") == 1, "suffix: dots-only suffix = empty");
        check(dns_name_in_suffix(NULL, "dyn.example.local") == 0, "suffix: NULL name rejected");
    }

    /* ── csprng_u16 fails closed (CLAUDE-low-fixes.md 8b) ───────────────────── */
    {
        uint16_t v = 0;
        check(csprng_u16(&v) == 0, "csprng: normal draw succeeds");
        g_csprng_fail = 1;
        check(csprng_u16(&v) == -1, "csprng: RAND_bytes failure is reported, no fallback value");
        uint8_t resp[512];
        long rtt = 0;
        check(upstream_query_one("example.com", 1, resp, sizeof(resp), 0, &rtt) == -1,
              "csprng: failure means no upstream query is sent");
        g_csprng_fail = 0;
    }

    /* ── EDNS Client Subnet (RFC 7871), CLAUDE-policy.md Add 7 ──────────────── */
    {
        /* header (arcount 1), no question, OPT with one Client Subnet option */
        uint8_t q[64] = {0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 41, 4, 208, 0, 0, 0, 0};
        const uint8_t good[] = {0, 11, 0, 8, 0, 7, 0, 1, 24, 0, 203, 0, 113};
        memcpy(q + 21, good, sizeof(good));
        int len = 21 + (int) sizeof(good);
        edns_info_t ei;
        edns_parse(q, len, &ei);
        check(ei.has_ecs && !ei.ecs_bad && ei.ecs_family == 1 && ei.ecs_source == 24 &&
                  ei.ecs_addr[0] == 203 && ei.ecs_addr[2] == 113 && ei.ecs_addr[3] == 0,
              "ecs: a /24 parses");
        q[29] = 20; /* source prefix: 113 has a bit beyond it */
        edns_parse(q, len, &ei);
        check(ei.ecs_bad && !ei.has_ecs, "ecs: bits beyond the prefix are malformed");
        q[29] = 24;
        q[30] = 1; /* scope */
        edns_parse(q, len, &ei);
        check(ei.ecs_bad && !ei.has_ecs, "ecs: a scope in a query is malformed");
        q[30] = 0;
        edns_parse(q, len - 1, &ei);
        check(ei.ecs_bad && !ei.has_ecs, "ecs: an option cut off by the packet end");

        uint8_t out[128] = {0};
        edns_parse(q, len, &ei);
        ei.ecs_echo = 1;
        ei.ecs_scope = 24;
        int end = edns_append_opt(out, 12, sizeof(out), 0, 0, 0, &ei, NULL, NULL, -1, NULL, -1, 0,
                                  NULL, 0, 0, 0, 0);
        const uint8_t echoed[] = {0, 8, 0, 7, 0, 1, 24, 24, 203, 0, 113};
        check(end == 23 + (int) sizeof(echoed) && memcmp(out + 23, echoed, sizeof(echoed)) == 0,
              "ecs: echoed with the scope");
        ei.ecs_echo = 0;
        memset(out, 0, sizeof(out));
        check(edns_append_opt(out, 12, sizeof(out), 0, 0, 0, &ei, NULL, NULL, -1, NULL, -1, 0, NULL,
                              0, 0, 0, 0) == 23,
              "ecs: not echoed unless the server uses it");
    }

    {
        /* dns_keyset_add: a DNSKEY answer and a signed SOA answer of a secondary */
        uint8_t k[] = {0,    1,   0x84, 0,  0,  1, 0, 1, 0, 0,  0, 0, /* header */
                       1,    'z', 0,    0,  48, 0, 1,                 /* question */
                       0xC0, 12,  0,    48, 0,  1, 0, 0, 0, 60, 0, 6, 1, 0, 3, 13, 9, 9};
        uint8_t s[] = {0, 1, 0x84, 0,  0,  1,  0, 1, 0, 0, 0, 0,  1, 'z',  0,   0, 6,
                       0, 1, 0xC0, 12, 0,  46, 0, 1, 0, 0, 0, 60, 0, 18,   0,   6, 13,
                       1, 0, 0,    0,  60, 0,  0, 0, 0, 0, 0, 0,  0, 0x12, 0x34};
        dns_keyset_t ks = {0};
        check(dns_keyset_add(k, sizeof(k), 48, &ks) == 0 && ks.nkey == 1 && ks.len[0] == 6 &&
                  dns_keyset_add(s, sizeof(s), 6, &ks) == 0 && ks.nsig == 1 && ks.sig[0] == 0x1234,
              "keyset: the key and the tag of the signature");
        int bad = 0;
        for (int n = -1; n < (int) sizeof(k); n++)
            bad += dns_keyset_add(k, n, 48, &ks) != -1;
        check(bad == 0, "keyset: an answer cut off anywhere");
        k[2] = 0x80; /* not authoritative */
        check(dns_keyset_add(k, sizeof(k), 48, &ks) == -1, "keyset: not without AA");
        k[2] = 0x84;
        k[3] = 2;
        check(dns_keyset_add(k, sizeof(k), 48, &ks) == -1, "keyset: not with an error");
        k[3] = 0;
        ks.nkey = KEYSET_MAX;
        check(dns_keyset_add(k, sizeof(k), 48, &ks) == -1 && ks.nkey == KEYSET_MAX,
              "keyset: no more keys than it holds");
    }

    {
        /* dns_dsset_parse: a DS answer of a parent */
        uint8_t m[] = {0,    1,    0x84, 0,  0,    1,   0, 1, 0, 0,  0, 0, /* header */
                       1,    'z',  0,    0,  43,   0,   1,                 /* question */
                       0xC0, 12,   0,    43, 0,    1,   0, 0, 0, 60, 0, 6,
                       0x12, 0x34, 13,   2,  0xAB, 0xCD};
        dns_dsset_t ds;
        check(dns_dsset_parse(m, sizeof(m), "Z", &ds) == 0 && ds.n == 1 && ds.ttl == 60 &&
                  ds.ds[0].tag == 0x1234 && ds.ds[0].alg == 13 && ds.ds[0].type == 2 &&
                  ds.ds[0].len == 2 && ds.ds[0].digest[1] == 0xCD,
              "ds: the parent's DS");
        int bad = 0;
        for (int n = -1; n < (int) sizeof(m); n++)
            bad += dns_dsset_parse(m, n, "z", &ds) != -1;
        check(bad == 0, "ds: an answer cut off anywhere");
        check(dns_dsset_parse(m, sizeof(m), "y", &ds) == -1, "ds: not for another zone");
        m[2] = 0x80;
        check(dns_dsset_parse(m, sizeof(m), "z", &ds) == -1, "ds: not from a referral");
        m[2] = 0x86;
        check(dns_dsset_parse(m, sizeof(m), "z", &ds) == -1, "ds: not when truncated");
        m[2] = 0x84;
        m[3] = 2;
        check(dns_dsset_parse(m, sizeof(m), "z", &ds) == -1, "ds: not with SERVFAIL");
        m[3] = 3;
        m[7] = 0;
        check(dns_dsset_parse(m, 19, "z", &ds) == 0 && ds.n == 0, "ds: no such name is no DS");
    }

    printf("%s\n", g_fail ? "FAILURES" : "ALL TESTS PASSED");
    return g_fail;
}
