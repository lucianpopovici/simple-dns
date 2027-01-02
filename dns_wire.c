/* dns_wire.c — libdnswire implementation. See dns_wire.h for the contract.
 *
 * These bodies are the canonical versions of helpers that previously existed
 * as three static copies (dns_server.c, dns_client.c, simple_dns.c). Behavior
 * is unchanged from those copies, including the -1-on-overflow convention.
 */
#include "dns_wire.h"

#include <string.h>
#include <stdlib.h>
#include <strings.h>
#include <stdio.h>
#include <stdarg.h> /* vkc_cmd/vkc_send_cmd varargs */
#include <unistd.h> /* close, sleep */
#include <time.h>   /* clock_gettime — vkc reconnect back-off */
#include <poll.h>   /* vkc_ensure_to liveness check */
#ifndef POLLRDHUP
#define POLLRDHUP 0 /* without _GNU_SOURCE: EOF still shows as POLLIN */
#endif
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <netinet/tcp.h> /* keepalive */
#include <pthread.h>
#include <stdatomic.h>
#include <netdb.h>        /* getaddrinfo — vkc_connect_to */
#include <arpa/inet.h>    /* inet_pton — RFC 9460 ipv4hint/ipv6hint */
#include <openssl/evp.h>  /* nsec3_hash_raw */
#include <openssl/hmac.h> /* relayed identity */
#include <openssl/crypto.h>
#include <openssl/x509.h> /* tls_server_ctx_from_pem */
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <openssl/rand.h>
#include <openssl/bio.h>
#include <openssl/ec.h> /* verify_ecdsa_p256 */
#include <openssl/ecdsa.h>
#include <openssl/bn.h>
#include <openssl/core_names.h> /* OSSL_PARAM_construct_* */

/* ── Small string helpers ────────────────────────────────────────────────── */

void strlower(char *s) {
    for (; *s; s++)
        if (*s >= 'A' && *s <= 'Z')
            *s += 32;
}

/* RFC 8259 JSON string escape (CSA-INJ-002): quote and backslash are
 * escaped, and every byte < 0x20, 0x7f or >= 0x80 becomes \u00XX, so the output
 * is plain ASCII and one log record stays one line. Always NUL-terminates;
 * truncates rather than overflows. */
const char *json_escape(const char *in, char *out, size_t cap) {
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *) (in ? in : ""); *p; p++) {
        char tmp[8] = {0};
        const char *e = tmp;
        if (*p == '"')
            e = "\\\"";
        else if (*p == '\\')
            e = "\\\\";
        else if (*p < 0x20 || *p >= 0x7f)
            snprintf(tmp, sizeof(tmp), "\\u%04x", *p);
        else {
            tmp[0] = (char) *p;
            tmp[1] = 0;
        }
        size_t el = strlen(e);
        if (o + el + 1 > cap)
            break;
        memcpy(out + o, e, el);
        o += el;
    }
    if (cap)
        out[o < cap ? o : cap - 1] = 0;
    return out;
}

int dns_name_in_suffix(const char *name, const char *suffix) {
    if (!suffix)
        return 1;
    while (*suffix == '.')
        suffix++; /* normalise ".dyn.corp.local" -> "dyn.corp.local" */
    size_t sl = strlen(suffix);
    if (sl == 0)
        return 1;
    if (!name)
        return 0;
    size_t nl = strlen(name);
    if (nl == sl)
        return strcasecmp(name, suffix) == 0;
    if (nl > sl + 1)
        return name[nl - sl - 1] == '.' && strcasecmp(name + nl - sl, suffix) == 0;
    return 0;
}

static int view_name_len(const char *s, size_t n) {
    return n >= 1 && n <= DNS_VIEW_LEN && strspn(s, "abcdefghijklmnopqrstuvwxyz0123456789-") >= n;
}

int dns_view_name_ok(const char *view) {
    return view_name_len(view, strlen(view));
}

const char *dns_view_base(const char *zone) {
    const char *l = strstr(zone, DNS_VIEW_LABEL);
    return l && view_name_len(zone, (size_t) (l - zone)) ? l + strlen(DNS_VIEW_LABEL) : NULL;
}

void safe_strcpy(char *dst, const char *src, size_t dstsz) {
    if (dstsz == 0)
        return;
    strncpy(dst, src, dstsz - 1);
    dst[dstsz - 1] = '\0';
}

/* ── Hex ─────────────────────────────────────────────────────────────────── */

void hex_enc(const uint8_t *in, int n, char *out) {
    static const char H[] = "0123456789abcdef";
    for (int i = 0; i < n; i++) {
        out[2 * i] = H[in[i] >> 4];
        out[2 * i + 1] = H[in[i] & 0xF];
    }
    out[2 * n] = 0;
}

int hex_dec(const char *in, uint8_t *out, int maxlen) {
    int n = 0;
    while (in[0] && in[1] && n < maxlen) {
        char h[3] = {in[0], in[1], 0};
        out[n++] = (uint8_t) strtol(h, NULL, 16);
        in += 2;
    }
    return n;
}

/* ── base64 / base64url ──────────────────────────────────────────────────── */

int b64std_dec(const char *in, uint8_t *out, int olen) {
    int inlen = (int) strlen(in), o = 0;
    /* index 61 ('=') is deliberately -1, NOT 0: it must be treated as
     * padding/terminator (RFC 4648 §4), not decoded as if it were 'A'. A
     * table that decodes '=' as 0 silently appends 1-2 bogus bytes to any
     * input whose true length isn't a multiple of 3 (i.e. most real inputs —
     * a 32-byte secret needs one '=', for example) — found via a SIG(0) KEY
     * lookup that decoded a 64-byte pubkey as 66 bytes. */
    static const int8_t rev[256] = {
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62,
        -1, -1, -1, 63, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1, -1, 0,
        1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
        23, 24, 25, -1, -1, -1, -1, -1, -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38,
        39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1};
    /* The outer bound only needs `o < olen` (room for the one unconditional
     * write below), not `o + 2 < olen`: that stricter bound assumed every
     * group emits a full 3 bytes, which is false for the last group of a
     * padded input (1-2 bytes) — with a destination sized exactly to the
     * expected output, that over-conservative bound stopped the loop one
     * group early and silently truncated the final byte(s). The two
     * conditional writes below already carry their own `o < olen` guard, so
     * this bound alone is still overflow-safe. */
    for (int i = 0; i + 3 < inlen && o < olen; i += 4) {
#ifdef __clang_analyzer__
        /* The clang static analyzer does not use strlen()'s guarantee that
           in[0..inlen) is initialized, so it false-positives
           ("array subscript is undefined") on the rev[] index reads below.
           Skip the body under analysis only; real builds are unaffected and
           the base64 path is covered by make check-dnssec. */
        break;
#else
        int8_t a = rev[(uint8_t) in[i]], b = rev[(uint8_t) in[i + 1]], c = rev[(uint8_t) in[i + 2]],
               d = rev[(uint8_t) in[i + 3]];
        if (a < 0 || b < 0)
            break;
        out[o++] = (uint8_t) ((a << 2) | (b >> 4));
        if (c >= 0 && o < olen)
            out[o++] = (uint8_t) ((b << 4) | (c >> 2));
        if (c >= 0 && d >= 0 && o < olen) /* c < 0: the group ended at it */
            out[o++] = (uint8_t) ((c << 6) | d);
#endif
    }
    return o;
}

/* RFC 8484 §4.1.1: DoH GET uses base64url (RFC 4648 §5): chars -_ instead of
 * +/, no padding. Translate to standard base64 then call b64std_dec. */
int b64url_dec(const char *in, uint8_t *out, int olen) {
    char stack[4096];
    size_t len = strlen(in);
    if (len > 1024 * 1024)
        return -1;
    int n = (int) len;
    /* a full-size DoH GET is far past the stack buffer */
    char *tmp = n < (int) sizeof(stack) - 4 ? stack : malloc(len + 4);
    if (!tmp)
        return -1;
    for (int i = 0; i < n; i++) {
        char c = in[i];
        if (c == '-')
            tmp[i] = '+';
        else if (c == '_')
            tmp[i] = '/';
        else
            tmp[i] = c;
    }
    while (n % 4 != 0)
        tmp[n++] = '=';
    tmp[n] = 0;
    int r = b64std_dec(tmp, out, olen);
    if (tmp != stack)
        free(tmp);
    return r;
}

static const char B64U[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int b64url_enc(const uint8_t *in, int ilen, char *out, int olen) {
    int i = 0, o = 0;
    for (; i + 2 < ilen && o + 3 < olen; i += 3) {
        out[o++] = B64U[in[i] >> 2];
        out[o++] = B64U[((in[i] & 3) << 4) | (in[i + 1] >> 4)];
        out[o++] = B64U[((in[i + 1] & 0xF) << 2) | (in[i + 2] >> 6)];
        out[o++] = B64U[in[i + 2] & 0x3F];
    }
    if (i < ilen && o + 1 < olen) {
        out[o++] = B64U[in[i] >> 2];
        if (i + 1 < ilen && o + 1 < olen) {
            out[o++] = B64U[((in[i] & 3) << 4) | (in[i + 1] >> 4)];
            if (o < olen)
                out[o++] = B64U[(in[i + 1] & 0xF) << 2];
        } else if (o < olen) {
            out[o++] = B64U[(in[i] & 3) << 4];
        }
    }
    if (o < olen)
        out[o] = 0;
    return o;
}

/* ── base32hex (NSEC3 owner names, RFC 4648 §7) ──────────────────────────── */

static const char B32H[] = "0123456789ABCDEFGHIJKLMNOPQRSTUV";

int base32hex_enc(const uint8_t *in, int ilen, char *out, int olen) {
    int i = 0, o = 0;
    while (i < ilen && o + 7 < olen) {
        uint64_t v = 0;
        int take = ilen - i < 5 ? ilen - i : 5;
        for (int j = 0; j < take; j++)
            v |= (uint64_t) in[i + j] << (32 - j * 8);
        int bits = take * 8;
        for (int j = 0; j < 8 && bits > 0; j++) {
            out[o++] = B32H[(v >> (35 - j * 5)) & 0x1F];
            bits -= 5;
        }
        i += take;
    }
    out[o] = 0;
    return o;
}

static int b32h_val(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'A' && c <= 'V')
        return c - 'A' + 10;
    if (c >= 'a' && c <= 'v')
        return c - 'a' + 10;
    return -1;
}

int base32hex_dec(const char *in, uint8_t *out, int outlen) {
    int ilen = (int) strlen(in);
    int oi = 0, i = 0;
    while (i < ilen) {
        int take = ilen - i < 8 ? ilen - i : 8;
        uint64_t v = 0;
        for (int j = 0; j < take; j++) {
            int val = b32h_val(in[i + j]);
            if (val < 0)
                return -1;
            v |= (uint64_t) val << (35 - j * 5);
        }
        int obytes;
        switch (take) {
            case 8:
                obytes = 5;
                break;
            case 7:
                obytes = 4;
                break;
            case 5:
                obytes = 3;
                break;
            case 4:
                obytes = 2;
                break;
            case 2:
                obytes = 1;
                break;
            default:
                return -1; /* not a valid base32 group length */
        }
        if (oi + obytes > outlen)
            return -1;
        for (int j = 0; j < obytes; j++)
            out[oi + j] = (uint8_t) ((v >> (32 - j * 8)) & 0xFF);
        oi += obytes;
        i += take;
    }
    return oi;
}

/* ── NSEC3 owner hash (RFC 5155 §5) ──────────────────────────────────────── */

static void wire_sha1(const uint8_t *in, int n, uint8_t out[20]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx)
        return;
    unsigned int dl = 20;
    EVP_DigestInit_ex(ctx, EVP_sha1(), NULL);
    EVP_DigestUpdate(ctx, in, n);
    EVP_DigestFinal_ex(ctx, out, &dl);
    EVP_MD_CTX_free(ctx);
}

void nsec3_hash_raw(const char *name, const uint8_t *salt, int saltlen, int iters,
                    uint8_t out[20]) {
    char lname[256];
    safe_strcpy(lname, name, sizeof(lname));
    strlower(lname);
    uint8_t wire[257];
    int wlen = 0;
    /* strtok_r destroys its input, but lname isn't needed again after this
     * loop — tokenize it in place instead of taking a second bounded copy
     * (which GCC's -Wstringop-truncation flags here: with two chained
     * fixed-size safe_strcpy calls it can prove the second copy's source is
     * exactly as long as the destination buffer). */
    char *sp = NULL;
    char *lbl = strtok_r(lname, ".", &sp);
    while (lbl) {
        int ll = (int) strlen(lbl);
        if (ll > 63 || wlen + ll + 1 > 255)
            break; /* enforce label and total limits */
        wire[wlen++] = (uint8_t) ll;
        memcpy(wire + wlen, lbl, ll);
        wlen += ll;
        lbl = strtok_r(NULL, ".", &sp);
    }
    if (wlen < 256)
        wire[wlen++] = 0; /* root label */
    /* Iterative SHA-1: H(x) = SHA-1(x || salt), repeated iters+1 times */
    uint8_t h[20];
    uint8_t ibuf[256 + 64];
    int iblen = wlen;
    memcpy(ibuf, wire, wlen);
    if (saltlen > 0)
        memcpy(ibuf + wlen, salt, saltlen);
    iblen += saltlen;
    wire_sha1(ibuf, iblen, h);
    for (int i = 0; i < iters; i++) {
        memcpy(ibuf, h, 20);
        if (saltlen > 0)
            memcpy(ibuf + 20, salt, saltlen);
        wire_sha1(ibuf, 20 + saltlen, h);
    }
    memcpy(out, h, 20);
}

/* ── Fixed-width big-endian accessors ────────────────────────────────────── */

void put16(uint8_t *b, int o, uint16_t v) {
    b[o] = v >> 8;
    b[o + 1] = v & 0xFF;
}

void put32(uint8_t *b, int o, uint32_t v) {
    b[o] = v >> 24;
    b[o + 1] = (v >> 16) & 0xFF;
    b[o + 2] = (v >> 8) & 0xFF;
    b[o + 3] = v & 0xFF;
}

uint16_t get16(const uint8_t *b, int o) {
    return ((uint16_t) b[o] << 8) | b[o + 1];
}

uint32_t get32(const uint8_t *b, int o) {
    return ((uint32_t) b[o] << 24) | ((uint32_t) b[o + 1] << 16) | ((uint32_t) b[o + 2] << 8) |
           b[o + 3];
}

/* ── DNS names ───────────────────────────────────────────────────────────── */

/* A trailing dot needs no special handling: strtok_r treats consecutive and
 * trailing delimiters as one, so "a.b." tokenizes identically to "a.b". */
int name_to_wire(const char *name, uint8_t *buf, int blen) {
    int pos = 0;
    char tmp[256];
    safe_strcpy(tmp, name, sizeof(tmp));
    char *saveptr = NULL;
    char *lbl = strtok_r(tmp, ".", &saveptr);
    while (lbl) {
        int ll = (int) strlen(lbl);
        /* RFC 1035 §3.1: a label length octet must be <= 63 — a longer one
         * collides with the 0xC0 compression-pointer marker on re-parse. */
        if (ll > 63)
            return -1;
        if (pos + ll + 1 >= blen)
            return -1;
        buf[pos++] = (uint8_t) ll;
        memcpy(buf + pos, lbl, ll);
        pos += ll;
        lbl = strtok_r(NULL, ".", &saveptr);
    }
    if (pos >= blen)
        return -1;
    buf[pos++] = 0;
    return pos;
}

int name_from_wire(const uint8_t *pkt, int plen, int off, char *out, int olen) {
    int pos = off, opos = 0, jumped = 0, jret = -1, steps = 0;
    while (steps++ < 128) {
        if (pos >= plen)
            return -1;
        uint8_t c = pkt[pos];
        if ((c & 0xC0) == 0xC0) {
            if (pos + 1 >= plen)
                return -1;
            int ptr = ((c & 0x3F) << 8) | pkt[pos + 1];
            /* RFC 1035 §4.1.4: a pointer may only target a PRIOR occurrence,
             * i.e. strictly before the pointer itself. Forward/self targets
             * are malformed and enable loops; the steps cap stays as a
             * backstop. */
            if (ptr >= pos)
                return -1;
            if (!jumped) {
                jret = pos + 2;
                jumped = 1;
            }
            pos = ptr;
            continue;
        }
        if (c == 0) {
            pos++;
            break;
        }
        int ll = c;
        pos++;
        if (pos + ll > plen || opos + ll + 1 >= olen)
            return -1;
        if (opos)
            out[opos++] = '.';
        memcpy(out + opos, pkt + pos, ll);
        opos += ll;
        pos += ll;
    }
    out[opos] = 0;
    strlower(out);
    return jumped ? jret : pos;
}

/* RFC 1035 §3.3.14: TXT rdata is one or more <len><bytes> character strings,
 * each up to 255 bytes. Splits s across as many chunks as needed and writes
 * them back-to-back. Returns total rdata length, or -1 on overflow. */
int txt_encode(const char *s, uint8_t *rd, int maxlen) {
    int slen = (int) strlen(s), out = 0;
    while (slen > 0) {
        int chunk = slen > 255 ? 255 : slen;
        if (out + 1 + chunk > maxlen)
            return -1;
        rd[out++] = (uint8_t) chunk;
        memcpy(rd + out, s, chunk);
        out += chunk;
        s += chunk;
        slen -= chunk;
    }
    return out;
}

/* ── Compressing name emission ───────────────────────────────────────────── */

/* RFC 1035 §4.1.4 DNS name compression.
 *
 * Per-response context tracks suffixes already emitted into the message and
 * the absolute byte offset of each, so subsequent names that share a suffix
 * can be replaced with a 2-byte back-pointer (0xC000 | offset).
 *
 * One context per outgoing DNS message; held in a thread-local so emit
 * helpers like append_rr don't need a new parameter. Callers reset the
 * context at every message boundary (build_query_resp, AXFR message, NOTIFY,
 * mDNS). Pointer offsets are 14-bit (max 0x3FFF) — the lookup-and-register
 * code below silently skips registration past that boundary, so names emitted
 * deep in a >16KB message simply won't be compression sources.
 *
 * Compression is only safe where the spec permits it. RRSIG signer's name
 * (RFC 4034 §3.1.7) and a few NSEC next-owner contexts must remain
 * uncompressed; those paths construct rdata via name_to_wire (uncompressed)
 * and not via append_rr's owner-name emit, so they stay correct. */
static __thread compress_ctx_t g_cc;

void compress_reset(void) {
    g_cc.count = 0;
}

/* Emit `name` to buf+pos using g_cc. `abs_off` is the absolute byte offset
 * inside the final DNS message where buf+pos lands — required so registered
 * pointers can be looked up by subsequent names. For owner-name emission
 * into the response buffer, buf=resp, pos=off, abs_off=off (they coincide). */
int name_to_wire_c(const char *name, uint8_t *buf, int pos, int blen, int abs_off) {
    char work[256];
    safe_strcpy(work, name, sizeof(work));
    char *labels[64];
    int nlabels = 0;
    char *saveptr = NULL;
    for (char *lbl = strtok_r(work, ".", &saveptr); lbl && nlabels < 64;
         lbl = strtok_r(NULL, ".", &saveptr))
        labels[nlabels++] = lbl;
    int start = pos;
    for (int i = 0; i < nlabels; i++) {
        /* Compose suffix from label i onward */
        char suffix[256];
        int sp = 0;
        for (int j = i; j < nlabels; j++) {
            int ll = (int) strlen(labels[j]);
            if (sp + ll + 1 >= (int) sizeof(suffix))
                break;
            if (j > i)
                suffix[sp++] = '.';
            memcpy(suffix + sp, labels[j], ll);
            sp += ll;
        }
        suffix[sp] = 0;
        /* Lookup existing offset */
        for (int k = 0; k < g_cc.count; k++) {
            if (strcasecmp(g_cc.names[k], suffix) == 0) {
                if (pos + 2 > blen)
                    return -1;
                buf[pos++] = 0xC0 | (g_cc.offsets[k] >> 8);
                buf[pos++] = g_cc.offsets[k] & 0xFF;
                return pos - start;
            }
        }
        /* Register this suffix at its absolute offset (14-bit max) */
        int suffix_abs = abs_off + (pos - start);
        if (g_cc.count < 128 && suffix_abs < 0x4000) {
            g_cc.offsets[g_cc.count] = (uint16_t) suffix_abs;
            safe_strcpy(g_cc.names[g_cc.count], suffix, sizeof(g_cc.names[g_cc.count]));
            g_cc.count++;
        }
        /* Emit this label */
        int ll = (int) strlen(labels[i]);
        if (ll > 63) /* RFC 1035 §3.1: label length octet must be <= 63 */
            return -1;
        if (pos + ll + 1 >= blen)
            return -1;
        buf[pos++] = (uint8_t) ll;
        memcpy(buf + pos, labels[i], ll);
        pos += ll;
    }
    if (pos >= blen)
        return -1;
    buf[pos++] = 0;
    return pos - start;
}

int append_rr(uint8_t *buf, int off, int blen, const char *name, uint16_t type, uint16_t cls,
              uint32_t ttl, const uint8_t *rdata, uint16_t rdlen) {
    /* Owner name uses compression (RFC 1035 §4.1.4); rdata is copied verbatim,
     * so any names inside rdata were already encoded by their builder. */
    int n = name_to_wire_c(name, buf, off, blen, off);
    if (n < 0 || off + n + 10 + (int) rdlen > blen)
        return -1;
    off += n;
    put16(buf, off, type);
    off += 2;
    put16(buf, off, cls);
    off += 2;
    put32(buf, off, ttl);
    off += 4;
    put16(buf, off, rdlen);
    off += 2;
    if (rdlen)
        memcpy(buf + off, rdata, rdlen);
    return off + rdlen;
}

int append_rr_plain(uint8_t *buf, int off, int blen, const char *name, uint16_t type, uint16_t cls,
                    uint32_t ttl, const uint8_t *rdata, uint16_t rdlen) {
    int n = name_to_wire(name, buf + off, blen - off);
    if (n < 0 || off + n + 10 + (int) rdlen > blen)
        return -1;
    off += n;
    put16(buf, off, type);
    off += 2;
    put16(buf, off, cls);
    off += 2;
    put32(buf, off, ttl);
    off += 4;
    put16(buf, off, rdlen);
    off += 2;
    if (rdlen)
        memcpy(buf + off, rdata, rdlen);
    return off + rdlen;
}

/* ── Versioned length-prefixed TLV codec (ADR-003 structured values) ───────────
 * See dns_wire.h for the format and rationale. Every function is bounds-checked
 * and fails closed (-1) on overflow or malformed framing. */

int tlv_begin(uint8_t *buf, int buflen, uint8_t version) {
    if (!buf || buflen < 1)
        return -1;
    buf[0] = version;
    return 1;
}

int tlv_put(uint8_t *buf, int buflen, int off, uint8_t tag, const uint8_t *val, int vlen) {
    if (!buf || off < 0 || vlen < 0 || vlen > 0xFFFF)
        return -1;
    if (vlen > 0 && !val)
        return -1;
    if (off + TLV_HDR_LEN + vlen > buflen)
        return -1;
    buf[off] = tag;
    put16(buf, off + 1, (uint16_t) vlen);
    if (vlen > 0)
        memcpy(buf + off + TLV_HDR_LEN, val, (size_t) vlen);
    return off + TLV_HDR_LEN + vlen;
}

int tlv_put_u8(uint8_t *buf, int buflen, int off, uint8_t tag, uint8_t v) {
    return tlv_put(buf, buflen, off, tag, &v, 1);
}

int tlv_put_u16(uint8_t *buf, int buflen, int off, uint8_t tag, uint16_t v) {
    uint8_t b[2];
    put16(b, 0, v);
    return tlv_put(buf, buflen, off, tag, b, 2);
}

int tlv_put_u32(uint8_t *buf, int buflen, int off, uint8_t tag, uint32_t v) {
    uint8_t b[4];
    put32(b, 0, v);
    return tlv_put(buf, buflen, off, tag, b, 4);
}

int tlv_version(const uint8_t *buf, int buflen) {
    if (!buf || buflen < 1)
        return -1;
    return buf[0];
}

int tlv_next(const uint8_t *buf, int buflen, int *off, uint8_t *tag, const uint8_t **val,
             uint16_t *vlen) {
    if (!buf || !off || *off < 0)
        return -1;
    if (*off == buflen)
        return 0; /* clean end of blob */
    if (*off + TLV_HDR_LEN > buflen)
        return -1; /* truncated item header */
    uint8_t t = buf[*off];
    uint16_t l = get16(buf, *off + 1);
    if (*off + TLV_HDR_LEN + (int) l > buflen)
        return -1; /* value runs past the buffer */
    if (tag)
        *tag = t;
    if (val)
        *val = buf + *off + TLV_HDR_LEN;
    if (vlen)
        *vlen = l;
    *off += TLV_HDR_LEN + (int) l;
    return 1;
}

/* ── RFC 9460 SVCB/HTTPS codec (TLV schema documented in dns_wire.h) ───────── */

/* Map a SvcParamKey presentation name to its number (known keys only). Returns
 * -1 for unknown / generic keyNNNNN (unsupported in this version). */
static int svcb_keyname(const char *s) {
    if (!strcasecmp(s, "mandatory"))
        return SVCB_KEY_MANDATORY;
    if (!strcasecmp(s, "alpn"))
        return SVCB_KEY_ALPN;
    if (!strcasecmp(s, "no-default-alpn"))
        return SVCB_KEY_NO_DEFAULT_ALPN;
    if (!strcasecmp(s, "port"))
        return SVCB_KEY_PORT;
    if (!strcasecmp(s, "ipv4hint"))
        return SVCB_KEY_IPV4HINT;
    if (!strcasecmp(s, "ech"))
        return SVCB_KEY_ECH;
    if (!strcasecmp(s, "ipv6hint"))
        return SVCB_KEY_IPV6HINT;
    if (!strcasecmp(s, "dohpath"))
        return SVCB_KEY_DOHPATH;
    return -1;
}

/* Is s well-formed UTF-8 (RFC 3629: no overlong forms, no surrogates)? */
static int utf8_ok(const uint8_t *s, size_t n) {
    for (size_t i = 0; i < n;) {
        uint8_t c = s[i];
        int len = c < 0x80 ? 1 : c >= 0xC2 && c <= 0xDF ? 2 : c >> 4 == 0xE ? 3 : 0;
        if (!len && c >= 0xF0 && c <= 0xF4)
            len = 4;
        if (!len || i + (size_t) len > n)
            return 0;
        for (int k = 1; k < len; k++)
            if (s[i + k] >> 6 != 2)
                return 0;
        if ((c == 0xE0 && s[i + 1] < 0xA0) || (c == 0xED && s[i + 1] > 0x9F) ||
            (c == 0xF0 && s[i + 1] < 0x90) || (c == 0xF4 && s[i + 1] > 0x8F))
            return 0;
        i += (size_t) len;
    }
    return 1;
}

/* A dohpath value (RFC 9461 §5): a relative URI Template with a "dns"
 * variable, e.g. "/dns-query{?dns}". */
static int dohpath_ok(const char *v) {
    if (v[0] != '/' || v[1] == '/' || !utf8_ok((const uint8_t *) v, strlen(v)))
        return 0;
    int has_dns = 0;
    for (const char *p = v; *p; p++) {
        if (*p == '}')
            return 0;
        if (*p != '{')
            continue;
        const char *end = strchr(p + 1, '}');
        if (!end || end == p + 1)
            return 0;
        const char *q = p + 1;
        if (strchr("+#./;?&", *q))
            q++;
        while (q < end) {
            size_t n = strcspn(q, ",}");
            size_t name = strcspn(q, ",}:*"); /* without a modifier */
            if (name == 3 && !memcmp(q, "dns", 3))
                has_dns = 1;
            q += n + (q[n] == ',');
        }
        p = end;
    }
    return has_dns;
}

/* Build the RFC 9460 wire value for one SvcParam and store it as a TLV item.
 * `value` is the presentation value (NULL for a valueless key). */
static int svcb_param_to_tlv(uint8_t *tlv, int cap, int off, int key, const char *value) {
    uint8_t v[512];
    int vl = 0;
    char tmp[512];
    char *sp = NULL, *t;
    switch (key) {
        case SVCB_KEY_NO_DEFAULT_ALPN:
            vl = 0; /* valueless */
            break;
        case SVCB_KEY_ALPN:
            if (!value)
                return -1;
            safe_strcpy(tmp, value, sizeof(tmp));
            for (t = strtok_r(tmp, ",", &sp); t; t = strtok_r(NULL, ",", &sp)) {
                int l = (int) strlen(t);
                if (l < 1 || l > 255 || vl + 1 + l > (int) sizeof(v))
                    return -1;
                v[vl++] = (uint8_t) l;
                memcpy(v + vl, t, (size_t) l);
                vl += l;
            }
            if (vl == 0)
                return -1;
            break;
        case SVCB_KEY_PORT: {
            if (!value)
                return -1;
            char *end = NULL;
            long p = strtol(value, &end, 10);
            if (end == value || *end || p < 0 || p > 65535)
                return -1;
            v[0] = (uint8_t) (p >> 8);
            v[1] = (uint8_t) (p & 0xFF);
            vl = 2;
            break;
        }
        case SVCB_KEY_IPV4HINT:
            if (!value)
                return -1;
            safe_strcpy(tmp, value, sizeof(tmp));
            for (t = strtok_r(tmp, ",", &sp); t; t = strtok_r(NULL, ",", &sp)) {
                if (vl + 4 > (int) sizeof(v) || inet_pton(AF_INET, t, v + vl) != 1)
                    return -1;
                vl += 4;
            }
            if (vl == 0)
                return -1;
            break;
        case SVCB_KEY_IPV6HINT:
            if (!value)
                return -1;
            safe_strcpy(tmp, value, sizeof(tmp));
            for (t = strtok_r(tmp, ",", &sp); t; t = strtok_r(NULL, ",", &sp)) {
                if (vl + 16 > (int) sizeof(v) || inet_pton(AF_INET6, t, v + vl) != 1)
                    return -1;
                vl += 16;
            }
            if (vl == 0)
                return -1;
            break;
        case SVCB_KEY_DOHPATH: {
            if (!value || strlen(value) > sizeof(v) || !dohpath_ok(value))
                return -1;
            vl = (int) strlen(value);
            memcpy(v, value, (size_t) vl);
            break;
        }
        case SVCB_KEY_ECH: {
            if (!value)
                return -1;
            int dl = b64std_dec(value, v, sizeof(v));
            if (dl < 0)
                return -1;
            vl = dl;
            break;
        }
        case SVCB_KEY_MANDATORY:
            if (!value)
                return -1;
            safe_strcpy(tmp, value, sizeof(tmp));
            for (t = strtok_r(tmp, ",", &sp); t; t = strtok_r(NULL, ",", &sp)) {
                int mk = svcb_keyname(t);
                if (mk < 0 || vl + 2 > (int) sizeof(v))
                    return -1;
                v[vl++] = (uint8_t) (mk >> 8);
                v[vl++] = (uint8_t) (mk & 0xFF);
            }
            if (vl == 0)
                return -1;
            break;
        default:
            return -1;
    }
    return tlv_put(tlv, cap, off, (uint8_t) (SVCB_TLV_PARAM_BASE + key), vl ? v : NULL, vl);
}

/* "_dns.example." or "_8853._dns.example." */
static int is_dns_service_owner(const char *owner) {
    if (owner[0] == '_' && owner[1] >= '0' && owner[1] <= '9') {
        const char *dot = strchr(owner, '.');
        if (dot)
            owner = dot + 1;
    }
    return !strncasecmp(owner, "_dns", 4) && (owner[4] == '.' || !owner[4]);
}

/* Does a comma-separated alpn value name HTTP/2 or HTTP/3? */
static int alpn_is_http(const char *v) {
    while (*v) {
        size_t n = strcspn(v, ",");
        if (n == 2 && (!memcmp(v, "h2", 2) || !memcmp(v, "h3", 2)))
            return 1;
        v += n + (v[n] == ',');
    }
    return 0;
}

int svcb_present_to_tlv(const char *present, uint8_t *tlv, int cap) {
    return svcb_present_to_tlv_at(NULL, present, tlv, cap);
}

int svcb_present_to_tlv_at(const char *owner, const char *present, uint8_t *tlv, int cap) {
    int http = 0;
    char work[1024];
    if (strlen(present) >= sizeof(work))
        return -1; /* never encode a cut-off record */
    safe_strcpy(work, present, sizeof(work));
    char *sp = NULL;
    char *tok = strtok_r(work, " \t", &sp);
    if (!tok)
        return -1;
    char *end = NULL;
    long prio = strtol(tok, &end, 10);
    if (end == tok || *end || prio < 0 || prio > 65535)
        return -1;
    char *target = strtok_r(NULL, " \t", &sp);
    if (!target)
        return -1;
    int off = tlv_begin(tlv, cap, SVCB_TLV_VERSION);
    if (off < 0)
        return -1;
    off = tlv_put_u16(tlv, cap, off, SVCB_TLV_PRIORITY, (uint16_t) prio);
    if (off < 0)
        return -1;
    off = tlv_put(tlv, cap, off, SVCB_TLV_TARGET, (const uint8_t *) target, (int) strlen(target));
    if (off < 0)
        return -1;
    int seen[SVCB_KEY_MAX + 1] = {0};
    for (char *kv = strtok_r(NULL, " \t", &sp); kv; kv = strtok_r(NULL, " \t", &sp)) {
        char *eq = strchr(kv, '=');
        const char *value = NULL;
        if (eq) {
            *eq = 0;
            value = eq + 1;
        }
        int key = svcb_keyname(kv);
        if (key < 0 || seen[key]) /* unknown or duplicate SvcParamKey */
            return -1;
        if (prio == 0) /* AliasMode carries no SvcParams (RFC 9460 §2.4.2) */
            return -1;
        seen[key] = 1;
        if (key == SVCB_KEY_ALPN && value)
            http = alpn_is_http(value);
        off = svcb_param_to_tlv(tlv, cap, off, key, value);
        if (off < 0)
            return -1;
    }
    if (owner && is_dns_service_owner(owner) && http && !seen[SVCB_KEY_DOHPATH])
        return -1;
    return off;
}

int svcb_tlv_to_wire(const uint8_t *tlv, int tlvlen, uint8_t *out, int outcap) {
    if (tlv_version(tlv, tlvlen) != SVCB_TLV_VERSION)
        return -1;
    int prio = -1;
    char target[256] = "";
    const uint8_t *pval[SVCB_KEY_MAX + 1] = {0};
    int plen[SVCB_KEY_MAX + 1] = {0};
    int has[SVCB_KEY_MAX + 1] = {0};
    int off = 1;
    uint8_t tag;
    const uint8_t *val;
    uint16_t vlen;
    int rc;
    while ((rc = tlv_next(tlv, tlvlen, &off, &tag, &val, &vlen)) == 1) {
        if (tag == SVCB_TLV_PRIORITY) {
            if (vlen != 2)
                return -1;
            prio = (val[0] << 8) | val[1];
        } else if (tag == SVCB_TLV_TARGET) {
            if (vlen >= (uint16_t) sizeof(target))
                return -1;
            memcpy(target, val, vlen);
            target[vlen] = 0;
        } else if (tag >= SVCB_TLV_PARAM_BASE && tag <= SVCB_TLV_PARAM_BASE + SVCB_KEY_MAX) {
            int key = tag - SVCB_TLV_PARAM_BASE;
            pval[key] = val;
            plen[key] = vlen;
            has[key] = 1;
        }
        /* unknown tag → skip (additive forward-compat) */
    }
    if (rc < 0 || prio < 0)
        return -1;
    int o = 0;
    if (o + 2 > outcap)
        return -1;
    out[o++] = (uint8_t) (prio >> 8);
    out[o++] = (uint8_t) (prio & 0xFF);
    /* TargetName is uncompressed (RFC 9460 §2.2); "." (root) is valid. */
    int n = name_to_wire(target[0] ? target : ".", out + o, outcap - o);
    if (n < 0)
        return -1;
    o += n;
    /* SvcParams MUST appear in ascending key order with no duplicates
     * (RFC 9460 §2.2); iterating keys 0..MAX yields exactly that. */
    for (int key = 0; key <= SVCB_KEY_MAX; key++) {
        if (!has[key])
            continue;
        if (o + 4 + plen[key] > outcap)
            return -1;
        out[o++] = (uint8_t) (key >> 8);
        out[o++] = (uint8_t) (key & 0xFF);
        out[o++] = (uint8_t) (plen[key] >> 8);
        out[o++] = (uint8_t) (plen[key] & 0xFF);
        if (plen[key] > 0) {
            memcpy(out + o, pval[key], (size_t) plen[key]);
            o += plen[key];
        }
    }
    return o;
}

/* ── RFC 8976 ZONEMD codec (TLV schema documented in dns_wire.h) ───────────── */

int zonemd_build_tlv(uint32_t serial, uint8_t scheme, uint8_t hashalg, const uint8_t *digest,
                     int diglen, uint8_t *tlv, int cap) {
    if (diglen < 0 || !digest)
        return -1;
    int off = tlv_begin(tlv, cap, ZONEMD_TLV_VERSION);
    if (off < 0)
        return -1;
    off = tlv_put_u32(tlv, cap, off, ZONEMD_TLV_SERIAL, serial);
    if (off < 0)
        return -1;
    off = tlv_put_u8(tlv, cap, off, ZONEMD_TLV_SCHEME, scheme);
    if (off < 0)
        return -1;
    off = tlv_put_u8(tlv, cap, off, ZONEMD_TLV_HASHALG, hashalg);
    if (off < 0)
        return -1;
    off = tlv_put(tlv, cap, off, ZONEMD_TLV_DIGEST, digest, diglen);
    return off;
}

int zonemd_tlv_to_wire(const uint8_t *tlv, int tlvlen, uint8_t *out, int outcap) {
    if (tlv_version(tlv, tlvlen) != ZONEMD_TLV_VERSION)
        return -1;
    int have_serial = 0, have_scheme = 0, have_hashalg = 0, have_digest = 0;
    uint32_t serial = 0;
    uint8_t scheme = 0, hashalg = 0;
    const uint8_t *digest = NULL;
    uint16_t diglen = 0;
    int off = 1;
    uint8_t tag;
    const uint8_t *val;
    uint16_t vlen;
    int rc;
    while ((rc = tlv_next(tlv, tlvlen, &off, &tag, &val, &vlen)) == 1) {
        if (tag == ZONEMD_TLV_SERIAL) {
            if (vlen != 4)
                return -1;
            serial = ((uint32_t) val[0] << 24) | ((uint32_t) val[1] << 16) |
                     ((uint32_t) val[2] << 8) | val[3];
            have_serial = 1;
        } else if (tag == ZONEMD_TLV_SCHEME) {
            if (vlen != 1)
                return -1;
            scheme = val[0];
            have_scheme = 1;
        } else if (tag == ZONEMD_TLV_HASHALG) {
            if (vlen != 1)
                return -1;
            hashalg = val[0];
            have_hashalg = 1;
        } else if (tag == ZONEMD_TLV_DIGEST) {
            digest = val;
            diglen = vlen;
            have_digest = 1;
        }
        /* unknown tag → skip (additive forward-compat) */
    }
    if (rc < 0 || !have_serial || !have_scheme || !have_hashalg || !have_digest)
        return -1;
    if (6 + (int) diglen > outcap)
        return -1;
    int o = 0;
    out[o++] = (uint8_t) (serial >> 24);
    out[o++] = (uint8_t) (serial >> 16);
    out[o++] = (uint8_t) (serial >> 8);
    out[o++] = (uint8_t) (serial & 0xFF);
    out[o++] = scheme;
    out[o++] = hashalg;
    if (diglen > 0) {
        memcpy(out + o, digest, diglen);
        o += diglen;
    }
    return o;
}

/* ── RFC 7477 CSYNC rdata encoder ─────────────────────────────────────────── */

int csync_encode_rdata(uint32_t serial, uint16_t flags, const char *types_csv, uint8_t *out,
                       int outsz) {
    if (outsz < 6)
        return -1;
    out[0] = (uint8_t) (serial >> 24);
    out[1] = (uint8_t) (serial >> 16);
    out[2] = (uint8_t) (serial >> 8);
    out[3] = (uint8_t) serial;
    out[4] = (uint8_t) (flags >> 8);
    out[5] = (uint8_t) flags;
    /* Type bitmap: NSEC window-block format, window 0 only (all CSYNC types < 256). */
    uint8_t bitmap[32] = {0};
    int max_bit = -1;
    char buf[256];
    safe_strcpy(buf, types_csv ? types_csv : "", sizeof(buf));
    char *sp = NULL;
    for (char *tn = strtok_r(buf, ",", &sp); tn; tn = strtok_r(NULL, ",", &sp)) {
        uint16_t t = str2type(tn);
        if (t == 0 || t >= 256)
            continue;
        bitmap[t / 8] |= (uint8_t) (0x80u >> (t % 8));
        if ((int) t > max_bit)
            max_bit = (int) t;
    }
    int blen = (max_bit >= 0) ? (max_bit / 8 + 1) : 0;
    if (outsz < 6 + (blen > 0 ? 2 + blen : 0))
        return -1;
    int pos = 6;
    if (blen > 0) {
        out[pos++] = 0; /* window block 0 */
        out[pos++] = (uint8_t) blen;
        memcpy(out + pos, bitmap, blen);
        pos += blen;
    }
    return pos;
}

/* RFC 4034 §6.1 canonical name ordering — compare label-by-label from the right
 * (TLD first), each label octet-wise on its lowercased form. */
int canon_name_cmp(const char *a, const char *b) {
    /* Split into labels (root "." → zero labels). */
    char na[256], nb[256];
    safe_strcpy(na, a, sizeof(na));
    safe_strcpy(nb, b, sizeof(nb));
    strlower(na);
    strlower(nb);
    const char *la[128];
    const char *lb[128];
    int ca = 0, cb = 0;
    char *sp = NULL, *t;
    for (t = strtok_r(na, ".", &sp); t && ca < 128; t = strtok_r(NULL, ".", &sp))
        la[ca++] = t;
    sp = NULL;
    for (t = strtok_r(nb, ".", &sp); t && cb < 128; t = strtok_r(NULL, ".", &sp))
        lb[cb++] = t;
    /* Walk from the least significant (rightmost) label toward the root. */
    int ia = ca - 1, ib = cb - 1;
    while (ia >= 0 && ib >= 0) {
        const char *sa = la[ia];
        const char *sb = lb[ib];
        size_t lena = strlen(sa), lenb = strlen(sb);
        size_t min = lena < lenb ? lena : lenb;
        int c = memcmp(sa, sb, min);
        if (c)
            return c;
        if (lena != lenb)
            return lena < lenb ? -1 : 1;
        ia--;
        ib--;
    }
    /* Shared suffix equal: the name with fewer labels sorts first. */
    return (ca - cb);
}

/* ── DNS type name utilities ─────────────────────────────────────────────── */

const char *type2str(uint16_t t) {
    switch (t) {
        case DNS_TYPE_A:
            return "A";
        case DNS_TYPE_NS:
            return "NS";
        case DNS_TYPE_CNAME:
            return "CNAME";
        case DNS_TYPE_SOA:
            return "SOA";
        case DNS_TYPE_PTR:
            return "PTR";
        case DNS_TYPE_MX:
            return "MX";
        case DNS_TYPE_TXT:
            return "TXT";
        case DNS_TYPE_SIG:
            return "SIG";
        case DNS_TYPE_KEY:
            return "KEY";
        case DNS_TYPE_AAAA:
            return "AAAA";
        case DNS_TYPE_LOC:
            return "LOC";
        case DNS_TYPE_SRV:
            return "SRV";
        case DNS_TYPE_NAPTR:
            return "NAPTR";
        case DNS_TYPE_DNAME:
            return "DNAME";
        case DNS_TYPE_SSHFP:
            return "SSHFP";
        case DNS_TYPE_DS:
            return "DS";
        case DNS_TYPE_RRSIG:
            return "RRSIG";
        case DNS_TYPE_NSEC:
            return "NSEC";
        case DNS_TYPE_DNSKEY:
            return "DNSKEY";
        case DNS_TYPE_NSEC3:
            return "NSEC3";
        case DNS_TYPE_NSEC3PARAM:
            return "NSEC3PARAM";
        case DNS_TYPE_TLSA:
            return "TLSA";
        case DNS_TYPE_CDS:
            return "CDS";
        case DNS_TYPE_CDNSKEY:
            return "CDNSKEY";
        case DNS_TYPE_CSYNC:
            return "CSYNC";
        case DNS_TYPE_ZONEMD:
            return "ZONEMD";
        case DNS_TYPE_SVCB:
            return "SVCB";
        case DNS_TYPE_HTTPS:
            return "HTTPS";
        case DNS_TYPE_URI:
            return "URI";
        case DNS_TYPE_CAA:
            return "CAA";
        case DNS_TYPE_IXFR:
            return "IXFR";
        case DNS_TYPE_AXFR:
            return "AXFR";
        case DNS_TYPE_ANY:
            return "ANY";
        default: {
            static char buf[12];
            snprintf(buf, sizeof(buf), "TYPE%u", (unsigned) t);
            return buf;
        }
    }
}

uint16_t str2type(const char *s) {
    if (!strcasecmp(s, "A"))
        return DNS_TYPE_A;
    if (!strcasecmp(s, "NS"))
        return DNS_TYPE_NS;
    if (!strcasecmp(s, "CNAME"))
        return DNS_TYPE_CNAME;
    if (!strcasecmp(s, "SOA"))
        return DNS_TYPE_SOA;
    if (!strcasecmp(s, "PTR"))
        return DNS_TYPE_PTR;
    if (!strcasecmp(s, "MX"))
        return DNS_TYPE_MX;
    if (!strcasecmp(s, "TXT"))
        return DNS_TYPE_TXT;
    if (!strcasecmp(s, "SIG"))
        return DNS_TYPE_SIG;
    if (!strcasecmp(s, "KEY"))
        return DNS_TYPE_KEY;
    if (!strcasecmp(s, "AAAA"))
        return DNS_TYPE_AAAA;
    if (!strcasecmp(s, "LOC"))
        return DNS_TYPE_LOC;
    if (!strcasecmp(s, "SRV"))
        return DNS_TYPE_SRV;
    if (!strcasecmp(s, "NAPTR"))
        return DNS_TYPE_NAPTR;
    if (!strcasecmp(s, "DNAME"))
        return DNS_TYPE_DNAME;
    if (!strcasecmp(s, "SSHFP"))
        return DNS_TYPE_SSHFP;
    if (!strcasecmp(s, "DS"))
        return DNS_TYPE_DS;
    if (!strcasecmp(s, "RRSIG"))
        return DNS_TYPE_RRSIG;
    if (!strcasecmp(s, "NSEC"))
        return DNS_TYPE_NSEC;
    if (!strcasecmp(s, "DNSKEY"))
        return DNS_TYPE_DNSKEY;
    if (!strcasecmp(s, "NSEC3"))
        return DNS_TYPE_NSEC3;
    if (!strcasecmp(s, "NSEC3PARAM"))
        return DNS_TYPE_NSEC3PARAM;
    if (!strcasecmp(s, "TLSA"))
        return DNS_TYPE_TLSA;
    if (!strcasecmp(s, "CDS"))
        return DNS_TYPE_CDS;
    if (!strcasecmp(s, "CDNSKEY"))
        return DNS_TYPE_CDNSKEY;
    if (!strcasecmp(s, "CSYNC"))
        return DNS_TYPE_CSYNC;
    if (!strcasecmp(s, "ZONEMD"))
        return DNS_TYPE_ZONEMD;
    if (!strcasecmp(s, "SVCB"))
        return DNS_TYPE_SVCB;
    if (!strcasecmp(s, "HTTPS"))
        return DNS_TYPE_HTTPS;
    if (!strcasecmp(s, "URI"))
        return DNS_TYPE_URI;
    if (!strcasecmp(s, "CAA"))
        return DNS_TYPE_CAA;
    if (!strcasecmp(s, "IXFR"))
        return DNS_TYPE_IXFR;
    if (!strcasecmp(s, "AXFR"))
        return DNS_TYPE_AXFR;
    if (!strcasecmp(s, "ANY"))
        return DNS_TYPE_ANY;
    /* Numeric TYPE<n> notation (RFC 3597) */
    if (!strncasecmp(s, "TYPE", 4) && s[4] >= '0' && s[4] <= '9')
        return (uint16_t) atoi(s + 4);
    if (s[0] >= '0' && s[0] <= '9')
        return (uint16_t) atoi(s);
    return 0;
}

/* ── RFC 1982 serial-number arithmetic ───────────────────────────────────── */

int serial_lt(uint32_t a, uint32_t b) {
    return (a != b) && (((b - a) & 0x80000000u) == 0);
}

int serial_ge(uint32_t a, uint32_t b) {
    return !serial_lt(a, b);
}

/* ── EDNS(0) parsing ─────────────────────────────────────────────────────── */

/* Skip a wire-format name starting at pkt[off]; return new offset or -1. */
static int skip_name(const uint8_t *pkt, int plen, int off) {
    int steps = 0;
    while (steps++ < 128) {
        if (off >= plen)
            return -1;
        uint8_t c = pkt[off];
        if ((c & 0xC0) == 0xC0) {
            off += 2;
            return (off <= plen) ? off : -1;
        }
        if (c == 0)
            return off + 1;
        off += c + 1;
    }
    return -1;
}

/* One Client Subnet option of a query (RFC 7871 §6, §7.1.2). */
static void parse_client_subnet(const uint8_t *d, int len, edns_info_t *ei) {
    int bad = ei->has_ecs || ei->ecs_bad || len < 4;
    if (!bad) {
        int family = (int) get16(d, 0);
        int source = d[2];
        int max = family == 1 ? 32 : family == 2 ? 128 : 0;
        int octets = (source + 7) / 8;
        /* a query's scope is 0; the address has just the prefix's octets and
         * nothing set beyond it */
        bad = (family != 1 && family != 2 && (family != 0 || source != 0)) || source > max ||
              d[3] != 0 || len - 4 != octets ||
              ((source % 8) != 0 && (d[4 + octets - 1] & (0xFF >> (source % 8))) != 0);
        if (!bad) {
            ei->has_ecs = 1;
            ei->ecs_family = (uint8_t) family;
            ei->ecs_source = (uint8_t) source;
            memcpy(ei->ecs_addr, d + 4, (size_t) octets);
        }
    }
    if (bad) {
        ei->ecs_bad = 1;
        ei->has_ecs = 0;
    }
}

void edns_parse(const uint8_t *pkt, int plen, edns_info_t *ei) {
    memset(ei, 0, sizeof(*ei));
    ei->max_udp = 512;
    if (plen < 12)
        return;
    int arcount = (int) get16(pkt, 10);
    if (arcount == 0)
        return;
    int off = 12;
    /* Skip question section */
    int qdcount = (int) get16(pkt, 4);
    for (int i = 0; i < qdcount; i++) {
        off = skip_name(pkt, plen, off);
        if (off < 0 || off + 4 > plen)
            return;
        off += 4; /* qtype + qclass */
    }
    /* Skip answer and authority sections */
    int ancount = (int) get16(pkt, 6);
    int nscount = (int) get16(pkt, 8);
    int skip_rrs = ancount + nscount;
    for (int i = 0; i < skip_rrs; i++) {
        off = skip_name(pkt, plen, off);
        if (off < 0 || off + 10 > plen)
            return;
        uint16_t rdlen = get16(pkt, off + 8);
        off += 10 + (int) rdlen;
    }
    /* Scan additional section for OPT */
    for (int i = 0; i < arcount; i++) {
        if (off >= plen)
            break;
        off = skip_name(pkt, plen, off);
        if (off < 0 || off + 10 > plen)
            break;
        uint16_t rtype = get16(pkt, off);
        if (rtype == DNS_TYPE_OPT) {
            ei->present = 1;
            ei->max_udp = get16(pkt, off + 2);
            /* OPT TTL field (RFC 6891 §6.1.3): ext-RCODE(off+4) | VERSION
             * (off+5) | flags(off+6, off+7). DO is the top bit of the 2-octet
             * flags field at off+6 — NOT off+4 (that is the extended RCODE). */
            ei->version = pkt[off + 5];
            ei->do_bit = (pkt[off + 6] & 0x80) ? 1 : 0;
            /* RFC 9824 §5.1: Compact Answers OK is the next flag bit (0x4000). */
            ei->co_bit = (pkt[off + 6] & 0x40) ? 1 : 0;
            uint16_t rdlen = get16(pkt, off + 8);
            int rp = off + 10;
            int rend = off + 10 + (int) rdlen;
            while (rp + 4 <= rend && rp + 4 <= plen) {
                uint16_t oc = get16(pkt, rp);
                uint16_t ol = get16(pkt, rp + 2);
                rp += 4;
                if (oc == EDNS_OPT_CLIENT_SUBNET) {
                    if (rp + (int) ol <= plen && rp + (int) ol <= rend)
                        parse_client_subnet(pkt + rp, ol, ei);
                    else
                        ei->ecs_bad = 1;
                } else if (oc == EDNS_OPT_NSID) {
                    ei->nsid_req = 1;
                } else if (oc == EDNS_OPT_COOKIE && ol >= DNS_COOKIE_CLIENT_LEN) {
                    if (rp + ol <= plen) {
                        memcpy(ei->client_cookie, pkt + rp, DNS_COOKIE_CLIENT_LEN);
                        ei->has_client_cookie = 1;
                        /* Server cookie: bytes after the 8-byte client cookie,
                         * length 8..DNS_COOKIE_SERVER_LEN (RFC 9018). */
                        if (ol > DNS_COOKIE_CLIENT_LEN &&
                            ol <= DNS_COOKIE_CLIENT_LEN + DNS_COOKIE_SERVER_LEN) {
                            int slen = ol - DNS_COOKIE_CLIENT_LEN;
                            memcpy(ei->server_cookie, pkt + rp + DNS_COOKIE_CLIENT_LEN, slen);
                            ei->server_cookie_len = slen;
                            ei->has_server_cookie = 1;
                        }
                    }
                } else if (oc == EDNS_OPT_KEEPALIVE) {
                    ei->keepalive_req = 1;
                } else if (oc == EDNS_OPT_PADDING) {
                    ei->has_padding = 1;
                    ei->padding_req = ol;
                } else if (oc == EDNS_OPT_ZONEVERSION && ol == 0) {
                    /* RFC 9660 §3: OPTION-LENGTH must be 0 in a query; a
                     * nonzero length here is malformed and ignored rather
                     * than honored. */
                    ei->zoneversion_req = 1;
                } else if (oc == EDNS_OPT_UPDATE_LEASE && (ol == 4 || ol == 8) &&
                           rp + (int) ol <= plen) {
                    ei->has_update_lease = 1;
                    ei->update_lease = get32(pkt, rp);
                    if (ol == 8) {
                        ei->has_update_key_lease = 1;
                        ei->update_key_lease = get32(pkt, rp + 4);
                    }
                }
                if (rp + (int) ol > plen)
                    break;
                rp += (int) ol;
            }
            break;
        }
        uint16_t rdlen = get16(pkt, off + 8);
        off += 10 + (int) rdlen;
    }
}

/* ── Client identity + PROXY v2 + loopback relay ────────────────────────── */
static const uint8_t k_proxy_v2_sig[PROXY_V2_SIG_LEN] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D,
                                                         0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A};

void client_from_sockaddr(client_addr_t *c, const struct sockaddr *sa) {
    memset(c, 0, sizeof(*c));
    if (!sa)
        return;
    if (sa->sa_family == AF_INET) {
        c->family = AF_INET;
        c->u.v4 = ((const struct sockaddr_in *) sa)->sin_addr;
    } else if (sa->sa_family == AF_INET6) {
        const struct in6_addr *a6 = &((const struct sockaddr_in6 *) sa)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(a6)) {
            c->family = AF_INET;
            memcpy(&c->u.v4, a6->s6_addr + 12, 4);
        } else {
            c->family = AF_INET6;
            c->u.v6 = *a6;
        }
    }
}

const char *client_ntop(const client_addr_t *c, char *buf, size_t n) {
    if (!c || (c->family != AF_INET && c->family != AF_INET6) ||
        !inet_ntop(c->family,
                   c->family == AF_INET ? (const void *) &c->u.v4 : (const void *) &c->u.v6, buf,
                   (socklen_t) n))
        safe_strcpy(buf, "?", n);
    return buf;
}

int client_is_loopback(const client_addr_t *c) {
    if (!c)
        return 0;
    if (c->family == AF_INET)
        return (ntohl(c->u.v4.s_addr) >> 24) == 127;
    if (c->family == AF_INET6)
        return IN6_IS_ADDR_LOOPBACK(&c->u.v6);
    return 0;
}

/* Parse one ACL entry — "a.b.c.d[/N]" (N 0-32) or an IPv6 address
 * "x::y[/N]" (N 0-128), surrounding spaces allowed — into family + network
 * octets + prefix length. Returns 1 on success, 0 if malformed: a malformed
 * entry matches nothing (fail closed; atoi used to turn "10.0.0.0/x" into
 * /0 = "everyone", CSA-AUTH-005). Modifies tok. */
int acl_entry_parse(char *tok, int *fam, uint8_t net[16], int *bits) {
    while (*tok == ' ' || *tok == '\t')
        tok++;
    size_t tl = strlen(tok);
    while (tl > 0 && (tok[tl - 1] == ' ' || tok[tl - 1] == '\t'))
        tok[--tl] = 0;
    int is6 = strchr(tok, ':') != NULL;
    int maxbits = is6 ? 128 : 32;
    *bits = maxbits;
    char *slash = strchr(tok, '/');
    if (slash) {
        const char *ps = slash + 1;
        int nd = 0;
        int v = 0;
        while (*ps >= '0' && *ps <= '9' && nd < 4) {
            v = v * 10 + (*ps - '0');
            ps++;
            nd++;
        }
        if (nd == 0 || *ps != 0 || v > maxbits)
            return 0;
        *bits = v;
        *slash = 0;
    }
    memset(net, 0, 16);
    if (inet_pton(is6 ? AF_INET6 : AF_INET, tok, net) != 1)
        return 0;
    *fam = is6 ? AF_INET6 : AF_INET;
    return 1;
}

/* Do the first `bits` bits of a and b agree? */
static int acl_prefix_match(const uint8_t *a, const uint8_t *b, int bits) {
    int full = bits / 8;
    if (full && memcmp(a, b, (size_t) full) != 0)
        return 0;
    int rem = bits % 8;
    if (rem) {
        uint8_t m = (uint8_t) (0xFF << (8 - rem));
        if ((a[full] & m) != (b[full] & m))
            return 0;
    }
    return 1;
}

/* Returns 1 if client `c` matches any entry in a comma-separated list of IPv4
 * and IPv6 addresses / prefixes ("10.0.0.0/8, 192.168.1.5, 2001:db8::/32").
 * An entry only matches its own family (v4-mapped clients were normalised to
 * v4). Shared by the AXFR ACL, the forwarder client ACL and the unsigned-
 * UPDATE allow-list. An empty list, an unknown client and a malformed entry
 * match nothing (fail closed). */
int acl_allows(const char *list, const client_addr_t *c) {
    if (!list || !list[0] || !c || (c->family != AF_INET && c->family != AF_INET6))
        return 0;
    const uint8_t *ca = c->family == AF_INET ? (const uint8_t *) &c->u.v4 : c->u.v6.s6_addr;
    char allow[1024];
    safe_strcpy(allow, list, sizeof(allow));
    char *sp = NULL;
    for (char *tok = strtok_r(allow, ",", &sp); tok; tok = strtok_r(NULL, ",", &sp)) {
        int fam = 0;
        uint8_t net[16];
        int bits = 0;
        if (!acl_entry_parse(tok, &fam, net, &bits) || fam != c->family)
            continue;
        if (acl_prefix_match(ca, net, bits))
            return 1;
    }
    return 0;
}

int proxy_v2_build(uint8_t *out, int cap, const struct sockaddr *src, int dgram) {
    if (!src || cap < 16)
        return -1;
    memcpy(out, k_proxy_v2_sig, PROXY_V2_SIG_LEN);
    out[12] = 0x21; /* version 2, command PROXY */
    if (src->sa_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *) src;
        if (cap < 16 + 12)
            return -1;
        out[13] = dgram ? 0x12 : 0x11;
        out[14] = 0;
        out[15] = 12;
        memcpy(out + 16, &s4->sin_addr, 4);
        uint32_t lo = htonl(INADDR_LOOPBACK);
        memcpy(out + 20, &lo, 4);
        memcpy(out + 24, &s4->sin_port, 2);
        memset(out + 26, 0, 2);
        return 16 + 12;
    }
    if (src->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *) src;
        if (cap < 16 + 36)
            return -1;
        out[13] = dgram ? 0x22 : 0x21;
        out[14] = 0;
        out[15] = 36;
        memcpy(out + 16, &s6->sin6_addr, 16);
        memcpy(out + 32, &in6addr_loopback, 16);
        memcpy(out + 48, &s6->sin6_port, 2);
        memset(out + 50, 0, 2);
        return 16 + 36;
    }
    return -1;
}

int proxy_v2_parse(const uint8_t *buf, int len, client_addr_t *src) {
    memset(src, 0, sizeof(*src));
    if (!buf || len < PROXY_V2_SIG_LEN || memcmp(buf, k_proxy_v2_sig, PROXY_V2_SIG_LEN) != 0)
        return 0;
    if (len < 16)
        return -1;
    uint8_t vc = buf[12];
    if ((vc >> 4) != 2)
        return -1; /* only version 2 */
    int alen = (buf[14] << 8) | buf[15];
    int total = 16 + alen;
    if (total > PROXY_V2_MAX_HDR || total > len)
        return -1;
    uint8_t cmd = vc & 0x0F;
    if (cmd == 0x0)
        return total; /* LOCAL: no client address — keep the real source */
    if (cmd != 0x1)
        return -1;
    uint8_t fam = buf[13] >> 4;
    if (fam == 0x1) { /* AF_INET */
        if (alen < 12)
            return -1;
        src->family = AF_INET;
        memcpy(&src->u.v4, buf + 16, 4);
    } else if (fam == 0x2) { /* AF_INET6 */
        if (alen < 36)
            return -1;
        struct sockaddr_in6 s6;
        memset(&s6, 0, sizeof(s6));
        s6.sin6_family = AF_INET6;
        memcpy(&s6.sin6_addr, buf + 16, 16);
        client_from_sockaddr(src, (const struct sockaddr *) &s6); /* normalise v4-mapped */
    }
    /* AF_UNSPEC / AF_UNIX: no usable address, header still consumed */
    return total; /* TLVs after the addresses are skipped */
}

/* ── Relayed identity ────────────────────────────────────────────────────── */
#define PROXY_ID_VERSION 1
#define PROXY_ID_TIME_LEN 8
#define PROXY_ID_MAC_LEN 32
#define PROXY_ID_VALUE_LEN (1 + PROXY_ID_TIME_LEN + PROXY_ID_HASH_LEN + PROXY_ID_MAC_LEN)

/* HMAC over a domain label, the client, the hash, the time and the query. */
static int identity_mac(const uint8_t *key, int keylen, const client_addr_t *client,
                        const uint8_t *token, const uint8_t *when, const uint8_t *q, int qlen,
                        uint8_t mac[PROXY_ID_MAC_LEN]) {
    static const char label[] = "simple-dns/policy-identity/1";
    size_t n = sizeof(label) + 1 + 16 + PROXY_ID_HASH_LEN + PROXY_ID_TIME_LEN + (size_t) qlen;
    uint8_t *msg = calloc(1, n);
    if (!msg)
        return -1;
    uint8_t *p = msg;
    memcpy(p, label, sizeof(label));
    p += sizeof(label);
    *p++ = client->family == AF_INET6 ? 6 : 4;
    if (client->family == AF_INET6)
        memcpy(p, &client->u.v6, 16);
    else
        memcpy(p, &client->u.v4, 4);
    p += 16;
    memcpy(p, token, PROXY_ID_HASH_LEN);
    p += PROXY_ID_HASH_LEN;
    memcpy(p, when, PROXY_ID_TIME_LEN);
    p += PROXY_ID_TIME_LEN;
    memcpy(p, q, (size_t) qlen);
    unsigned int ml = 0;
    int ok = HMAC(EVP_sha256(), key, keylen, msg, n, mac, &ml) && ml == PROXY_ID_MAC_LEN;
    free(msg);
    return ok ? 0 : -1;
}

int proxy_v2_build_identity(uint8_t *out, int cap, const struct sockaddr *src, int dgram,
                            const proxy_identity_t *id, const uint8_t *q, int qlen, uint64_t now) {
    int hl = proxy_v2_build(out, cap, src, dgram);
    if (hl < 0 || !id || !q || qlen < 0 || id->keylen < PROXY_ID_KEY_MIN ||
        id->keylen > PROXY_ID_KEY_MAX || hl + 3 + PROXY_ID_VALUE_LEN > cap)
        return -1;
    client_addr_t client; /* as the receiver will read it */
    if (proxy_v2_parse(out, hl, &client) != hl || !client.family)
        return -1;
    uint8_t *tlv = out + hl;
    tlv[0] = PROXY_V2_TLV_IDENTITY;
    tlv[1] = 0;
    tlv[2] = PROXY_ID_VALUE_LEN;
    uint8_t *v = tlv + 3;
    v[0] = PROXY_ID_VERSION;
    for (int i = 0; i < PROXY_ID_TIME_LEN; i++)
        v[1 + i] = (uint8_t) (now >> (56 - 8 * i));
    memcpy(v + 1 + PROXY_ID_TIME_LEN, id->token, PROXY_ID_HASH_LEN);
    if (identity_mac(id->key, id->keylen, &client, id->token, v + 1, q, qlen,
                     v + 1 + PROXY_ID_TIME_LEN + PROXY_ID_HASH_LEN) != 0)
        return -1;
    int total = hl + 3 + PROXY_ID_VALUE_LEN;
    out[14] = (uint8_t) ((total - 16) >> 8);
    out[15] = (uint8_t) ((total - 16) & 0xFF);
    return total;
}

int proxy_v2_identity(const uint8_t *hdr, int hl, const uint8_t *q, int qlen, const uint8_t *key,
                      int keylen, uint64_t now, uint8_t token[PROXY_ID_HASH_LEN]) {
    client_addr_t client;
    if (!q || qlen < 0 || !key || keylen < PROXY_ID_KEY_MIN || keylen > PROXY_ID_KEY_MAX ||
        proxy_v2_parse(hdr, hl, &client) != hl || hl < 16 || !client.family)
        return 0;
    int off = 16 + ((hdr[13] >> 4) == 2 ? 36 : 12);
    const uint8_t *v = NULL;
    while (off + 3 <= hl) {
        int len = (hdr[off + 1] << 8) | hdr[off + 2];
        if (len > hl - off - 3)
            return 0;
        if (hdr[off] == PROXY_V2_TLV_IDENTITY) {
            if (v || len != PROXY_ID_VALUE_LEN)
                return 0; /* two, or of another shape */
            v = hdr + off + 3;
        }
        off += 3 + len;
    }
    if (!v || v[0] != PROXY_ID_VERSION)
        return 0;
    uint64_t when = 0;
    for (int i = 0; i < PROXY_ID_TIME_LEN; i++)
        when = (when << 8) | v[1 + i];
    if ((when > now ? when - now : now - when) > PROXY_ID_MAX_AGE)
        return 0;
    const uint8_t *hash = v + 1 + PROXY_ID_TIME_LEN;
    uint8_t mac[PROXY_ID_MAC_LEN];
    if (identity_mac(key, keylen, &client, hash, v + 1, q, qlen, mac) != 0 ||
        CRYPTO_memcmp(mac, hash + PROXY_ID_HASH_LEN, PROXY_ID_MAC_LEN) != 0)
        return 0;
    memcpy(token, hash, PROXY_ID_HASH_LEN);
    return 1;
}

int proxy_v2_resolve_dgram(const uint8_t **pkt, int *len, const struct sockaddr *src,
                           client_addr_t *out, int unnamed_is_unknown) {
    client_from_sockaddr(out, src);
    if (!client_is_loopback(out))
        return 0;
    client_addr_t pc;
    int hl = proxy_v2_parse(*pkt, *len, &pc);
    if (hl < 0)
        return -1;
    if (hl > 0) {
        *pkt += hl;
        *len -= hl;
        if (pc.family || unnamed_is_unknown)
            *out = pc;
    }
    return 0;
}

int proxy_v2_resolve_stream_hdr(int fd, client_addr_t *client, int unnamed_is_unknown, uint8_t *ph,
                                int *hl) {
    *hl = 0;
    if (!client_is_loopback(client))
        return 0;
    /* Peek only the signature: the shortest DNS-over-TCP message (2 + 12) is
     * longer than it, so plain DNS never stalls here. */
    if (recv(fd, ph, PROXY_V2_SIG_LEN, MSG_PEEK | MSG_WAITALL) != PROXY_V2_SIG_LEN)
        return -1;
    client_addr_t pc;
    if (proxy_v2_parse(ph, PROXY_V2_SIG_LEN, &pc) == 0)
        return 0; /* no signature */
    if (recv(fd, ph, 16, MSG_WAITALL) != 16)
        return -1;
    int total = 16 + ((ph[14] << 8) | ph[15]);
    if (total > PROXY_V2_MAX_HDR ||
        (total > 16 && recv(fd, ph + 16, (size_t) (total - 16), MSG_WAITALL) != total - 16) ||
        proxy_v2_parse(ph, total, &pc) != total)
        return -1;
    if (pc.family || unnamed_is_unknown)
        *client = pc;
    *hl = total;
    return 0;
}

int proxy_v2_resolve_stream(int fd, client_addr_t *client, int unnamed_is_unknown) {
    uint8_t ph[PROXY_V2_MAX_HDR];
    int hl;
    return proxy_v2_resolve_stream_hdr(fd, client, unnamed_is_unknown, ph, &hl);
}

int dns_relay_loopback(int port, const struct sockaddr *client, const uint8_t *q, int qlen,
                       uint8_t *resp, int rmax) {
    return dns_relay_loopback_to(port, client, q, qlen, resp, rmax, DNS_RELAY_TIMEOUT_MS);
}

int dns_relay_loopback_to(int port, const struct sockaddr *client, const uint8_t *q, int qlen,
                          uint8_t *resp, int rmax, int timeout_ms) {
    return dns_relay_loopback_id(port, client, NULL, q, qlen, resp, rmax, timeout_ms);
}

/* The header for one leg of a relay: 0 for none, -1 if an identity was asked
 * for and cannot be vouched for. */
static int relay_header(uint8_t *hdr, int cap, const struct sockaddr *client, int dgram,
                        const proxy_identity_t *id, const uint8_t *q, int qlen) {
    if (id)
        return client ? proxy_v2_build_identity(hdr, cap, client, dgram, id, q, qlen,
                                                (uint64_t) time(NULL))
                      : -1;
    int hl = client ? proxy_v2_build(hdr, cap, client, dgram) : 0;
    return hl < 0 ? 0 : hl;
}

int dns_relay_loopback_id(int port, const struct sockaddr *client, const proxy_identity_t *id,
                          const uint8_t *q, int qlen, uint8_t *resp, int rmax, int timeout_ms) {
    if (qlen < 12 || qlen > 65535 || timeout_ms <= 0)
        return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t) port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    uint8_t hdr[192];
    int hl = relay_header(hdr, sizeof(hdr), client, 1, id, q, qlen);
    if (hl < 0)
        return -1;
    uint8_t *dg = malloc((size_t) (hl + qlen));
    if (!dg)
        return -1;
    memcpy(dg, hdr, (size_t) hl);
    memcpy(dg + hl, q, (size_t) qlen);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        free(dg);
        return -1;
    }
    struct timeval tv = {.tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    int rlen = -1;
    if (sendto(fd, dg, (size_t) (hl + qlen), 0, (struct sockaddr *) &sa, sizeof(sa)) == hl + qlen) {
        ssize_t n = recv(fd, resp, (size_t) rmax, 0);
        if (n >= 12)
            rlen = (int) n;
    }
    close(fd);
    free(dg);
    if (rlen < 12)
        return -1;
    if (!(resp[2] & 0x02))
        return rlen; /* no TC — done */
    /* Truncated: retry over TCP; the PROXY header (TCP family) goes first. */
    int tfd = socket(AF_INET, SOCK_STREAM, 0);
    if (tfd < 0)
        return rlen;
    setsockopt(tfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(tfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(tfd, (struct sockaddr *) &sa, sizeof(sa)) != 0) {
        close(tfd);
        return rlen;
    }
    int thl = relay_header(hdr, sizeof(hdr), client, 0, id, q, qlen);
    if (thl < 0) {
        close(tfd);
        return rlen;
    }
    uint8_t lp[2] = {(uint8_t) (qlen >> 8), (uint8_t) (qlen & 0xFF)};
    if ((thl > 0 && send(tfd, hdr, (size_t) thl, MSG_NOSIGNAL) != thl) ||
        send(tfd, lp, 2, MSG_NOSIGNAL) != 2 || send(tfd, q, (size_t) qlen, MSG_NOSIGNAL) != qlen) {
        close(tfd);
        return rlen;
    }
    uint8_t lr[2];
    int got = 0;
    while (got < 2) {
        ssize_t n = recv(tfd, lr + got, (size_t) (2 - got), 0);
        if (n <= 0) {
            close(tfd);
            return rlen;
        }
        got += (int) n;
    }
    int tlen = (lr[0] << 8) | lr[1];
    if (tlen < 12 || tlen > rmax) {
        close(tfd);
        return rlen;
    }
    got = 0;
    while (got < tlen) {
        ssize_t n = recv(tfd, resp + got, (size_t) (tlen - got), 0);
        if (n <= 0) {
            close(tfd);
            return rlen;
        }
        got += (int) n;
    }
    close(tfd);
    return tlen;
}

uint16_t dnskey_keytag(const uint8_t *rd, int rdlen) {
    uint32_t ac = 0;
    for (int i = 0; i < rdlen; i++)
        ac += (i & 1) ? rd[i] : (uint32_t) rd[i] << 8;
    ac += (ac >> 16) & 0xFFFF;
    return (uint16_t) (ac & 0xFFFF);
}

int type_bitmap_encode(const uint16_t *types, int ntypes, uint8_t *out, int outlen) {
    if (ntypes < 0 || ntypes > 64 || (ntypes > 0 && !types) || !out || outlen < 0)
        return -1;
    uint16_t t[64];
    int n = 0;
    for (int i = 0; i < ntypes; i++) { /* insertion sort + dedupe */
        uint16_t v = types[i];
        int j = n;
        int dup = 0;
        for (int k = 0; k < n; k++)
            if (t[k] == v)
                dup = 1;
        if (dup)
            continue;
        while (j > 0 && t[j - 1] > v) {
            t[j] = t[j - 1];
            j--;
        }
        t[j] = v;
        n++;
    }
    int pos = 0;
    int i = 0;
    while (i < n) {
        int window = t[i] >> 8;
        uint8_t bits[32];
        memset(bits, 0, sizeof(bits));
        int maxoct = 0;
        while (i < n && (t[i] >> 8) == window) {
            int lo = t[i] & 0xFF;
            bits[lo / 8] |= (uint8_t) (0x80 >> (lo % 8));
            if (lo / 8 > maxoct)
                maxoct = lo / 8;
            i++;
        }
        int blen = maxoct + 1;
        if (pos + 2 + blen > outlen)
            return -1;
        out[pos++] = (uint8_t) window;
        out[pos++] = (uint8_t) blen;
        memcpy(out + pos, bits, (size_t) blen);
        pos += blen;
    }
    return pos;
}

/* ── EDNS(0) response building ───────────────────────────────────────────── */

int edns_append_opt(uint8_t *buf, int off, int blen, int is_tcp, int do_bit, uint16_t rcode_ext,
                    const edns_info_t *req_ei, const char *nsid, const uint8_t *scookie,
                    int ede_code, const char *ede_text, int zv_labels, uint32_t zv_serial,
                    const char *report_agent, int has_ul, uint32_t ul_lease, int has_ul_key_lease,
                    uint32_t ul_key_lease) {
    if (off + 11 > blen)
        return off;
    buf[off++] = 0; /* root name */
    buf[off++] = 0;
    buf[off++] = 41; /* OPT type */
    /* class = max UDP payload */
    uint16_t maxudp = is_tcp ? 65535 : EDNS_MAX_UDP;
    buf[off++] = maxudp >> 8;
    buf[off++] = maxudp & 0xFF;
    /* TTL = ext-RCODE | version=0 | DO | Z */
    buf[off++] = rcode_ext & 0xFF;
    buf[off++] = 0;
    buf[off++] = do_bit ? 0x80 : 0x00;
    buf[off++] = 0;
    /* RDATA: options */
    int rdata_off = off + 2;
    int rdata_len = 0;
    if (off + 2 > blen)
        return off;
    /* NSID option */
    if (nsid && nsid[0]) {
        int nsid_len = (int) strlen(nsid);
        if (rdata_off + 4 + nsid_len < blen) {
            put16(buf, rdata_off, EDNS_OPT_NSID);
            put16(buf, rdata_off + 2, (uint16_t) nsid_len);
            memcpy(buf + rdata_off + 4, nsid, nsid_len);
            rdata_off += 4 + nsid_len;
            rdata_len += 4 + nsid_len;
        }
    }
    /* Cookie option: emit client cookie + pre-computed server cookie */
    if (req_ei && req_ei->has_client_cookie && scookie) {
        int total = 4 + DNS_COOKIE_CLIENT_LEN + DNS_COOKIE_SERVER_LEN;
        if (rdata_off + total < blen) {
            put16(buf, rdata_off, EDNS_OPT_COOKIE);
            put16(buf, rdata_off + 2, DNS_COOKIE_CLIENT_LEN + DNS_COOKIE_SERVER_LEN);
            memcpy(buf + rdata_off + 4, req_ei->client_cookie, DNS_COOKIE_CLIENT_LEN);
            memcpy(buf + rdata_off + 4 + DNS_COOKIE_CLIENT_LEN, scookie, DNS_COOKIE_SERVER_LEN);
            rdata_off += total;
            rdata_len += total;
        }
    }
    /* Client Subnet (RFC 7871 §7.2.1): the query's family, prefix and address,
     * with the scope the answer holds for */
    if (req_ei && req_ei->has_ecs && req_ei->ecs_echo) {
        int octets = (req_ei->ecs_source + 7) / 8;
        if (octets <= 16 && rdata_off + 8 + octets < blen) {
            put16(buf, rdata_off, EDNS_OPT_CLIENT_SUBNET);
            put16(buf, rdata_off + 2, (uint16_t) (4 + octets));
            put16(buf, rdata_off + 4, req_ei->ecs_family);
            buf[rdata_off + 6] = req_ei->ecs_source;
            buf[rdata_off + 7] = req_ei->ecs_scope;
            memcpy(buf + rdata_off + 8, req_ei->ecs_addr, (size_t) octets);
            rdata_off += 8 + octets;
            rdata_len += 8 + octets;
        }
    }
    /* TCP keepalive: suggest 30s (300 units of 100ms, RFC 7828) */
    if (is_tcp && req_ei && req_ei->keepalive_req) {
        if (rdata_off + 6 < blen) {
            put16(buf, rdata_off, EDNS_OPT_KEEPALIVE);
            put16(buf, rdata_off + 2, 2);
            put16(buf, rdata_off + 4, 300);
            rdata_off += 6;
            rdata_len += 6;
        }
    }
    /* EDE option (RFC 8914) */
    if (ede_code >= 0) {
        int tlen = ede_text ? (int) strlen(ede_text) : 0;
        if (rdata_off + 4 + 2 + tlen < blen) {
            put16(buf, rdata_off, EDNS_OPT_EDE);
            put16(buf, rdata_off + 2, (uint16_t) (2 + tlen));
            put16(buf, rdata_off + 4, (uint16_t) ede_code);
            if (tlen)
                memcpy(buf + rdata_off + 6, ede_text, tlen);
            rdata_off += 4 + 2 + tlen;
            rdata_len += 4 + 2 + tlen;
        }
    }
    /* ZONEVERSION (RFC 9660): echo the SOA serial of the zone that answered.
     * Only when the client asked (req_ei->zoneversion_req) AND the caller
     * knows which zone answered (zv_labels >= 0) — a server must not guess an
     * authority it doesn't have (e.g. REFUSED / no zone match). */
    if (req_ei && req_ei->zoneversion_req && zv_labels >= 0 && zv_labels <= 255) {
        if (rdata_off + 4 + 6 < blen) {
            put16(buf, rdata_off, EDNS_OPT_ZONEVERSION);
            put16(buf, rdata_off + 2, 6); /* LABELCOUNT(1) + TYPE(1) + VERSION(4) */
            buf[rdata_off + 4] = (uint8_t) zv_labels;
            buf[rdata_off + 5] = EDNS_ZV_TYPE_SOA_SERIAL;
            put32(buf, rdata_off + 6, zv_serial);
            rdata_off += 4 + 6;
            rdata_len += 4 + 6;
        }
    }
    /* Report-Channel (RFC 9567 §4): tell the client where to send DNS Error
     * Reports for names under this server's authority. Unconditional (not
     * gated on ede_code) — the resolver may not discover the error itself
     * until well after this response, from its own cache. AGENT-DOMAIN is
     * uncompressed wire format (RFC 9567 §4), not a compression pointer. */
    if (report_agent && report_agent[0]) {
        uint8_t agent_wire[256];
        int al = name_to_wire(report_agent, agent_wire, (int) sizeof(agent_wire));
        if (al > 0 && rdata_off + 4 + al < blen) {
            put16(buf, rdata_off, EDNS_OPT_REPORT_CHANNEL);
            put16(buf, rdata_off + 2, (uint16_t) al);
            memcpy(buf + rdata_off + 4, agent_wire, (size_t) al);
            rdata_off += 4 + al;
            rdata_len += 4 + al;
        }
    }
    /* RFC 9664 §1 Update Lease option — SRP registration response. Wire
     * variant (4 vs 8 bytes) mirrors what was granted: has_ul_key_lease
     * selects LEASE+KEY-LEASE, otherwise LEASE only. */
    if (has_ul) {
        int ul_len = has_ul_key_lease ? 8 : 4;
        if (rdata_off + 4 + ul_len < blen) {
            put16(buf, rdata_off, EDNS_OPT_UPDATE_LEASE);
            put16(buf, rdata_off + 2, (uint16_t) ul_len);
            put32(buf, rdata_off + 4, ul_lease);
            if (has_ul_key_lease)
                put32(buf, rdata_off + 8, ul_key_lease);
            rdata_off += 4 + ul_len;
            rdata_len += 4 + ul_len;
        }
    }
    /* Padding (RFC 7830 / RFC 8467):
     *   - Encrypted transports (is_tcp): always pad to RFC 8467 §4 block size (468).
     *   - If client requested padding: use 128-byte blocks instead. */
    if (is_tcp) {
        int block = (req_ei && req_ei->has_padding) ? 128 : 468;
        int cur = off + 2 + rdata_len + 4;
        int pad = block - (cur % block);
        if (pad == block)
            pad = 0;
        if (pad > 0 && rdata_off + 4 + pad < blen) {
            put16(buf, rdata_off, EDNS_OPT_PADDING);
            put16(buf, rdata_off + 2, (uint16_t) pad);
            memset(buf + rdata_off + 4, 0, pad);
            rdata_off += 4 + pad;
            rdata_len += 4 + pad;
        }
    }
    put16(buf, off, (uint16_t) rdata_len);
    off = rdata_off;
    /* Increment arcount (offset 10 in DNS header) */
    put16(buf, 10, (uint16_t) (get16(buf, 10) + 1));
    return off;
}

/* ── RFC 4034 §6 canonical-form helpers ──────────────────────────────────── */

int canon_rdata(const uint8_t *pkt, int plen, int rdoff, int rdlen, uint16_t rtype, uint8_t *out,
                int outsz) {
    if (rdoff < 0 || rdlen < 0 || rdoff + rdlen > plen)
        return -1;
    char nm[256];
    switch (rtype) {
        case DNS_TYPE_NS:
        case DNS_TYPE_CNAME:
        case DNS_TYPE_PTR:
        case DNS_TYPE_DNAME: {
            if (name_from_wire(pkt, plen, rdoff, nm, sizeof(nm)) < 0)
                return -1;
            return name_to_wire(nm, out, outsz);
        }
        case DNS_TYPE_MX: {
            if (rdlen < 3 || outsz < 2)
                return -1;
            out[0] = pkt[rdoff];
            out[1] = pkt[rdoff + 1];
            if (name_from_wire(pkt, plen, rdoff + 2, nm, sizeof(nm)) < 0)
                return -1;
            int n = name_to_wire(nm, out + 2, outsz - 2);
            if (n < 0)
                return -1;
            return 2 + n;
        }
        case DNS_TYPE_SRV: {
            if (rdlen < 7 || outsz < 6)
                return -1;
            memcpy(out, pkt + rdoff, 6);
            if (name_from_wire(pkt, plen, rdoff + 6, nm, sizeof(nm)) < 0)
                return -1;
            int n = name_to_wire(nm, out + 6, outsz - 6);
            if (n < 0)
                return -1;
            return 6 + n;
        }
        case DNS_TYPE_NAPTR: {
            int q = 4; /* order, preference; then three character-strings */
            for (int i = 0; i < 3; i++) {
                if (q >= rdlen || q + 1 + pkt[rdoff + q] > rdlen)
                    return -1;
                q += 1 + pkt[rdoff + q];
            }
            if (q >= rdlen || q > outsz)
                return -1;
            memcpy(out, pkt + rdoff, (size_t) q);
            if (name_from_wire(pkt, plen, rdoff + q, nm, sizeof(nm)) < 0)
                return -1;
            int n = name_to_wire(nm, out + q, outsz - q);
            if (n < 0)
                return -1;
            return q + n;
        }
        case DNS_TYPE_SOA: {
            int a = name_from_wire(pkt, plen, rdoff, nm, sizeof(nm));
            if (a < 0)
                return -1;
            int pos = name_to_wire(nm, out, outsz);
            if (pos < 0)
                return -1;
            int b = name_from_wire(pkt, plen, a, nm, sizeof(nm));
            if (b < 0)
                return -1;
            int n = name_to_wire(nm, out + pos, outsz - pos);
            if (n < 0)
                return -1;
            pos += n;
            if (b + 20 > plen || pos + 20 > outsz)
                return -1;
            memcpy(out + pos, pkt + b, 20); /* serial..minimum: 5×u32 */
            return pos + 20;
        }
        default:
            if (rdlen > outsz)
                return -1;
            memcpy(out, pkt + rdoff, rdlen);
            return rdlen;
    }
}

/* RFC 4034 6.3: the order of the rdata alone. The records are of one RRset, so what is before it
 * (owner, type, class, TTL) is the same, but not the rdata length. */
int canon_rr_cmp(const canon_rr_t *a, const canon_rr_t *b) {
    int off = 0;
    while (off < a->len && a->buf[off])
        off += a->buf[off] + 1;
    off += 1 + 10;
    if (off > a->len || off > b->len)
        return a->len - b->len;
    int min = (a->len < b->len ? a->len : b->len) - off;
    int c = memcmp(a->buf + off, b->buf + off, (size_t) min);
    if (c)
        return c;
    return a->len - b->len;
}

/* ── TLS server helpers (DNS-over-TLS, RFC 7858) ─────────────────────────── */

SSL_CTX *tls_server_ctx_from_pem(const char *cert_pem, const char *key_pem, const char *ca_pem,
                                 int verify_client) {
    if (!cert_pem || !cert_pem[0] || !key_pem || !key_pem[0])
        return NULL;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx)
        return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    BIO *bc = BIO_new_mem_buf(cert_pem, -1);
    X509 *cert = PEM_read_bio_X509_AUX(bc, NULL, NULL, NULL);
    if (!cert) {
        BIO_free(bc);
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_use_certificate(ctx, cert);
    X509_free(cert);
    X509 *ca;
    while ((ca = PEM_read_bio_X509(bc, NULL, NULL, NULL)) != NULL)
        SSL_CTX_add_extra_chain_cert(ctx, ca);
    BIO_free(bc);
    BIO *bk = BIO_new_mem_buf(key_pem, -1);
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bk, NULL, NULL, NULL);
    BIO_free(bk);
    if (!pkey) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_use_PrivateKey(ctx, pkey);
    EVP_PKEY_free(pkey);
    if (!SSL_CTX_check_private_key(ctx)) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (verify_client && ca_pem && ca_pem[0]) {
        X509_STORE *store = SSL_CTX_get_cert_store(ctx);
        BIO *bca = BIO_new_mem_buf(ca_pem, -1);
        X509 *cax;
        while ((cax = PEM_read_bio_X509(bca, NULL, NULL, NULL)) != NULL) {
            X509_STORE_add_cert(store, cax);
            X509_free(cax);
        }
        BIO_free(bca);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    }
    return ctx;
}

int dot_alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                       const unsigned char *in, unsigned int inlen, void *arg) {
    (void) ssl;
    (void) arg;
    static const unsigned char dot_proto[] = {3, 'd', 'o', 't'};
    if (SSL_select_next_proto((unsigned char **) out, outlen, dot_proto, sizeof(dot_proto), in,
                              inlen) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_NOACK;
    return SSL_TLSEXT_ERR_OK;
}

/* ── Generic DNSSEC-algorithm signature verification ─────────────────────── */

int verify_ecdsa_p256(const uint8_t *sig_raw, const uint8_t *data, int dlen,
                      const uint8_t pubkey_xy[64]) {
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[3];
    /* Convert 64-byte raw to DER ECDSA signature */
    ECDSA_SIG *sig = ECDSA_SIG_new();
    if (!sig)
        return 0;
    BIGNUM *r = BN_bin2bn(sig_raw, 32, NULL);
    BIGNUM *s = BN_bin2bn(sig_raw + 32, 32, NULL);
    ECDSA_SIG_set0(sig, r, s);
    int derlen = i2d_ECDSA_SIG(sig, NULL);
    uint8_t *der = malloc(derlen);
    if (!der) {
        ECDSA_SIG_free(sig);
        return 0;
    }
    uint8_t *p = der;
    i2d_ECDSA_SIG(sig, &p);
    ECDSA_SIG_free(sig);
    /* Build EVP_PKEY from raw X||Y */
    uint8_t pub[65];
    pub[0] = 0x04;
    memcpy(pub + 1, pubkey_xy, 64);
    params[0] = OSSL_PARAM_construct_utf8_string("group", "P-256", 0);
    params[1] = OSSL_PARAM_construct_octet_string("pub", pub, 65);
    params[2] = OSSL_PARAM_construct_end();
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    int ok = 0;
    if (kctx && EVP_PKEY_fromdata_init(kctx) > 0 &&
        EVP_PKEY_fromdata(kctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) > 0 && pkey) {
        EVP_MD_CTX *mctx = EVP_MD_CTX_new();
        if (EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pkey) > 0 &&
            EVP_DigestVerifyUpdate(mctx, data, dlen) > 0 &&
            EVP_DigestVerifyFinal(mctx, der, derlen) == 1)
            ok = 1;
        EVP_MD_CTX_free(mctx);
    }
    if (kctx)
        EVP_PKEY_CTX_free(kctx);
    if (pkey)
        EVP_PKEY_free(pkey);
    free(der);
    return ok;
}

int verify_ed25519(const uint8_t *sig_raw, const uint8_t *data, int dlen,
                   const uint8_t pubkey[32]) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pubkey, 32);
    if (!pkey)
        return 0;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = (EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) > 0 &&
              EVP_DigestVerify(mctx, sig_raw, 64, data, dlen) == 1);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return ok;
}

int cert_current_split(const char *blob, char *cert_out, size_t cert_sz, char *key_out,
                       size_t key_sz) {
    static const char *kbegin_pat[] = {"-----BEGIN PRIVATE KEY-----",
                                       "-----BEGIN EC PRIVATE KEY-----",
                                       "-----BEGIN RSA PRIVATE KEY-----", NULL};
    const char *kb = NULL;
    for (int ki = 0; kbegin_pat[ki]; ki++) {
        kb = strstr(blob, kbegin_pat[ki]);
        if (kb)
            break;
    }
    if (!kb)
        return -1;
    const char *ke = strstr(kb, "-----END ");
    if (!ke)
        return -1;
    ke = strchr(ke, '\n');
    if (!ke)
        ke = kb + strlen(kb);
    else
        ke++;
    size_t klen = (size_t) (ke - kb);
    if (klen + 1 > key_sz)
        return -1;
    memcpy(key_out, kb, klen);
    key_out[klen] = 0;
    size_t pre = (size_t) (kb - blob), post = strlen(ke);
    if (pre + post + 1 > cert_sz)
        return -1;
    memcpy(cert_out, blob, pre);
    memcpy(cert_out + pre, ke, post);
    cert_out[pre + post] = 0;
    if (!strstr(cert_out, "-----BEGIN CERTIFICATE-----"))
        return -1;
    return 0;
}

/* ── Valkey RESP client + keyspace-notification watcher ──────────────────────
 * Canonical body ported verbatim (behavior-for-behavior) from certd.c's copy,
 * the simplest of the pre-existing per-daemon versions, then extended with
 * vkc_send_cmd/vkc_connect_to/vkc_ensure_to (present in apid/mdnsd/doqd's and
 * dns_server.c's copies respectively) so this one version covers every
 * existing use. See dns_wire.h for why the vkc_ prefix. */

static int vkc_await(vkc_conn_t *c);

int vkc_fill(vkc_conn_t *c) {
    if (c->rpos > 0 && c->rlen > c->rpos) {
        memmove(c->rbuf, c->rbuf + c->rpos, c->rlen - c->rpos);
        c->rlen -= c->rpos;
        c->rpos = 0;
    } else if (c->rpos >= c->rlen) {
        c->rlen = c->rpos = 0;
    }
    int room = VKC_BUF - c->rlen - 1;
    if (room <= 0)
        return -1;
    if (c->watch && !(c->ssl && SSL_pending(c->ssl) > 0) && vkc_await(c) < 0)
        return -1;
    int n = c->ssl ? SSL_read(c->ssl, c->rbuf + c->rlen, room)
                   : (int) recv(c->fd, c->rbuf + c->rlen, room, 0);
    if (n <= 0) {
        if (c->ssl)
            ERR_clear_error(); /* or the next SSL call of this thread would report it */
        return -1;
    }
    c->rlen += n;
    c->rbuf[c->rlen] = 0;
    return n;
}

int vkc_readline(vkc_conn_t *c, char *out, int olen) {
    for (;;) {
        char *p = (char *) memchr(c->rbuf + c->rpos, '\n', c->rlen - c->rpos);
        if (p) {
            int len = (int) (p - (c->rbuf + c->rpos));
            if (len > 0 && *(p - 1) == '\r')
                len--;
            if (len >= olen)
                len = olen - 1;
            memcpy(out, c->rbuf + c->rpos, len);
            out[len] = 0;
            c->rpos = (int) (p - c->rbuf) + 1;
            return len;
        }
        if (vkc_fill(c) < 0)
            return -1;
    }
}

int vkc_readbytes(vkc_conn_t *c, char *out, int n) {
    int got = 0;
    while (got < n) {
        int have = c->rlen - c->rpos;
        if (have <= 0) {
            if (vkc_fill(c) < 0)
                return -1;
            continue;
        }
        int take = (n - got < have) ? (n - got) : have;
        memcpy(out + got, c->rbuf + c->rpos, take);
        c->rpos += take;
        got += take;
    }
    while (c->rlen - c->rpos < 2) {
        if (vkc_fill(c) < 0)
            return -1;
    }
    c->rpos += 2;
    out[n] = 0;
    return n;
}

static void refused_write(vkc_conn_t *c, const char *err);

int vkc_parse(vkc_conn_t *c, vkc_reply_t *r) {
    char line[512];
    if (vkc_readline(c, line, sizeof(line)) < 0)
        return -1;
    /* Reset the scalar fields only: zeroing the whole reply cost a 64 KB
     * memset per command (PERF-002). Every branch below sets str's terminator
     * whenever it sets str. */
    r->type = 0;
    r->integer = 0;
    r->count = 0;
    r->str[0] = 0;
    switch (line[0]) {
        case '+':
            r->type = 0;
            safe_strcpy(r->str, line + 1, sizeof(r->str));
            return 0;
        case '-':
            r->type = 1;
            safe_strcpy(r->str, line + 1, sizeof(r->str));
            refused_write(c, r->str);
            return 0;
        case ':':
            r->type = 3;
            r->integer = atol(line + 1);
            return 0;
        case '$': {
            int bl = atoi(line + 1);
            if (bl < 0) {
                r->type = 4;
                return 0;
            }
            r->type = 2;
            int take = bl < (int) sizeof(r->str) - 1 ? bl : (int) sizeof(r->str) - 1;
            if (vkc_readbytes(c, r->str, take) < 0)
                return -1;
            int excess = bl - take;
            while (excess > 0) {
                char drain[257];
                int d = excess > (int) (sizeof(drain) - 1) ? (int) (sizeof(drain) - 1) : excess;
                if (vkc_readbytes(c, drain, d) < 0)
                    return -1;
                excess -= d;
            }
            r->str[take] = 0;
            return 0;
        }
        case '*':
            r->type = 5;
            r->count = atoi(line + 1);
            return 0;
        default:
            return -1;
    }
}

int vkc_send(vkc_conn_t *c, const char *cmd, int len) {
    int sent = 0;
    while (sent < len) {
        int n = c->ssl ? SSL_write(c->ssl, cmd + sent, len - sent)
                       : (int) send(c->fd, cmd + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            if (c->ssl)
                ERR_clear_error();
            return -1;
        }
        sent += n;
    }
    return 0;
}

/* Encode one RESP array command. Uses `stackbuf` when it fits, else a heap
 * buffer (returned; caller frees it when != stackbuf). NULL on failure. */
static char *vkc_encode(int argc, va_list ap, char *stackbuf, size_t stackcap, int *len) {
    va_list cp;
    va_copy(cp, ap);
    size_t need = 32;
    for (int i = 0; i < argc; i++) {
        const char *a = va_arg(cp, const char *);
        need += strlen(a) + 32;
    }
    va_end(cp);
    if (need > (size_t) 64 * 1024 * 1024) {
        return NULL;
    }
    char *buf = need <= stackcap ? stackbuf : malloc(need);
    if (!buf)
        return NULL;
    size_t pos = (size_t) snprintf(buf, need, "*%d\r\n", argc);
    for (int i = 0; i < argc; i++) {
        const char *a = va_arg(ap, const char *);
        size_t al = strlen(a);
        int n = snprintf(buf + pos, need - pos, "$%zu\r\n", al);
        if (n < 0 || pos + (size_t) n + al + 2 >= need) {
            if (buf != stackbuf)
                free(buf);
            return NULL;
        }
        pos += (size_t) n;
        memcpy(buf + pos, a, al);
        pos += al;
        buf[pos++] = '\r';
        buf[pos++] = '\n';
    }
    *len = (int) pos;
    return buf;
}

int vkc_cmd_v(vkc_conn_t *c, vkc_reply_t *r, int argc, va_list ap) {
    char sbuf[8192];
    int len = 0;
    char *buf = vkc_encode(argc, ap, sbuf, sizeof(sbuf), &len);
    if (!buf)
        return -1;
    int rc = vkc_send(c, buf, len);
    if (buf != sbuf)
        free(buf);
    if (rc < 0)
        return -1;
    return vkc_parse(c, r);
}

int vkc_cmd(vkc_conn_t *c, vkc_reply_t *r, int argc, ...) {
    va_list ap;
    va_start(ap, argc);
    int rc = vkc_cmd_v(c, r, argc, ap);
    va_end(ap);
    return rc;
}

int vkc_send_cmd(vkc_conn_t *c, int argc, ...) {
    char sbuf[8192];
    int len = 0;
    va_list ap;
    va_start(ap, argc);
    char *buf = vkc_encode(argc, ap, sbuf, sizeof(sbuf), &len);
    va_end(ap);
    if (!buf)
        return -1;
    int rc = vkc_send(c, buf, len);
    if (buf != sbuf)
        free(buf);
    return rc;
}

void vkc_txn_begin(vkc_txn_t *t, vkc_conn_t *c) {
    memset(t, 0, sizeof(*t));
    t->c = c;
    vkc_reply_t r;
    int rc = vkc_cmd(c, &r, 1, "MULTI");
    if (rc < 0) {
        vkc_drop(c);
        t->err = 1;
    } else if (r.type != 0) {
        t->err = 1;
    }
}

void vkc_txn_queue(vkc_txn_t *t, int argc, ...) {
    if (t->err)
        return;
    va_list ap;
    va_start(ap, argc);
    vkc_reply_t r;
    int rc = vkc_cmd_v(t->c, &r, argc, ap);
    va_end(ap);
    if (rc < 0) {
        vkc_drop(t->c);
        t->err = 1;
    } else if (r.type != 0) { /* expect +QUEUED */
        t->err = 1;
    } else {
        t->n++;
    }
}

int vkc_txn_commit(vkc_txn_t *t, vkc_reply_t *out) {
    if (t->err) {
        if (t->c->fd >= 0) {
            vkc_reply_t d;
            vkc_cmd(t->c, &d, 1, "DISCARD");
        }
        return -1;
    }
    vkc_reply_t r;
    if (vkc_cmd(t->c, &r, 1, "EXEC") < 0) {
        vkc_drop(t->c);
        return -1;
    }
    if (r.type != 5 || r.count != t->n)
        return -1; /* nil (aborted by the server) or reply-count mismatch */
    for (int i = 0; i < t->n; i++) {
        if (vkc_parse(t->c, &out[i]) < 0) {
            vkc_drop(t->c);
            return -1;
        }
    }
    return t->n;
}

static void batch_add(vkc_batch_t *b, char op, const char *key, const char *val, uint32_t ttl) {
    if (b->err)
        return;
    if (b->n == b->cap) {
        int cap = b->cap ? b->cap * 2 : 16;
        vkc_op_t *ops = realloc(b->ops, (size_t) cap * sizeof(*ops));
        if (!ops) {
            b->err = 1;
            return;
        }
        b->ops = ops;
        b->cap = cap;
    }
    vkc_op_t *o = &b->ops[b->n];
    o->op = op;
    o->ttl = ttl;
    o->result = 0;
    o->key = strdup(key);
    o->val = val ? strdup(val) : NULL;
    b->n++; /* counted even if a strdup failed: vkc_batch_free frees the other */
    if (!o->key || (val && !o->val))
        b->err = 1;
}
void vkc_batch_set(vkc_batch_t *b, const char *key, const char *val, uint32_t ttl) {
    batch_add(b, 'S', key, val, ttl);
}
void vkc_batch_del(vkc_batch_t *b, const char *key) {
    batch_add(b, 'D', key, NULL, 0);
}
void vkc_batch_incr(vkc_batch_t *b, const char *key) {
    batch_add(b, 'I', key, NULL, 0);
}

int vkc_batch_get(const vkc_batch_t *b, const char *key, char *out, size_t olen) {
    for (int i = b->err ? -1 : b->n - 1; i >= 0; i--) {
        const vkc_op_t *o = &b->ops[i];
        if (o->op == 'I' || strcmp(o->key, key) != 0)
            continue;
        if (o->op == 'D')
            return 0;
        safe_strcpy(out, o->val, olen);
        return 1;
    }
    return -1;
}

/* One command into buf (always checked against cap, never past it). */
static size_t batch_cmd(char *buf, size_t pos, size_t cap, int argc, const char *const *argv) {
    int n = snprintf(buf + pos, cap - pos, "*%d\r\n", argc);
    for (int i = 0; n > 0 && i < argc; i++) {
        pos += (size_t) n;
        n = pos < cap ? snprintf(buf + pos, cap - pos, "$%zu\r\n%s\r\n", strlen(argv[i]), argv[i])
                      : -1;
    }
    return n > 0 && pos + (size_t) n < cap ? pos + (size_t) n : 0;
}

/* In one buffer: many small segments would wait for each other's ACK. */
static int batch_send(const vkc_batch_t *b, vkc_conn_t *c) {
    size_t cap = 128;
    for (int i = 0; i < b->n; i++)
        cap += strlen(b->ops[i].key) + (b->ops[i].val ? strlen(b->ops[i].val) : 0) + 128;
    char *buf = cap < INT_MAX ? malloc(cap) : NULL;
    if (!buf)
        return -1;
    size_t pos = batch_cmd(buf, 0, cap, 1, (const char *const[]) {"MULTI"});
    for (int i = 0; pos && i < b->n; i++) {
        const vkc_op_t *o = &b->ops[i];
        char ts[16];
        snprintf(ts, sizeof(ts), "%u", o->ttl);
        const char *argv[] = {o->op == 'S'   ? "SET"
                              : o->op == 'D' ? "DEL"
                                             : "INCR",
                              o->key, o->val ? o->val : "", "EX", ts};
        pos = batch_cmd(buf, pos, cap, o->op != 'S' ? 2 : o->ttl ? 5 : 3, argv);
    }
    if (pos)
        pos = batch_cmd(buf, pos, cap, 1, (const char *const[]) {"EXEC"});
    int rc = pos ? vkc_send(c, buf, (int) pos) : -1;
    free(buf);
    return rc;
}

int vkc_batch_commit(vkc_batch_t *b, vkc_conn_t *c, const char *host, int port, const char *pass) {
    if (b->err)
        return 0;
    if (b->n == 0)
        return 1;
    if (vkc_ensure_to(c, host, port, pass) < 0)
        return 0;
    vkc_reply_t *r = malloc(sizeof(*r)); /* 64 KB */
    if (!r)
        return 0;
    /* A command that is refused (read-only, no permission, no memory) is refused
     * when it is queued, and EXEC then runs none of them. */
    int ok = batch_send(b, c) == 0, all = 1;
    for (int i = 0; ok && i < b->n + 1; i++) /* +OK, then +QUEUED for each */
        ok = vkc_parse(c, r) == 0;
    ok = ok && vkc_parse(c, r) == 0;
    if (ok && (r->type != 5 || r->count != b->n)) {
        all = 0; /* EXECABORT: the connection is fine */
    } else {
        for (int i = 0; ok && i < b->n; i++) {
            ok = vkc_parse(c, r) == 0;
            if (r->type == 1)
                all = 0;
            b->ops[i].result = r->type == 3 ? r->integer : 0;
        }
    }
    free(r);
    if (!ok)
        vkc_drop(c);
    return ok && all;
}

void vkc_batch_free(vkc_batch_t *b) {
    for (int i = 0; i < b->n; i++) {
        free(b->ops[i].key);
        free(b->ops[i].val);
    }
    free(b->ops);
    memset(b, 0, sizeof(*b));
}

int vkc_store_check(char want[VKC_STORE_IDLEN], vkc_conn_t *c, const char *host, int port,
                    const char *pass) {
    vkc_reply_t r;
    if (vkc_call_to(c, host, port, pass, 1, &r, 2, "GET", VKC_STORE_KEY) < 0 ||
        (r.type != 2 && r.type != 4))
        return -1;
    if (r.type == 4)
        return want[0] ? 0 : 1;
    if (!want[0])
        safe_strcpy(want, r.str, VKC_STORE_IDLEN);
    return strcmp(want, r.str) == 0;
}

/* Bounded copy identical in effect to safe_strcpy, written out longhand here
 * (rather than calling safe_strcpy) because a same-translation-unit call with
 * a small fixed dst against vkc_reply_t's large str[VKC_BUF] triggers a GCC
 * -Wstringop-truncation false positive once safe_strcpy is inlined; a
 * strlen-bounded memcpy does not. */
static void vkc_bounded_copy(char *dst, size_t dstsz, const char *src) {
    size_t len = strlen(src);
    if (len >= dstsz)
        len = dstsz - 1;
    memcpy(dst, src, len);
    dst[len] = 0;
}

int vkc_scan_keys(vkc_conn_t *c, const char *pattern, char out[][256], int maxkeys) {
    int n = 0;
    char cursor[32] = "0";
    for (;;) {
        vkc_reply_t r;
        if (vkc_cmd(c, &r, 6, "SCAN", cursor, "MATCH", pattern, "COUNT", "500") < 0 ||
            r.type != 5 || r.count != 2) {
            vkc_drop(c);
            return -1;
        }
        vkc_reply_t cr;
        if (vkc_parse(c, &cr) < 0 || cr.type != 2) {
            vkc_drop(c);
            return -1;
        }
        vkc_bounded_copy(cursor, sizeof(cursor), cr.str);
        vkc_reply_t kr_arr;
        if (vkc_parse(c, &kr_arr) < 0 || kr_arr.type != 5) {
            vkc_drop(c);
            return -1;
        }
        for (int i = 0; i < kr_arr.count; i++) {
            vkc_reply_t kr;
            if (vkc_parse(c, &kr) < 0) {
                vkc_drop(c);
                return -1;
            }
            if (kr.type == 2 && n < maxkeys) {
                vkc_bounded_copy(out[n], 256, kr.str);
                n++;
            }
        }
        if (strcmp(cursor, "0") == 0)
            break;
    }
    return n;
}

static long long vkc_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

#define VKC_CONNECT_TIMEOUT_MS 1000
#define VKC_RECONNECT_BACKOFF_MS 1000

char vkc_client_name[1024] = VKC_CLIENT_NAME;

/* ── Sentinel (ADR-007 Add 5) ─────────────────────────────────────────────── */
#define SENTINELS_MAX 9
#define SENTINEL_TIMEOUT_MS 300

typedef struct {
    char host[256];
    int port;
} vkc_hostport_t;

vkc_log_fn vkc_log = NULL;

static struct {
    pthread_once_t once;
    pthread_mutex_t mu; /* order, last, silent */
    int on, n;          /* on with n == 0: set, but not usable */
    vkc_hostport_t at[SENTINELS_MAX];
    char name[128], pass[256];
    int order[SENTINELS_MAX];
    vkc_hostport_t last; /* the last one that was a primary */
    int silent;          /* no Sentinel answered last time */
    atomic_uint primary; /* counts the changes of last */
} g_sen = {.once = PTHREAD_ONCE_INIT, .mu = PTHREAD_MUTEX_INITIALIZER};

#define SAY(level, ...)                                                                            \
    do {                                                                                           \
        if (vkc_log)                                                                               \
            vkc_log(level, __VA_ARGS__);                                                           \
        else if ((level) <= 4)                                                                     \
            fprintf(stderr, __VA_ARGS__);                                                          \
    } while (0)

/* "host", "host:port", "[v6]:port" or a bare IPv6 address. 0 / -1. */
static int hostport_parse(char *s, vkc_hostport_t *out, int port) {
    char *end = NULL, *p = NULL;
    if (*s == '[') {
        if (!(end = strchr(++s, ']')))
            return -1;
        *end++ = 0;
        if (*end && *end != ':')
            return -1;
        p = *end ? end + 1 : NULL;
    } else if ((end = strchr(s, ':')) && !strchr(end + 1, ':')) {
        *end = 0;
        p = end + 1;
    }
    if (p) {
        long v = strtol(p, &end, 10);
        if (end == p || *end || v < 1 || v > 65535)
            return -1;
        port = (int) v;
    }
    if (!*s || strlen(s) >= sizeof(out->host))
        return -1;
    memcpy(out->host, s, strlen(s) + 1);
    out->port = port;
    return 0;
}

static void sentinel_load(void) {
    const char *v = getenv("DNS_VALKEY_SENTINELS");
    if (!v || !*v)
        return;
    g_sen.on = 1;
    const char *name = getenv("DNS_VALKEY_PRIMARY"), *pw = getenv("DNS_VALKEY_SENTINEL_PASSWORD");
    snprintf(g_sen.name, sizeof(g_sen.name), "%s", name && *name ? name : "dns");
    snprintf(g_sen.pass, sizeof(g_sen.pass), "%s", pw ? pw : "");
    char *copy = strdup(v), *save = NULL;
    int n = 0, bad = !copy;
    for (char *t = copy ? strtok_r(copy, ", ", &save) : NULL; t && !bad;
         t = strtok_r(NULL, ", ", &save)) {
        bad = n == SENTINELS_MAX || hostport_parse(t, &g_sen.at[n], 26379) < 0;
        g_sen.order[n] = n;
        n += !bad;
    }
    free(copy);
    g_sen.n = bad ? 0 : n;
    if (!g_sen.n) /* not the fixed address instead: that could be a replica */
        SAY(3 /* LOG_ERR */,
            "[Valkey] DNS_VALKEY_SENTINELS is not a list of host:port (at most %d): no "
            "connection is made\n",
            SENTINELS_MAX);
}

int vkc_sentinel_on(void) {
    pthread_once(&g_sen.once, sentinel_load);
    return g_sen.on;
}

/* ── TLS (CLAUDE-valkey-tls.md) ───────────────────────────────────────────── */
static struct {
    pthread_once_t once;
    pthread_mutex_t mu; /* said, next */
    int on;             /* on with ctx == NULL: set, but not usable */
    SSL_CTX *ctx;
    struct {
        char host[256], why[256];
        int port;
    } said[16]; /* why the last handshake with a server failed: logged once */
    int next;
} g_tls = {.once = PTHREAD_ONCE_INIT, .mu = PTHREAD_MUTEX_INITIALIZER};

SSL_CTX *vkc_tls_ctx_new(const char *cafile, char *err, size_t errlen) {
    SSL_CTX *x = SSL_CTX_new(TLS_client_method());
    ERR_clear_error();
    if (x && SSL_CTX_set_min_proto_version(x, TLS1_3_VERSION) == 1 &&
        SSL_CTX_load_verify_locations(x, cafile, NULL) == 1) {
        SSL_CTX_set_verify(x, SSL_VERIFY_PEER, NULL);
        return x;
    }
    unsigned long e = ERR_peek_error();
    const char *why =
        ERR_SYSTEM_ERROR(e) ? strerror(ERR_GET_REASON(e)) : ERR_reason_error_string(e);
    snprintf(err, errlen, "%.200s: %s", cafile, why ? why : "no CA certificate in it");
    ERR_clear_error();
    SSL_CTX_free(x);
    return NULL;
}

static void tls_load(void) {
    const char *ca = getenv("DNS_VALKEY_TLS_CA");
    char err[300];
    if (!ca || !*ca)
        return;
    g_tls.on = 1;
    if (!(g_tls.ctx = vkc_tls_ctx_new(ca, err, sizeof(err))))
        SAY(3 /* LOG_ERR */, "[Valkey] DNS_VALKEY_TLS_CA: %s: no connection is made\n", err);
}

int vkc_tls_init(void) {
    pthread_once(&g_tls.once, tls_load);
    return g_tls.on && !g_tls.ctx ? -1 : 0;
}

SSL_CTX *vkc_tls_ctx(void) {
    pthread_once(&g_tls.once, tls_load);
    return g_tls.ctx;
}

long long vkc_cert_end(const vkc_conn_t *c, char *who, size_t wholen) {
    STACK_OF(X509) *chain = c->ssl ? SSL_get0_verified_chain(c->ssl) : NULL;
    long long end = 0;
    for (int i = 0; chain && i < sk_X509_num(chain); i++) {
        const X509 *x = sk_X509_value(chain, i);
        struct tm tm;
        long long t =
            ASN1_TIME_to_tm(X509_get0_notAfter(x), &tm) == 1 ? (long long) timegm(&tm) : 0;
        if (t && (!end || t < end)) {
            end = t;
            X509_NAME_oneline(X509_get_subject_name(x), who, (int) wholen);
        }
    }
    return end;
}

/* Log why a handshake failed, or NULL = it worked: once, until something changes. */
static void tls_say(const char *host, int port, const char *why) {
    int n = (int) (sizeof(g_tls.said) / sizeof(g_tls.said[0])), i = 0, news;
    pthread_mutex_lock(&g_tls.mu);
    while (i < n && (g_tls.said[i].port != port || strcmp(g_tls.said[i].host, host) != 0))
        i++;
    if (i == n && why) {
        i = g_tls.next;
        g_tls.next = (i + 1) % n;
        snprintf(g_tls.said[i].host, sizeof(g_tls.said[i].host), "%s", host);
        g_tls.said[i].port = port;
        g_tls.said[i].why[0] = 0;
    }
    news = i < n && strcmp(g_tls.said[i].why, why ? why : "") != 0;
    if (news)
        snprintf(g_tls.said[i].why, sizeof(g_tls.said[i].why), "%s", why ? why : "");
    pthread_mutex_unlock(&g_tls.mu);
    if (news && why)
        SAY(3 /* LOG_ERR */, "[Valkey] TLS to %s port %d failed: %s\n", host, port, why);
    else if (news)
        SAY(5 /* LOG_NOTICE */, "[Valkey] TLS to %s port %d works again\n", host, port);
}

static void sock_timeout(int fd, int ms) {
    struct timeval tv = {.tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

/* The handshake on a connection just made, if there is to be TLS. Nothing has been sent
 * before it, the password least of all. -1 = closed again. */
static int vkc_tls(vkc_conn_t *c, const char *host, int port, int ms) {
    SSL_CTX *ctx = c->direct ? c->peer_ctx : vkc_tls_ctx();
    if (!ctx) {
        if (c->direct || vkc_tls_init() == 0)
            return 0;
        vkc_drop(c);
        return -1;
    }
    char why[256] = "out of memory";
    struct in6_addr a;
    int ip = inet_pton(AF_INET, host, &a) == 1 || inet_pton(AF_INET6, host, &a) == 1;
    ERR_clear_error();
    c->ssl = SSL_new(ctx);
    if (c->ssl && SSL_set_fd(c->ssl, c->fd) == 1 &&
        (ip ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c->ssl), host) == 1
            : X509_VERIFY_PARAM_set1_host(SSL_get0_param(c->ssl), host, 0) == 1 &&
                  SSL_set_tlsext_host_name(c->ssl, host) == 1)) {
        sock_timeout(c->fd, ms);
        int r = SSL_connect(c->ssl);
        if (r == 1) {
            sock_timeout(c->fd, 4000);
            tls_say(host, port, NULL);
            return 0;
        }
        int e = SSL_get_error(c->ssl, r);
        long v = SSL_get_verify_result(c->ssl);
        unsigned long q = ERR_peek_error();
        const char *txt = ERR_reason_error_string(q);
        if (v == X509_V_ERR_IP_ADDRESS_MISMATCH || v == X509_V_ERR_HOSTNAME_MISMATCH)
            snprintf(why, sizeof(why), "its certificate is not for %.200s", host);
        else if (v != X509_V_OK)
            snprintf(why, sizeof(why), "its certificate: %s", X509_verify_cert_error_string(v));
        else if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
            snprintf(why, sizeof(why), "no answer in time; does that port use TLS?");
        else if (ERR_GET_REASON(q) == SSL_R_WRONG_VERSION_NUMBER ||
                 ERR_GET_REASON(q) == SSL_R_PACKET_LENGTH_TOO_LONG)
            snprintf(why, sizeof(why), "that port does not use TLS");
        else
            snprintf(why, sizeof(why), "%s", txt ? txt : "the connection was closed");
    }
    ERR_clear_error();
    tls_say(host, port, why);
    vkc_drop(c);
    return -1;
}

static int vkc_connect_addr(vkc_conn_t *c, const struct sockaddr_storage *ss, socklen_t len,
                            int ms);
static socklen_t vkc_addr(const char *host, int port, int family, struct sockaddr_storage *ss);

/* IPv4 first, as before IPv6 was tried at all */
static int vkc_open(vkc_conn_t *c, const char *host, int port, int ms) {
    static const int fam[] = {AF_INET, AF_INET6};
    vkc_drop(c);
    for (int i = 0; i < 2; i++) {
        struct sockaddr_storage ss;
        socklen_t len = vkc_addr(host, port, fam[i], &ss);
        if (len && vkc_connect_addr(c, &ss, len, ms) == 0 && vkc_tls(c, host, port, ms) == 0)
            return 0;
    }
    return -1;
}

/* What one Sentinel says: 1 = out is set, 0 = it does not know, -1 = no answer.
 * Leaves `c` closed. */
static int sentinel_ask(vkc_conn_t *c, vkc_reply_t *r, const vkc_hostport_t *s,
                        vkc_hostport_t *out) {
    int rc = -1;
    struct timeval tv = {.tv_usec = SENTINEL_TIMEOUT_MS * 1000};
    if (vkc_open(c, s->host, s->port, SENTINEL_TIMEOUT_MS) < 0)
        return -1;
    setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (g_sen.pass[0] && (vkc_cmd(c, r, 2, "AUTH", g_sen.pass) < 0 || r->type == 1))
        goto done;
    if (vkc_cmd(c, r, 3, "SENTINEL", "GET-MASTER-ADDR-BY-NAME", g_sen.name) < 0 || r->type == 1)
        goto done;
    rc = 0;
    if (r->type != 5 || r->count != 2 || vkc_parse(c, r) < 0 || r->type != 2)
        goto done;
    /* An address, not a name: a chroot may have no resolver. */
    struct in6_addr a;
    size_t len = strlen(r->str);
    if (len >= sizeof(out->host) ||
        (inet_pton(AF_INET, r->str, &a) != 1 && inet_pton(AF_INET6, r->str, &a) != 1))
        goto done;
    memcpy(out->host, r->str, len + 1);
    if (vkc_parse(c, r) < 0 || r->type != 2)
        goto done;
    out->port = atoi(r->str);
    rc = out->port > 0 && out->port < 65536;
done:
    vkc_drop(c);
    return rc;
}

/* Where the primary is. 1 = a Sentinel says so, 0 = the last one known, -1 = unknown. */
static int sentinel_primary(vkc_conn_t *c, vkc_reply_t *r, vkc_hostport_t *out) {
    int order[SENTINELS_MAX], got = -1, unknown = 0;
    pthread_mutex_lock(&g_sen.mu);
    memcpy(order, g_sen.order, sizeof(order));
    pthread_mutex_unlock(&g_sen.mu);
    for (int i = 0; i < g_sen.n && got < 0; i++) {
        int rc = sentinel_ask(c, r, &g_sen.at[order[i]], out);
        if (rc > 0)
            got = order[i];
        unknown |= rc == 0;
    }
    pthread_mutex_lock(&g_sen.mu);
    int was = g_sen.silent, known = g_sen.last.port != 0;
    g_sen.silent = got < 0;
    if (got >= 0 && g_sen.order[0] != got) { /* first next time */
        int i = 1;
        while (g_sen.order[i] != got)
            i++;
        for (; i > 0; i--)
            g_sen.order[i] = g_sen.order[i - 1];
        g_sen.order[0] = got;
    }
    if (got < 0)
        *out = g_sen.last;
    pthread_mutex_unlock(&g_sen.mu);
    if (got < 0 && !was)
        SAY(4 /* LOG_WARNING */, "[Valkey] no Sentinel %s: %s%s\n",
            unknown ? "knows the primary (DNS_VALKEY_PRIMARY)" : "answers",
            known ? "staying with the last primary, " : "and no primary is known yet",
            known ? out->host : "");
    else if (got >= 0 && was)
        SAY(5 /* LOG_NOTICE */, "[Valkey] Sentinel answers again\n");
    return got >= 0 ? 1 : known ? 0 : -1;
}

/* Read and forget `n` elements, nested ones too. */
static int vkc_skip(vkc_conn_t *c, vkc_reply_t *r, int n, int depth) {
    for (int i = 0; i < n; i++)
        if (vkc_parse(c, r) < 0 ||
            (r->type == 5 && (depth == 0 || vkc_skip(c, r, r->count, depth - 1) < 0)))
            return -1;
    return 0;
}

/* Is the server at the other end a primary? Sentinel names the old one until the failover
 * is done, and that one may be back already. */
static int is_primary(vkc_conn_t *c, vkc_reply_t *r, const vkc_hostport_t *at) {
    if (vkc_cmd(c, r, 1, "ROLE") < 0)
        return 0;
    if (r->type == 1)
        SAY(3 /* LOG_ERR */, "[Valkey] %s refuses ROLE, which Sentinel support needs: %.200s\n",
            at->host, r->str);
    if (r->type != 5 || r->count < 1)
        return 0;
    int n = r->count;
    if (vkc_parse(c, r) < 0 || r->type != 2 || strcmp(r->str, "master") != 0 ||
        vkc_skip(c, r, n - 1, 3) < 0)
        return 0;
    pthread_mutex_lock(&g_sen.mu);
    int changed = g_sen.last.port != at->port || strcmp(g_sen.last.host, at->host) != 0;
    g_sen.last = *at;
    c->primary = atomic_fetch_add(&g_sen.primary, (unsigned) changed) + (unsigned) changed;
    pthread_mutex_unlock(&g_sen.mu);
    if (changed)
        SAY(5 /* LOG_NOTICE */, "[Valkey] the primary is %s port %d\n", at->host, at->port);
    return 1;
}

int vkc_primary_changed(const vkc_conn_t *c) {
    return !c->direct && vkc_sentinel_on() && c->primary != atomic_load(&g_sen.primary);
}

/* Does a Sentinel now name another server than the one at the other end? */
static int sentinel_moved(const vkc_conn_t *c) {
    vkc_conn_t *s = calloc(1, sizeof(*s));
    vkc_reply_t *r = malloc(sizeof(*r));
    vkc_hostport_t at;
    int moved = 0;
    if (s && r) {
        s->fd = -1;
        struct sockaddr_storage ss = {0};
        socklen_t len = sizeof(ss);
        if (sentinel_primary(s, r, &at) == 1 &&
            getpeername(c->fd, (struct sockaddr *) &ss, &len) == 0) {
            const struct sockaddr_in *s4 = (const struct sockaddr_in *) &ss;
            const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *) &ss;
            int v6 = ss.ss_family == AF_INET6;
            struct in6_addr a; /* Sentinel gives an address, not a name */
            moved = inet_pton(ss.ss_family, at.host, &a) != 1 ||
                    memcmp(&a, v6 ? (const void *) &s6->sin6_addr : (const void *) &s4->sin_addr,
                           v6 ? 16 : 4) != 0 ||
                    ntohs(v6 ? s6->sin6_port : s4->sin_port) != at.port;
        }
    }
    free(s);
    free(r);
    return moved;
}

/* Wait for a reply from the primary, up to the socket's receive time-out. A primary that hangs
 * sends nothing, and after a failover nothing else would end the wait sooner, so ask Sentinel
 * after each second of silence. 0 = read now, -1 = give up. */
static int vkc_await(vkc_conn_t *c) {
    struct timeval tv = {0};
    socklen_t len = sizeof(tv);
    getsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &len);
    long long limit = tv.tv_sec * 1000LL + tv.tv_usec / 1000, end = vkc_now_ms() + limit;
    struct pollfd p = {.fd = c->fd, .events = POLLIN};
    for (;;) {
        long long left = limit ? end - vkc_now_ms() : 1000; /* 0 = no time-out */
        if (left <= 0)
            return -1;
        if (poll(&p, 1, left < 1000 ? (int) left : 1000) != 0)
            return 0; /* data, the end, or an error that recv() reports */
        if (vkc_primary_changed(c) || sentinel_moved(c))
            return -1;
    }
}

int vkc_wait_event(const vkc_conn_t *c) {
    struct pollfd p = {.fd = c->fd, .events = POLLIN};
    /* what OpenSSL has read already does not show in poll() */
    while (vkc_sentinel_on() && c->rpos >= c->rlen && !(c->ssl && SSL_pending(c->ssl) > 0) &&
           poll(&p, 1, 1000) == 0)
        if (vkc_primary_changed(c))
            return -1;
    return 0;
}

int vkc_confirm(vkc_conn_t *c) {
    if (c->direct || !vkc_sentinel_on())
        return 1;
    /* WAIT covers what this connection wrote. The PUBLISH, which is replicated after
     * everything before it, makes it cover the writes of the others too. */
    vkc_reply_t r;
    int rc = vkc_cmd(c, &r, 3, "PUBLISH", "store:confirm", "1");
    if (rc == 0 && r.type != 1)
        rc = vkc_cmd(c, &r, 3, "WAIT", "1", "1000");
    if (rc < 0)
        vkc_drop(c);
    return rc == 0 && r.type == 3 && r.integer >= 1;
}

/* A write refused because the server is not, or no longer, a working primary: another one
 * may be. Not more often than once a second, for when there is no other. */
static void refused_write(vkc_conn_t *c, const char *err) {
    if ((strncmp(err, "READONLY", 8) == 0 || strncmp(err, "NOREPLICAS", 10) == 0) && !c->direct &&
        vkc_sentinel_on() && vkc_now_ms() - c->opened_ms >= VKC_RECONNECT_BACKOFF_MS)
        vkc_drop(c);
}

static int vkc_connect_once(vkc_conn_t *c, const char *host, int port, const char *pass);

/* Wraps the connect with a back-off: after a failure, calls within
 * VKC_RECONNECT_BACKOFF_MS fail at once instead of each paying a connect
 * timeout (PERF-007: a Valkey outage stalled every query for seconds). */
int vkc_connect_to(vkc_conn_t *c, const char *host, int port, const char *pass) {
    long long now = vkc_now_ms();
    if (c->retry_after_ms && now < c->retry_after_ms) {
        vkc_drop(c);
        return -1;
    }
    int rc = vkc_connect_once(c, host, port, pass);
    c->retry_after_ms = rc == 0 ? 0 : now + VKC_RECONNECT_BACKOFF_MS;
    return rc;
}

void vkc_wait_backoff(void) {
    struct timespec t = {.tv_sec = VKC_RECONNECT_BACKOFF_MS / 1000, .tv_nsec = 100000000L};
    nanosleep(&t, NULL);
}

/* The address of `host` in one family, or 0. An address written out needs no
 * resolver, which a daemon in a chroot does not have. */
static socklen_t vkc_addr(const char *host, int port, int family, struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof(*ss));
    struct sockaddr_in *s4 = (struct sockaddr_in *) ss;
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *) ss;
    if (inet_pton(AF_INET, host, &s4->sin_addr) == 1) {
        s4->sin_family = AF_INET;
        s4->sin_port = htons((uint16_t) port);
        return family == AF_INET ? sizeof(*s4) : 0;
    }
    if (inet_pton(AF_INET6, host, &s6->sin6_addr) == 1) {
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons((uint16_t) port);
        return family == AF_INET6 ? sizeof(*s6) : 0;
    }
    struct addrinfo hints = {0}, *res = NULL;
    char ps[8];
    snprintf(ps, sizeof(ps), "%d", port);
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, ps, &hints, &res) != 0)
        return 0;
    socklen_t len = res->ai_addrlen;
    memcpy(ss, res->ai_addr, len);
    freeaddrinfo(res);
    return len;
}

static int vkc_connect_addr(vkc_conn_t *c, const struct sockaddr_storage *ss, socklen_t len,
                            int ms) {
    c->fd = socket(ss->ss_family, SOCK_STREAM, 0);
    if (c->fd < 0)
        return -1;
    /* On Linux SO_SNDTIMEO also bounds connect(); commands get 4 s after. */
    struct timeval ctv = {.tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000};
    struct timeval tv = {.tv_sec = 4};
    setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(c->fd, SOL_SOCKET, SO_SNDTIMEO, &ctv, sizeof(ctv));
    if (connect(c->fd, (const struct sockaddr *) ss, len) != 0) {
        close(c->fd);
        c->fd = -1;
        return -1;
    }
    setsockopt(c->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    /* A subscriber only waits: without this it never notices that the host is gone. */
    static const int on = 1, idle = 5, every = 2, tries = 3;
    setsockopt(c->fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
    setsockopt(c->fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    setsockopt(c->fd, IPPROTO_TCP, TCP_KEEPINTVL, &every, sizeof(every));
    setsockopt(c->fd, IPPROTO_TCP, TCP_KEEPCNT, &tries, sizeof(tries));
    return 0;
}

static int vkc_connect_once(vkc_conn_t *c, const char *host, int port, const char *pass) {
    vkc_reply_t r;
    vkc_hostport_t at;
    int sentinel = !c->direct && vkc_sentinel_on();
    if (sentinel) {
        if (sentinel_primary(c, &r, &at) < 0)
            return -1;
        host = at.host;
        port = at.port;
    }
    if (vkc_open(c, host, port, VKC_CONNECT_TIMEOUT_MS) < 0)
        return -1;
    c->opened_ms = vkc_now_ms();
    if (sentinel) { /* AUTH to a server that hangs waits too */
        c->watch = 1;
        c->primary = atomic_load(&g_sen.primary);
    }
    if (pass && pass[0]) {
        if (vkc_cmd(c, &r, 2, "AUTH", pass) < 0 || r.type == 1) {
            vkc_drop(c);
            return -1;
        }
    }
    if (sentinel && !is_primary(c, &r, &at)) {
        vkc_drop(c);
        return -1;
    }
    vkc_cmd(c, &r, 2, "SELECT", "0");
    /* Marks a client that can read sealed secrets: `dns-secret enable` looks for
     * others in CLIENT LIST. A refusal (ACL) does no harm. */
    vkc_cmd(c, &r, 3, "CLIENT", "SETNAME", vkc_client_name);
    return c->fd >= 0 ? 0 : -1;
}

int vkc_ensure_to(vkc_conn_t *c, const char *host, int port, const char *pass) {
    if (c->fd >= 0) {
        /* Zero-RTT liveness check instead of a PING (PERF-001): an idle
         * request/reply connection has nothing to read, so readable means the
         * server closed it (EOF) or left stray bytes (desync), and HUP/ERR
         * mean it is gone — reconnect in all of those cases. */
        struct pollfd p = {.fd = c->fd, .events = POLLIN | POLLRDHUP};
        if (c->rpos < c->rlen || vkc_primary_changed(c) ||
            (poll(&p, 1, 0) > 0 && (p.revents & (POLLIN | POLLRDHUP | POLLHUP | POLLERR))))
            vkc_drop(c);
    }
    if (c->fd < 0)
        return vkc_connect_to(c, host, port, pass);
    return 0;
}

void vkc_drop(vkc_conn_t *c) {
    SSL_free(c->ssl); /* NULL is fine */
    c->ssl = NULL;
    if (c->fd >= 0)
        close(c->fd);
    c->fd = -1;
    c->watch = 0;
    c->rlen = c->rpos = 0;
}

int vkc_call_to(vkc_conn_t *c, const char *host, int port, const char *pass, int retry,
                vkc_reply_t *r, int argc, ...) {
    for (int attempt = 0; attempt < 2; attempt++) {
        int fresh = c->fd < 0;
        if (vkc_ensure_to(c, host, port, pass) < 0)
            return -1;
        va_list ap;
        va_start(ap, argc);
        int rc = vkc_cmd_v(c, r, argc, ap);
        va_end(ap);
        if (rc == 0)
            return 0;
        vkc_drop(c);
        if (!retry || fresh)
            return -1; /* a fresh connection failing again is not stale-socket noise */
    }
    return -1;
}

int vkc_get3(vkc_conn_t *c, const char *host, int port, const char *pass, const char *key,
             char *out, size_t olen) {
    vkc_reply_t *r = malloc(sizeof(*r));
    if (!r)
        return -1;
    int rc = -1;
    if (vkc_call_to(c, host, port, pass, 1, r, 2, "GET", key) == 0) {
        if (r->type == 4) {
            rc = 0;
        } else if (r->type == 2 && strlen(r->str) < olen) {
            safe_strcpy(out, r->str, olen);
            rc = 1;
        }
    }
    free(r);
    return rc;
}

/* Generic keyspace-notification subscriber loop — the shape shared by every
 * pre-existing per-daemon keyspace_watch_thread (connect, enable notify-
 * keyspace-events, catch up, PSUBSCRIBE each prefix, dispatch each pmessage,
 * capped-backoff reconnect on any drop), parameterized via cfg->on_reconnect
 * / cfg->on_key instead of a hardcoded per-daemon reload function. */
void *keyspace_watch_loop(void *arg) {
    const keyspace_watch_config_t *cfg = (const keyspace_watch_config_t *) arg;
    vkc_conn_t sub;
    int backoff = 1, again = 0; /* Valkey was away */
    for (;; again = 1) {
        memset(&sub, 0, sizeof(sub));
        sub.fd = -1;
        if (vkc_connect_to(&sub, cfg->host, cfg->port, cfg->pass) < 0) {
            sleep((unsigned) backoff);
            if (backoff < 30)
                backoff *= 2;
            continue;
        }
        /* A subscriber blocks waiting for events, so drop the connect-time
         * read timeout — else recv would time out and look like a
         * disconnect, causing a reconnect storm. */
        struct timeval no_to = {0};
        setsockopt(sub.fd, SOL_SOCKET, SO_RCVTIMEO, &no_to, sizeof(no_to));

        vkc_reply_t r;
        if (vkc_cmd(&sub, &r, 4, "CONFIG", "SET", "notify-keyspace-events", "KEA") < 0 ||
            r.type == 1) {
            if (cfg->log)
                cfg->log(4 /* LOG_WARNING */,
                         "[%s] could not enable keyspace notifications — "
                         "boot/reconnect catch-up only\n",
                         cfg->tag ? cfg->tag : "keyspace");
        }
        if (again)
            vkc_wait_backoff();
        if (cfg->on_reconnect)
            cfg->on_reconnect(cfg->ctx);

        int subok = 1;
        for (int i = 0; cfg->prefixes && cfg->prefixes[i]; i++) {
            char pat[160];
            snprintf(pat, sizeof(pat), "__keyspace@%d__:%s", cfg->db, cfg->prefixes[i]);
            if (vkc_send_cmd(&sub, 2, "PSUBSCRIBE", pat) < 0) {
                subok = 0;
                break;
            }
        }
        if (!subok) {
            vkc_drop(&sub);
            sleep((unsigned) backoff);
            if (backoff < 30)
                backoff *= 2;
            continue;
        }
        backoff = 1;
        if (cfg->log)
            cfg->log(5 /* LOG_NOTICE */, "[%s] live reload active (keyspace notifications)\n",
                     cfg->tag ? cfg->tag : "keyspace");

        for (;;) {
            vkc_reply_t hdr;
            if (vkc_wait_event(&sub) < 0 || vkc_parse(&sub, &hdr) < 0)
                break;
            if (hdr.type != 5 || hdr.count < 1)
                continue;
            int is_pmessage = 0;
            char key[512] = "";
            int rderr = 0;
            for (int i = 0; i < hdr.count; i++) {
                vkc_reply_t el;
                if (vkc_parse(&sub, &el) < 0) {
                    rderr = 1;
                    break;
                }
                /* Compared directly against el.str (a fixed VKC_BUF-sized
                 * buffer) rather than copied into a short local first --
                 * copying tripped -Wstringop-truncation under -Werror -O2
                 * (GCC assumes the worst-case full-length source; el.str's
                 * real content is always the short literal "pmessage" or
                 * "psubscribe" here, but that isn't visible statically). */
                if (i == 0)
                    is_pmessage = strcmp(el.str, "pmessage") == 0;
                /* pmessage array is [kind, pattern, channel, payload]; the
                 * channel (index 2) is "__keyspace@<db>__:<key>". A length-
                 * clamped memcpy avoids the same truncation warning a
                 * safe_strcpy call here would trip, for the same reason. */
                else if (i == 2) {
                    const char *src = el.str;
                    const char *sep = strstr(el.str, "__:");
                    if (sep)
                        src = sep + 3;
                    size_t klen = strlen(src);
                    if (klen >= sizeof(key))
                        klen = sizeof(key) - 1;
                    memcpy(key, src, klen);
                    key[klen] = 0;
                }
            }
            if (rderr)
                break;
            if (is_pmessage && cfg->on_key)
                cfg->on_key(key, cfg->ctx);
        }
        if (cfg->log)
            cfg->log(4 /* LOG_WARNING */, "[%s] keyspace connection lost — reconnecting\n",
                     cfg->tag ? cfg->tag : "keyspace");
        vkc_drop(&sub);
        sleep((unsigned) backoff);
        if (backoff < 30)
            backoff *= 2;
    }
    return NULL;
}

/* ── Schema version contract (ADR-003) ───────────────────────────────────────
 * Pure comparator: no I/O. The daemon reads `schema:version` from Valkey and
 * passes it here; the SCHEMA_* return code drives its startup policy. */

int schema_version_check(const char *stored) {
    if (!stored || !stored[0])
        return SCHEMA_ABSENT;
    char *end = NULL;
    long major = strtol(stored, &end, 10);
    if (end == stored || *end != '.')
        return SCHEMA_MALFORMED;
    const char *minor_str = end + 1;
    if (!*minor_str)
        return SCHEMA_MALFORMED;
    char *end2 = NULL;
    long minor = strtol(minor_str, &end2, 10);
    if (end2 == minor_str || *end2 != '\0')
        return SCHEMA_MALFORMED;
    if (major < 0 || minor < 0)
        return SCHEMA_MALFORMED;
    if (major < SCHEMA_VERSION_MAJOR || major > SCHEMA_MAJOR_HSM)
        return SCHEMA_MAJOR_DIFF;
    if (minor != SCHEMA_VERSION_MINOR)
        return SCHEMA_MINOR_DIFF;
    return SCHEMA_OK;
}

/* ── Which DNSSEC keys a server uses for a zone ───────────────────────────── */

static int tcp_all(int fd, uint8_t *buf, int n, int out) {
    for (int done = 0; done < n;) {
        ssize_t r = out ? send(fd, buf + done, (size_t) (n - done), MSG_NOSIGNAL)
                        : recv(fd, buf + done, (size_t) (n - done), 0);
        if (r <= 0)
            return -1;
        done += (int) r;
    }
    return 0;
}

/* One question over TCP, with the DO bit. Length of the answer in msg, or -1. */
static int tcp_ask(const char *ip, int port, const char *zone, uint16_t qtype, uint8_t *msg,
                   int cap) {
    struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_port = htons((uint16_t) port)};
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t) port)};
    int v6 = strchr(ip, ':') != NULL, n = -1;
    if (inet_pton(v6 ? AF_INET6 : AF_INET, ip, v6 ? (void *) &a6.sin6_addr : &a4.sin_addr) != 1)
        return -1;
    uint8_t q[320] = {0};
    uint8_t *m = q + 2;
    uint8_t rnd[2];
    if (RAND_bytes(rnd, 2) != 1)
        return -1;
    uint16_t id = get16(rnd, 0);
    put16(m, 0, id);
    put16(m, 4, 1);  /* one question */
    put16(m, 10, 1); /* OPT */
    int l = name_to_wire(zone, m + 12, 256);
    if (l < 0)
        return -1;
    l += 12;
    put16(m, l, qtype);
    put16(m, l + 2, 1);
    l += 4;
    put16(m, l + 1, 41); /* root name, OPT, 4096 bytes, DO */
    put16(m, l + 3, 4096);
    m[l + 7] = 0x80;
    l += 11;
    put16(q, 0, (uint16_t) l);
    int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)); /* for connect() too */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t len[2];
    if (connect(fd, v6 ? (struct sockaddr *) &a6 : (struct sockaddr *) &a4,
                v6 ? sizeof(a6) : sizeof(a4)) == 0 &&
        tcp_all(fd, q, l + 2, 1) == 0 && tcp_all(fd, len, 2, 0) == 0) {
        n = get16(len, 0);
        if (n < 12 || n > cap || tcp_all(fd, msg, n, 0) != 0 || get16(msg, 0) != id)
            n = -1;
    }
    close(fd);
    return n;
}

int dns_keyset_add(const uint8_t *msg, int n, uint16_t qtype, dns_keyset_t *ks) {
    char name[256];
    /* QR and AA, NOERROR: a resolver or a server without the zone says nothing */
    if (n < 12 || (msg[2] & 0x84) != 0x84 || (msg[3] & 15) || get16(msg, 4) != 1)
        return -1;
    int off = name_from_wire(msg, n, 12, name, sizeof(name));
    if (off < 0 || off + 4 > n)
        return -1;
    off += 4;
    for (int k = get16(msg, 6); k > 0; k--) {
        if ((off = name_from_wire(msg, n, off, name, sizeof(name))) < 0 || off + 10 > n ||
            off + 10 + get16(msg, off + 8) > n)
            return -1;
        int type = get16(msg, off), len = get16(msg, off + 8);
        const uint8_t *rd = msg + off + 10;
        if (qtype == 48 && type == 48) {
            if (ks->nkey >= KEYSET_MAX || len > (int) sizeof(ks->key[0]))
                return -1; /* not keys of ours */
            memcpy(ks->key[ks->nkey], rd, (size_t) len);
            ks->len[ks->nkey++] = len;
        } else if (qtype == 6 && type == 46 && len >= 18 && ks->nsig < KEYSET_MAX) {
            ks->sig[ks->nsig++] = get16(rd, 16);
        }
        off += 10 + len;
    }
    return 0;
}

int dns_served_keys(const char *ip, int port, const char *zone, dns_keyset_t *ks) {
    static const uint16_t ask[2] = {48, 6}; /* DNSKEY, SOA */
    uint8_t *msg = malloc(65535);
    int rc = msg ? 0 : -1;
    memset(ks, 0, sizeof(*ks));
    for (int i = 0; rc == 0 && i < 2; i++) {
        int n = tcp_ask(ip, port, zone, ask[i], msg, 65535);
        rc = dns_keyset_add(msg, n, ask[i], ks); /* n < 0: no answer */
    }
    free(msg);
    return rc;
}

int dns_dsset_parse(const uint8_t *msg, int n, const char *zone, dns_dsset_t *out) {
    char name[256];
    memset(out, 0, sizeof(*out));
    int rcode = n < 12 ? -1 : msg[3] & 15;
    /* no such name, or no such type: no DS. A referral (no AA) says nothing */
    if ((rcode != 0 && rcode != 3) || (msg[2] & 0x86) != 0x84 || get16(msg, 4) != 1)
        return -1;
    int off = name_from_wire(msg, n, 12, name, sizeof(name));
    if (off < 0 || off + 4 > n || strcasecmp(name, zone) != 0 || get16(msg, off) != 43)
        return -1;
    off += 4;
    for (int k = get16(msg, 6); k > 0; k--) {
        if ((off = name_from_wire(msg, n, off, name, sizeof(name))) < 0 || off + 10 > n ||
            off + 10 + get16(msg, off + 8) > n)
            return -1;
        const uint8_t *rd = msg + off + 10;
        int len = get16(msg, off + 8);
        if (get16(msg, off) == 43) {
            if (strcasecmp(name, zone) != 0 || len < 5 || len - 4 > DS_DIGEST_MAX ||
                out->n == DSSET_MAX)
                return -1;
            uint32_t ttl = (uint32_t) get16(msg, off + 4) << 16 | get16(msg, off + 6);
            out->ttl = ttl > out->ttl ? ttl : out->ttl;
            out->ds[out->n].tag = get16(rd, 0);
            out->ds[out->n].alg = rd[2];
            out->ds[out->n].type = rd[3];
            out->ds[out->n].len = len - 4;
            memcpy(out->ds[out->n++].digest, rd + 4, (size_t) (len - 4));
        }
        off += 10 + len;
    }
    return 0;
}

int dns_served_ds(const char *ip, int port, const char *zone, dns_dsset_t *out) {
    uint8_t *msg = malloc(65535);
    int rc = msg ? dns_dsset_parse(msg, tcp_ask(ip, port, zone, 43, msg, 65535), zone, out) : -1;
    free(msg);
    return rc;
}

int dns_keyset_same(const dns_keyset_t *want, const dns_keyset_t *got) {
    if (want->nkey != got->nkey)
        return 0;
    for (int i = 0; i < want->nkey; i++) {
        int k = 0;
        while (k < got->nkey && (got->len[k] != want->len[i] ||
                                 memcmp(got->key[k], want->key[i], (size_t) want->len[i]) != 0))
            k++;
        if (k == got->nkey)
            return 0;
    }
    if (want->nsig != got->nsig)
        return -1;
    for (int i = 0; i < want->nsig; i++) {
        int k = 0;
        while (k < got->nsig && got->sig[k] != want->sig[i])
            k++;
        if (k == got->nsig)
            return -1;
    }
    return 1;
}

/* ── Stored records: the values of zone:*, and ddns:* and srp:* ──────────── */

/* Convert a stored record value (the part AFTER the optional "ttl|" prefix) to
 * wire rdata for `type`. `pipe` is mutated (tokenised in place). Returns the
 * rdata length, or -1 if `type` is not value-encoded here or on a conversion
 * error. Shared by the live query path (build_query_resp) and AXFR
 * (zone_each_rr) so the per-type encodings can never diverge. A/AAAA are
 * NOT handled here — they are multi-address and parsed by their callers. */
int stored_rdata(uint16_t type, char *pipe, uint8_t *rd, int rdcap) {
    switch (type) {
        case DNS_TYPE_CNAME:
        case DNS_TYPE_PTR:
        case DNS_TYPE_DNAME: {
            int n = name_to_wire(pipe, rd, rdcap);
            if (n < 0)
                return -1;
            return n;
        }
        case DNS_TYPE_MX: {
            char *sp = strchr(pipe, '|');
            uint16_t pref = 10;
            if (sp) {
                pref = (uint16_t) atoi(pipe);
                pipe = sp + 1;
            }
            rd[0] = pref >> 8;
            rd[1] = pref & 0xFF;
            int n = name_to_wire(pipe, rd + 2, rdcap - 2);
            if (n < 0)
                return -1;
            return 2 + n;
        }
        case DNS_TYPE_TXT: {
            int tl = txt_encode(pipe, rd, rdcap);
            if (tl < 0)
                return -1;
            return tl;
        }
        case DNS_TYPE_SRV: { /* prio|weight|port|target */
            uint16_t prio = 0, weight = 0, port = 0;
            char target[256] = "";
            char *sp14 = NULL;
            char *tok = strtok_r(pipe, "|", &sp14);
            if (tok)
                prio = (uint16_t) atoi(tok);
            tok = strtok_r(NULL, "|", &sp14);
            if (tok)
                weight = (uint16_t) atoi(tok);
            tok = strtok_r(NULL, "|", &sp14);
            if (tok)
                port = (uint16_t) atoi(tok);
            tok = strtok_r(NULL, "|", &sp14);
            if (tok)
                safe_strcpy(target, tok, sizeof(target));
            rd[0] = prio >> 8;
            rd[1] = prio & 0xFF;
            rd[2] = weight >> 8;
            rd[3] = weight & 0xFF;
            rd[4] = port >> 8;
            rd[5] = port & 0xFF;
            int n = name_to_wire(target, rd + 6, rdcap - 6);
            if (n < 0)
                return -1;
            return 6 + n;
        }
        case DNS_TYPE_CAA: { /* flags|tag|value */
            uint8_t flags = 0;
            char tag[64] = "", caaval[RDATA_MAX - 80] = "";
            char *sp15 = NULL;
            char *tok = strtok_r(pipe, "|", &sp15);
            if (tok)
                flags = (uint8_t) atoi(tok);
            tok = strtok_r(NULL, "|", &sp15);
            if (tok)
                safe_strcpy(tag, tok, sizeof(tag));
            tok = strtok_r(NULL, "|", &sp15);
            if (tok)
                safe_strcpy(caaval, tok, sizeof(caaval));
            int tl = (int) strlen(tag);
            if (2 + tl + (int) strlen(caaval) > rdcap)
                return -1;
            rd[0] = flags;
            rd[1] = (uint8_t) tl;
            memcpy(rd + 2, tag, tl);
            memcpy(rd + 2 + tl, caaval, strlen(caaval));
            return 2 + tl + (int) strlen(caaval);
        }
        case DNS_TYPE_SSHFP: { /* alg|fptype|fingerprint_hex */
            uint8_t alg = 0, fptype = 0;
            uint8_t fp[64] = {0};
            int fplen = 0;
            char *sp16 = NULL;
            char *tok = strtok_r(pipe, "|", &sp16);
            if (tok)
                alg = (uint8_t) atoi(tok);
            tok = strtok_r(NULL, "|", &sp16);
            if (tok)
                fptype = (uint8_t) atoi(tok);
            tok = strtok_r(NULL, "|", &sp16);
            if (tok)
                fplen = hex_dec(tok, fp, sizeof(fp));
            if (fplen < 0)
                return -1;
            rd[0] = alg;
            rd[1] = fptype;
            memcpy(rd + 2, fp, fplen);
            return 2 + fplen;
        }
        case DNS_TYPE_TLSA: { /* usage|selector|mtype|data_hex */
            uint8_t usage = 0, sel = 0, mtype = 0;
            uint8_t data[RDATA_MAX - 3];
            int dlen = 0;
            char *sp17 = NULL;
            char *tok = strtok_r(pipe, "|", &sp17);
            if (tok)
                usage = (uint8_t) atoi(tok);
            tok = strtok_r(NULL, "|", &sp17);
            if (tok)
                sel = (uint8_t) atoi(tok);
            tok = strtok_r(NULL, "|", &sp17);
            if (tok)
                mtype = (uint8_t) atoi(tok);
            tok = strtok_r(NULL, "|", &sp17);
            if (tok)
                dlen = hex_dec(tok, data, sizeof(data));
            if (dlen < 0 || 3 + dlen > rdcap)
                return -1;
            rd[0] = usage;
            rd[1] = sel;
            rd[2] = mtype;
            memcpy(rd + 3, data, dlen);
            return 3 + dlen;
        }
        case DNS_TYPE_LOC: { /* raw hex of wire rdata */
            return hex_dec(pipe, rd, rdcap);
        }
        case DNS_TYPE_URI: { /* priority|weight|target */
            uint16_t prio = 0, weight = 0;
            char *sp18 = NULL;
            char *tok = strtok_r(pipe, "|", &sp18);
            if (tok)
                prio = (uint16_t) atoi(tok);
            tok = strtok_r(NULL, "|", &sp18);
            if (tok)
                weight = (uint16_t) atoi(tok);
            tok = strtok_r(NULL, "|", &sp18);
            if (!tok)
                tok = "";
            /* RFC 7553: priority(2)+weight(2)+target(variable, no length prefix) */
            int tlen = (int) strlen(tok);
            if (4 + tlen > rdcap)
                return -1;
            rd[0] = prio >> 8;
            rd[1] = prio & 0xFF;
            rd[2] = weight >> 8;
            rd[3] = weight & 0xFF;
            memcpy(rd + 4, tok, tlen);
            return 4 + tlen;
        }
        case DNS_TYPE_NAPTR: { /* order|pref|flags|service|regexp|replacement
                                * ENUM regexps (RFC 6116) may contain '|' as alternation;
                                * split only the first four stable fields on '|' then split
                                * regexp|replacement at the LAST '|' so the regexp is intact. */
            /* Not strtok_r: FLAGS and SERVICES can be empty (RFC 3403 4.1). */
            char *f[4], *p2 = pipe;
            for (int i = 0; i < 4; i++) {
                char *bar = strchr(p2, '|');
                if (!bar)
                    return -1;
                *bar = 0;
                f[i] = p2;
                p2 = bar + 1;
            }
            uint16_t order2 = (uint16_t) atoi(f[0]), pref2 = (uint16_t) atoi(f[1]);
            const char *flags2 = f[2], *svc2 = f[3], *re2 = p2, *repl2 = "";
            char *last_bar = strrchr(p2, '|');
            if (last_bar) {
                *last_bar = 0;
                repl2 = last_bar + 1;
            }
            if (strlen(flags2) > 255 || strlen(svc2) > 255 || strlen(re2) > 255 ||
                7 + strlen(flags2) + strlen(svc2) + strlen(re2) >= (size_t) rdcap)
                return -1; /* never cut a field short */
            int rp2 = 0;
            rd[rp2++] = order2 >> 8;
            rd[rp2++] = order2 & 0xFF;
            rd[rp2++] = pref2 >> 8;
            rd[rp2++] = pref2 & 0xFF;
            int fl = (int) strlen(flags2);
            rd[rp2++] = (uint8_t) fl;
            memcpy(rd + rp2, flags2, fl);
            rp2 += fl;
            int sl2 = (int) strlen(svc2);
            rd[rp2++] = (uint8_t) sl2;
            memcpy(rd + rp2, svc2, sl2);
            rp2 += sl2;
            int rl = (int) strlen(re2);
            rd[rp2++] = (uint8_t) rl;
            memcpy(rd + rp2, re2, rl);
            rp2 += rl;
            int nn2 = name_to_wire(repl2[0] ? repl2 : ".", rd + rp2, rdcap - rp2);
            if (nn2 <= 0)
                return -1;
            return rp2 + nn2;
        }
        case DNS_TYPE_SVCB:
        case DNS_TYPE_HTTPS: {
            /* Stored value is hex(TLV) — the ADR-003 structured SvcParams
             * encoding. Decode to the TLV blob, then emit RFC 9460 wire. */
            uint8_t tlv[RDATA_MAX];
            int tl = hex_dec(pipe, tlv, sizeof(tlv));
            if (tl < 0)
                return -1;
            return svcb_tlv_to_wire(tlv, tl, rd, rdcap);
        }
        case DNS_TYPE_ZONEMD: {
            /* Stored value is hex(TLV) — the ADR-003 structured ZONEMD encoding
             * (server-generated, see zonemd_update). Decode, then emit RFC 8976
             * Serial|Scheme|HashAlg|Digest wire. */
            uint8_t tlv[256];
            int tl = hex_dec(pipe, tlv, sizeof(tlv));
            if (tl < 0)
                return -1;
            return zonemd_tlv_to_wire(tlv, tl, rd, rdcap);
        }
        case DNS_TYPE_CSYNC: { /* serial|flags|NS,A,AAAA (comma-separated type list) */
            uint32_t serial = 0;
            uint16_t flags = 0;
            char types[256] = "";
            char *sp20 = NULL;
            char *tok = strtok_r(pipe, "|", &sp20);
            if (tok)
                serial = (uint32_t) strtoul(tok, NULL, 10);
            tok = strtok_r(NULL, "|", &sp20);
            if (tok)
                flags = (uint16_t) atoi(tok);
            tok = strtok_r(NULL, "|", &sp20);
            if (tok)
                safe_strcpy(types, tok, sizeof(types));
            return csync_encode_rdata(serial, flags, types, rd, rdcap);
        }
        default:
            return -1;
    }
}

static int ds_rdata(const char *ent, uint8_t *rd, int rdcap) {
    int keytag = 0, alg = 0, digtype = 0;
    char hex[257];
    if (sscanf(ent, "%d,%d,%d,%256[0-9a-fA-F]", &keytag, &alg, &digtype, hex) != 4 || keytag < 0 ||
        keytag > 0xFFFF || alg < 0 || alg > 0xFF || digtype < 0 || digtype > 0xFF)
        return -1;
    int dl = hex_dec(hex, rd + 4, rdcap - 4);
    if (dl <= 0)
        return -1;
    put16(rd, 0, (uint16_t) keytag);
    rd[2] = (uint8_t) alg;
    rd[3] = (uint8_t) digtype;
    return 4 + dl;
}

/* Call `fn` for every record in the value `val` of <ns>:<zone>:<type>:<name>, where ns
 * is "zone", "ddns" or "srp"; a lease gets DDNS_ZONE_TTL. The one place that knows how
 * many records a value holds, for answers, transfers and ZONEMD alike. `val` is
 * tokenised in place. Returns the number of records. */
int stored_each(const char *ns, uint16_t type, const char *name, char *val, rr_fn_t fn, void *arg) {
    uint8_t rd[RDATA_MAX];
    int n = 0, rl;
    int lease = !strcmp(ns, "ddns");
    uint32_t ttl = STORED_DEFAULT_TTL;
    char *v = val, *bar = lease ? NULL : strchr(val, '|');
    if (bar) {
        ttl = (uint32_t) strtoul(val, NULL, 10);
        v = bar + 1;
    }
    int raw = strncmp(v, STORED_RAW, sizeof(STORED_RAW) - 1) == 0;
    int many = raw || type == DNS_TYPE_A || type == DNS_TYPE_AAAA || type == DNS_TYPE_NS ||
               type == DNS_TYPE_DS;
    if (raw)
        v += sizeof(STORED_RAW) - 1;
    char *sp = NULL;
    for (char *e = many ? strtok_r(v, "|", &sp) : v; e;
         e = many ? strtok_r(NULL, "|", &sp) : NULL) {
        if (raw || (type == DNS_TYPE_TXT && !strcmp(ns, "srp")))
            rl = hex_dec(e, rd, sizeof(rd));
        else if (type == DNS_TYPE_A)
            rl = inet_pton(AF_INET, e, rd) == 1 ? 4 : -1;
        else if (type == DNS_TYPE_AAAA)
            rl = inet_pton(AF_INET6, e, rd) == 1 ? 16 : -1;
        else if (type == DNS_TYPE_NS)
            rl = name_to_wire(e, rd, sizeof(rd));
        else if (type == DNS_TYPE_DS)
            rl = ds_rdata(e, rd, sizeof(rd));
        else
            rl = stored_rdata(type, e, rd, sizeof(rd));
        if (rl <= 0)
            continue;
        fn(arg, name, type, ttl, rd, (uint16_t) rl);
        n++;
    }
    return n;
}

static int stored_set_find(const stored_set_t *t, const uint8_t *rd, uint16_t len) {
    for (int i = 0; i < t->n; i++)
        if (t->r[i].len == len && memcmp(t->r[i].rd, rd, len) == 0)
            return i;
    return -1;
}
void stored_set_add(stored_set_t *t, const uint8_t *rd, uint16_t len) {
    if (stored_set_find(t, rd, len) >= 0)
        return;
    if (!t->r || t->n == t->cap) {
        int nc = t->cap ? t->cap * 2 : 4;
        void *p = realloc(t->r, (size_t) nc * sizeof(*t->r));
        if (!p) {
            t->failed = 1;
            return;
        }
        t->r = p;
        t->cap = nc;
    }
    uint8_t *c = malloc(len ? len : 1);
    if (!c) {
        t->failed = 1;
        return;
    }
    memcpy(c, rd, len);
    t->r[t->n].rd = c;
    t->r[t->n++].len = len;
}
void stored_set_del(stored_set_t *t, const uint8_t *rd, uint16_t len) {
    int i = stored_set_find(t, rd, len);
    if (i < 0 || !t->r)
        return;
    free(t->r[i].rd);
    t->n--;
    memmove(&t->r[i], &t->r[i + 1], (size_t) (t->n - i) * sizeof(*t->r));
}
void stored_set_free(stored_set_t *t) {
    for (int i = 0; i < t->n; i++)
        free(t->r[i].rd);
    free(t->r);
    memset(t, 0, sizeof(*t));
}
/* stored_each(): add what a stored value holds, in canonical form (canon_rdata). */
void stored_set_cb(void *arg, const char *name, uint16_t type, uint32_t ttl, const uint8_t *rd,
                   uint16_t rdlen) {
    (void) name;
    stored_set_t *t = arg;
    uint8_t c[RDATA_MAX];
    int cl = canon_rdata(rd, rdlen, 0, rdlen, type, c, sizeof(c));
    t->ttl = ttl;
    if (cl >= 0)
        stored_set_add(t, c, (uint16_t) cl);
}

/* One record in the text form of its type (see stored_rdata), or -1. It may come out
 * wrong for odd values: the caller reads it back. */
static int stored_text(uint16_t type, const uint8_t *rd, int len, char *out, size_t cap) {
    char nm[256];
    int n = -1;
    switch (type) {
        case DNS_TYPE_A:
        case DNS_TYPE_AAAA:
            if (len == (type == DNS_TYPE_A ? 4 : 16) &&
                inet_ntop(type == DNS_TYPE_A ? AF_INET : AF_INET6, rd, out, (socklen_t) cap))
                n = (int) strlen(out);
            break;
        case DNS_TYPE_NS:
        case DNS_TYPE_CNAME:
        case DNS_TYPE_DNAME:
        case DNS_TYPE_PTR:
            if (name_from_wire(rd, len, 0, nm, sizeof(nm)) >= 0)
                n = snprintf(out, cap, "%s", nm);
            break;
        case DNS_TYPE_MX:
            if (len > 2 && name_from_wire(rd, len, 2, nm, sizeof(nm)) >= 0)
                n = snprintf(out, cap, "%u|%s", get16(rd, 0), nm);
            break;
        case DNS_TYPE_SRV:
            if (len > 6 && name_from_wire(rd, len, 6, nm, sizeof(nm)) >= 0)
                n = snprintf(out, cap, "%u|%u|%u|%s", get16(rd, 0), get16(rd, 2), get16(rd, 4), nm);
            break;
        case DNS_TYPE_TXT: {
            size_t o = 0;
            for (int p = 0; p < len; p += 1 + rd[p]) {
                if (p + 1 + rd[p] > len || o + rd[p] >= cap)
                    return -1;
                memcpy(out + o, rd + p + 1, rd[p]);
                o += rd[p];
            }
            out[o] = 0;
            n = (int) o;
            break;
        }
        case DNS_TYPE_CAA:
            if (len >= 2 && 2 + rd[1] <= len)
                n = snprintf(out, cap, "%u|%.*s|%.*s", rd[0], rd[1], (const char *) rd + 2,
                             len - 2 - rd[1], (const char *) rd + 2 + rd[1]);
            break;
        case DNS_TYPE_URI:
            if (len >= 4)
                n = snprintf(out, cap, "%u|%u|%.*s", get16(rd, 0), get16(rd, 2), len - 4,
                             (const char *) rd + 4);
            break;
        case DNS_TYPE_SSHFP:
        case DNS_TYPE_TLSA:
        case DNS_TYPE_DS:
        case DNS_TYPE_LOC: {
            int fix = type == DNS_TYPE_LOC     ? 0
                      : type == DNS_TYPE_SSHFP ? 2
                      : type == DNS_TYPE_DS    ? 4
                                               : 3;
            if (len < fix)
                break;
            n = type == DNS_TYPE_SSHFP  ? snprintf(out, cap, "%u|%u|", rd[0], rd[1])
                : type == DNS_TYPE_TLSA ? snprintf(out, cap, "%u|%u|%u|", rd[0], rd[1], rd[2])
                : type == DNS_TYPE_DS ? snprintf(out, cap, "%u,%u,%u,", get16(rd, 0), rd[2], rd[3])
                                      : 0;
            if ((size_t) n + 2 * (size_t) (len - fix) >= cap)
                return -1;
            hex_enc(rd + fix, len - fix, out + n);
            n += 2 * (len - fix);
            break;
        }
        case DNS_TYPE_NAPTR: {
            const char *f[3];
            int l[3], p = 4;
            for (int i = 0; i < 3; i++) {
                if (p >= len || p + 1 + rd[p] > len)
                    return -1;
                l[i] = rd[p];
                f[i] = (const char *) rd + p + 1;
                p += 1 + rd[p];
            }
            if (name_from_wire(rd, len, p, nm, sizeof(nm)) >= 0)
                n = snprintf(out, cap, "%u|%u|%.*s|%.*s|%.*s|%s", get16(rd, 0), get16(rd, 2), l[0],
                             f[0], l[1], f[1], l[2], f[2], nm[0] ? nm : ".");
            break;
        }
        default: /* SVCB, HTTPS, CSYNC: raw */
            break;
    }
    return n >= 0 && (size_t) n < cap ? n : -1;
}

/* The value to store for an RRset, malloc'd: the text form if exactly these records can
 * be read back from it, else the raw one. NULL if it is too long (or out of memory). */
char *stored_set_value(uint16_t type, const stored_set_t *t) {
    char *v = malloc(ZVAL_MAX), *copy = NULL;
    if (!v)
        return NULL;
    int many =
        type == DNS_TYPE_A || type == DNS_TYPE_AAAA || type == DNS_TYPE_NS || type == DNS_TYPE_DS;
    int o = snprintf(v, ZVAL_MAX, "%u", t->ttl), ok = many || t->n == 1;
    for (int i = 0; ok && i < t->n; i++) {
        if (o + 2 >= ZVAL_MAX) {
            ok = 0;
            break;
        }
        v[o++] = '|';
        int n = stored_text(type, t->r[i].rd, t->r[i].len, v + o, (size_t) (ZVAL_MAX - o));
        ok = n >= 0;
        o += n;
    }
    if (ok) {
        stored_set_t back = {0};
        copy = strdup(v);
        if (copy)
            stored_each("zone", type, "", copy, stored_set_cb, &back);
        ok = copy && !back.failed && back.n == t->n && back.ttl == t->ttl;
        for (int i = 0; ok && i < t->n; i++)
            ok = stored_set_find(&back, t->r[i].rd, t->r[i].len) >= 0;
        free(copy);
        stored_set_free(&back);
    }
    if (ok)
        return v;
    o = snprintf(v, ZVAL_MAX, "%u|" STORED_RAW, t->ttl);
    for (int i = 0; i < t->n; i++) {
        if (o + 2 * t->r[i].len + 2 >= ZVAL_MAX) {
            free(v);
            return NULL;
        }
        if (i)
            v[o++] = '|';
        hex_enc(t->r[i].rd, t->r[i].len, v + o);
        o += 2 * t->r[i].len;
    }
    return v;
}
