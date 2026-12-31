/* ksksig.c — see ksksig.h */
#include "ksksig.h"

#include <stdio.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/param_build.h>

#include "dns_wire.h"

#define ALG_P256 13
#define ALG_ED25519 15

int ksig_add(ksig_set_t *s, const uint8_t *rd, int len) {
    if (s->n >= KSIG_RRS_MAX || len < 1 || len > KSIG_RD_MAX)
        return -1;
    memcpy(s->rd[s->n], rd, (size_t) len);
    s->len[s->n++] = (uint16_t) len;
    return 0;
}

int ksig_add_by(ksig_set_t *s, uint8_t alg, uint16_t tag) {
    for (int i = 0; i < s->nby; i++)
        if (s->by[i].alg == alg && s->by[i].tag == tag)
            return 0;
    if (s->nby >= KSIG_BY_MAX)
        return -1;
    s->by[s->nby].alg = alg;
    s->by[s->nby++].tag = tag;
    return 0;
}

/* RFC 4034 section 6.3 */
static int rd_cmp(const ksig_set_t *s, int a, int b) {
    int n = s->len[a] < s->len[b] ? s->len[a] : s->len[b];
    int c = memcmp(s->rd[a], s->rd[b], (size_t) n);
    return c ? c : (int) s->len[a] - (int) s->len[b];
}

static void order(const ksig_set_t *s, int ord[KSIG_RRS_MAX]) {
    for (int i = 0; i < s->n; i++) {
        int j = i;
        for (; j > 0 && rd_cmp(s, ord[j - 1], i) > 0; j--)
            ord[j] = ord[j - 1];
        ord[j] = i;
    }
}

/* The name in canonical form. Length, or -1. */
static int owner_wire(const char *zone, uint8_t out[256]) {
    int n = name_to_wire(zone, out, 256);
    for (int i = 0; i < n; i++) /* no label length is a capital letter */
        if (out[i] >= 'A' && out[i] <= 'Z')
            out[i] = (uint8_t) (out[i] + 32);
    return n > 255 ? -1 : n;
}

/* The records as they are signed. Length, or -1. */
static int records(const char *zone, const ksig_set_t *s, uint8_t *out) {
    uint8_t own[256];
    int ord[KSIG_RRS_MAX], ol = owner_wire(zone, own), o = 0;
    if (ol <= 0 || s->n < 1 || s->n > KSIG_RRS_MAX)
        return -1;
    order(s, ord);
    for (int i = 0; i < s->n; i++) {
        int r = ord[i];
        if (i && rd_cmp(s, ord[i - 1], r) == 0)
            continue;
        memcpy(out + o, own, (size_t) ol);
        o += ol;
        put16(out, o, s->type);
        put16(out, o + 2, 1); /* IN */
        put32(out, o + 4, KSIG_TTL);
        put16(out, o + 8, s->len[r]);
        memcpy(out + o + 10, s->rd[r], s->len[r]);
        o += 10 + s->len[r];
    }
    return o;
}

int ksig_hash(const char *zone, const ksig_set_t *s, char hex[65]) {
    uint8_t buf[KSIG_TBS_MAX], md[EVP_MAX_MD_SIZE];
    int n = records(zone, s, buf);
    if (n < 0 || EVP_Digest(buf, (size_t) n, md, NULL, EVP_sha256(), NULL) != 1)
        return -1;
    hex_enc(md, 32, hex);
    return 0;
}

int ksig_tbs(const char *zone, const ksig_set_t *s, uint8_t alg, uint16_t tag, uint32_t inception,
             uint32_t expiry, uint8_t out[KSIG_TBS_MAX], int *hlen) {
    uint8_t own[256];
    int ol = owner_wire(zone, own), labels = 0;
    if (ol <= 0)
        return -1;
    for (int i = 0; own[i]; i += own[i] + 1)
        labels++;
    put16(out, 0, s->type);
    out[2] = alg;
    out[3] = (uint8_t) labels;
    put32(out, 4, KSIG_TTL);
    put32(out, 8, expiry);
    put32(out, 12, inception);
    put16(out, 16, tag);
    memcpy(out + 18, own, (size_t) ol);
    *hlen = 18 + ol;
    int n = records(zone, s, out + *hlen);
    return n < 0 ? -1 : *hlen + n;
}

uint32_t ksig_expiry(const uint8_t *sig) {
    return get32(sig, 8);
}

static EVP_PKEY *public_key(const uint8_t *key, int keylen) {
    if (keylen == 36 && key[3] == ALG_ED25519)
        return EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, key + 4, 32);
    if (keylen != 68 || key[3] != ALG_P256)
        return NULL;
    uint8_t pt[65] = {4};
    char group[] = "prime256v1";
    memcpy(pt + 1, key + 4, 64);
    OSSL_PARAM p[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pt, sizeof(pt)),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!c || EVP_PKEY_fromdata_init(c) != 1 ||
        EVP_PKEY_fromdata(c, &k, EVP_PKEY_PUBLIC_KEY, p) != 1)
        k = NULL;
    EVP_PKEY_CTX_free(c);
    return k;
}

int ksig_verify(const char *zone, const ksig_set_t *s, const uint8_t *key, int keylen,
                const uint8_t *sig, int siglen) {
    uint8_t tbs[KSIG_TBS_MAX];
    int hlen, n;
    if (siglen < 18 || keylen < 4)
        return 0;
    n = ksig_tbs(zone, s, key[3], dnskey_keytag(key, keylen), get32(sig, 12), get32(sig, 8), tbs,
                 &hlen);
    if (n < 0 || siglen != hlen + 64 || memcmp(tbs, sig, (size_t) hlen) != 0)
        return 0;
    const uint8_t *raw = sig + hlen;
    uint8_t der[80], *dp = der;
    int dl = 64, ok = 0, ec = key[3] == ALG_P256;
    if (ec) {
        ECDSA_SIG *es = ECDSA_SIG_new();
        BIGNUM *r = BN_bin2bn(raw, 32, NULL), *t = BN_bin2bn(raw + 32, 32, NULL);
        if (!es || !r || !t || ECDSA_SIG_set0(es, r, t) != 1) {
            BN_free(r);
            BN_free(t);
            ECDSA_SIG_free(es);
            return 0;
        }
        dl = i2d_ECDSA_SIG(es, NULL);
        dl = dl > 0 && dl <= (int) sizeof(der) ? i2d_ECDSA_SIG(es, &dp) : 0;
        ECDSA_SIG_free(es);
    }
    EVP_PKEY *k = public_key(key, keylen);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (k && c && dl > 0 && EVP_DigestVerifyInit(c, NULL, ec ? EVP_sha256() : NULL, NULL, k) == 1 &&
        EVP_DigestVerify(c, ec ? der : raw, (size_t) dl, tbs, (size_t) n) == 1)
        ok = 1;
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(k);
    return ok;
}

int ksig_cds(const char *zone, const uint8_t *key, int keylen, uint8_t out[36]) {
    uint8_t in[256 + KSIG_RD_MAX];
    int n = owner_wire(zone, in);
    if (n <= 0 || keylen < 4 || keylen > KSIG_RD_MAX)
        return -1;
    memcpy(in + n, key, (size_t) keylen);
    put16(out, 0, dnskey_keytag(key, keylen));
    out[2] = key[3];
    out[3] = 2; /* SHA-256 */
    uint8_t md[EVP_MAX_MD_SIZE];
    if (EVP_Digest(in, (size_t) (n + keylen), md, NULL, EVP_sha256(), NULL) != 1)
        return -1;
    memcpy(out + 4, md, 32);
    return 0;
}

/* v1|<time>|<zone>|<type>|<alg>/<tag>,...|<rdata in hex>,... */
int ksig_req_write(const char *zone, const ksig_set_t *s, time_t now, char *out, size_t cap) {
    char hex[2 * KSIG_RD_MAX + 1];
    int ord[KSIG_RRS_MAX];
    int n = snprintf(out, cap, "v1|%lld|%s|%u|", (long long) now, zone, s->type);
    for (int i = 0; i < s->nby && n > 0 && (size_t) n < cap; i++)
        n += snprintf(out + n, cap - (size_t) n, "%s%u/%u", i ? "," : "", s->by[i].alg,
                      s->by[i].tag);
    order(s, ord);
    for (int i = 0; i < s->n && n > 0 && (size_t) n < cap; i++) {
        hex_enc(s->rd[ord[i]], s->len[ord[i]], hex);
        n += snprintf(out + n, cap - (size_t) n, "%c%s", i ? ',' : '|', hex);
    }
    return n > 0 && (size_t) n < cap && s->n > 0 && s->nby > 0 ? n : -1;
}

/* Hex up to one of `end`; *p moves to that. Octets, or -1. */
static int hex_field(const char **p, const char *end, uint8_t *out, int cap) {
    size_t n = strcspn(*p, end);
    char tmp[2 * KSIG_RRSIG_MAX + 1];
    if (n == 0 || n % 2 || n / 2 > (size_t) cap || n >= sizeof(tmp) ||
        strspn(*p, "0123456789abcdef") < n)
        return -1;
    memcpy(tmp, *p, n);
    tmp[n] = 0;
    *p += n;
    return hex_dec(tmp, out, cap);
}

int ksig_req_read(const char *text, char zone[256], ksig_set_t *s, time_t *at) {
    long long t = 0;
    unsigned type = 0;
    int o = 0;
    memset(s, 0, sizeof(*s));
    if (strlen(text) >= KSIG_REQ_MAX ||
        sscanf(text, "v1|%lld|%255[^|]|%u|%n", &t, zone, &type, &o) != 3 || !o)
        return -1;
    const char *p = text + o;
    s->type = (uint16_t) type;
    *at = (time_t) t;
    for (;; p++) {
        unsigned alg = 0, tag = 0;
        int k = 0;
        if (sscanf(p, "%u/%u%n", &alg, &tag, &k) != 2 || alg > 255 || tag > 65535 ||
            ksig_add_by(s, (uint8_t) alg, (uint16_t) tag) != 0)
            return -1;
        p += k;
        if (*p != ',')
            break;
    }
    if (*p++ != '|')
        return -1;
    for (;; p++) {
        uint8_t rd[KSIG_RD_MAX];
        int n = hex_field(&p, ",", rd, sizeof(rd));
        if (n < 0 || ksig_add(s, rd, n) != 0)
            return -1;
        if (*p != ',')
            break;
    }
    /* one spelling only: write it again and compare */
    char again[KSIG_REQ_MAX];
    return ksig_req_write(zone, s, *at, again, sizeof(again)) > 0 && strcmp(again, text) == 0 ? 0
                                                                                              : -1;
}

int ksig_stored_next(const char **p, uint8_t out[KSIG_RRSIG_MAX]) {
    if (!**p)
        return 0;
    int n = hex_field(p, ",", out, KSIG_RRSIG_MAX);
    if (n < 18)
        return -1;
    if (**p == ',')
        (*p)++;
    return n;
}
