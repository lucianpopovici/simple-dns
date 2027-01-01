/* ksksig.h — signatures by a KSK that dnsd does not have (CLAUDE-ksk-hsm.md).
 *
 * The KSK is in an HSM. dnsd asks for a signature over a DNSKEY, CDS or CDNSKEY set of a
 * zone, tools/ksk-signer makes it, and dnsd serves what is stored:
 *
 *   dnssec:<zone>:sigreq:<hash>  sealed: what is asked (ksig_req_write)
 *   dnssec:<zone>:sig:<hash>     RRSIG rdata in hex, comma-separated
 *
 * This file has what both sides must agree on. No Valkey I/O, no private key. */
#ifndef KSKSIG_H
#define KSKSIG_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include <openssl/evp.h>

#define KSIG_TTL 3600 /* of these three sets */
#define KSIG_VALIDITY (14 * 86400)
#define KSIG_RENEW (7 * 86400)       /* renewed with this much left */
#define KSIG_REQ_MAX_AGE (2 * 86400) /* an older request is not signed */
#define KSIG_RD_MAX 68               /* a P-256 DNSKEY */
#define KSIG_RRS_MAX 8               /* two algorithms, KSK and ZSK, old and new */
#define KSIG_BY_MAX 4
#define KSIG_RRSIG_MAX 340 /* 18 + a name + 64 */
#define KSIG_STORED_MAX (KSIG_BY_MAX * (2 * KSIG_RRSIG_MAX + 1) + 1)
#define KSIG_REQ_MAX 2048

/* One RRset at the apex of a zone, and the HSM keys that have to sign it. */
typedef struct {
    uint16_t type; /* DNSKEY, CDS or CDNSKEY */
    int n;
    uint8_t rd[KSIG_RRS_MAX][KSIG_RD_MAX];
    uint16_t len[KSIG_RRS_MAX];
    int nby;
    struct {
        uint8_t alg;
        uint16_t tag;
    } by[KSIG_BY_MAX];
} ksig_set_t;

/* 0, or -1 if it is full. */
int ksig_add(ksig_set_t *s, const uint8_t *rd, int len);
int ksig_add_by(ksig_set_t *s, uint8_t alg, uint16_t tag); /* once each */

/* The name of a set: SHA-256 over owner, type, TTL and the records in canonical order. Not
 * over the signers. 0, or -1. */
int ksig_hash(const char *zone, const ksig_set_t *s, char hex[65]);

/* The text of a request, before it is sealed. Length, or -1. */
int ksig_req_write(const char *zone, const ksig_set_t *s, time_t now, char *out, size_t cap);
/* 0, or -1: not exactly what ksig_req_write makes. */
int ksig_req_read(const char *text, char zone[256], ksig_set_t *s, time_t *at);

/* What is signed: the RRSIG rdata without the signature (*hlen octets), then the records.
 * Length, or -1. */
#define KSIG_TBS_MAX (KSIG_RRSIG_MAX + KSIG_RRS_MAX * (255 + 10 + KSIG_RD_MAX))
int ksig_tbs(const char *zone, const ksig_set_t *s, uint8_t alg, uint16_t tag, uint32_t inception,
             uint32_t expiry, uint8_t out[KSIG_TBS_MAX], int *hlen);

/* 1 if this RRSIG rdata is one over the set by the key with this DNSKEY rdata. Says nothing
 * about its time. */
int ksig_verify(const char *zone, const ksig_set_t *s, const uint8_t *key, int keylen,
                const uint8_t *sig, int siglen);
uint32_t ksig_expiry(const uint8_t *sig);

/* The next RRSIG of a stored value; *p moves on. Length, 0 at the end, -1 malformed. */
int ksig_stored_next(const char **p, uint8_t out[KSIG_RRSIG_MAX]);

/* The CDS rdata (SHA-256) of a DNSKEY. 0, or -1. */
int ksig_cds(const char *zone, const uint8_t *key, int keylen, uint8_t out[36]);

#endif
