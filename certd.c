/* certd.c — certificate manager sidecar (migration Step 2, CLAUDE.md).
 *
 * Owns the ACME (RFC 8555) directory/JWS/order flow with DNS-01 challenges,
 * EST (RFC 7030) mTLS enrollment, CSR generation and renewal scheduling —
 * everything that used to live inside dns_server.c. This is deliberately the
 * only network-facing parser code outside the resolver: it talks to the CA /
 * EST server so the authoritative daemon never has to.
 *
 * Integration is entirely through Valkey (the only contract):
 *   reads   config:acme_* / config:est_*       (written by the dashboard)
 *   reads   cert:current                        (to decide renewal)
 *   writes  acme:account_key, acme:account_url  (its own namespace)
 *   writes  zone:<zone>:TXT:_acme-challenge.<domain>, and that zone's serial
 *                                               (DNS-01; deleted afterwards)
 *   writes  cert:current                        (issued cert chain + key PEM)
 *
 * dnsd watches cert:current and hot-reloads TLS + publishes TLSA itself;
 * certd never reloads anything in-process and never writes config:* or
 * other zone:* records.
 *
 * Usage: certd [--once]
 *   --once   run a single renewal check and exit (for cron / testing)
 *
 * Env: DNS_VALKEY_HOST, DNS_VALKEY_PORT, DNS_VALKEY_PASSWORD.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <signal.h>
#include <syslog.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pkcs7.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/bn.h>
#include <openssl/bio.h>

#include "dns_wire.h"
#include "secret_vk.h"
#include "sandbox.h"
#include "svc_listen.h"

#define ACME_CA_PROD "https://acme-v02.api.letsencrypt.org/directory"
#define ACME_RENEW_DAYS 30
#define HTTP_BUF 16384
#define MAX_PEM 65536
#define RENEW_CHECK_SECS 86400

/* ── Logging ─────────────────────────────────────────────────────────────── */
static void dns_log(int level, const char *fmt, ...) {
    static const char *names[] = {"EMERG",   "ALERT",  "CRIT", "ERR",
                                  "WARNING", "NOTICE", "INFO", "DEBUG"};
    char ts[32];
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tm);
    fprintf(stderr, "%s [%-6s] ", ts, level >= 0 && level <= 7 ? names[level] : "?");
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

/* ── Config / state ──────────────────────────────────────────────────────── */
static char g_valkey_host[256] = "127.0.0.1";
static int g_valkey_port = 6379;
static char g_valkey_pass[256] = "";

static char g_acme_domain[256] = "";
static char g_acme_email[256] = "";
static char g_acme_ca[512] = ACME_CA_PROD;
/* RFC 8555 §8 challenge type: "dns-01" (default) or "tls-alpn-01" (RFC 8737).
 * An IP identifier (RFC 8738) forces tls-alpn-01 regardless of this setting —
 * dns-01 has no defined meaning for the "ip" identifier type. */
static char g_acme_challenge_type[16] = "dns-01";
static int g_acme_tls_alpn_port =
    443; /* RFC 8737 fixes 443; overridable for a private CA/NAT setup */
/* RFC 8739 STAR: opt-in (default off, never on by accident — same convention
 * as doqd/eppd's own enabled flags). When on, a domain gets ONE recurrent
 * order that yields many short-lived certs over its lifetime instead of a
 * full reissuance every renewal cycle; see acme_star_tick(). */
static int g_acme_star_enabled = 0;
static int g_acme_star_lifetime_secs = 345600;     /* 4 days, the RFC's own example */
static int g_acme_star_lifetime_adjust_secs = 0;   /* RFC 8739 s4.1 "left pad"; 0 = none */
static int g_acme_star_duration_secs = 30 * 86400; /* how long ONE recurrent order spans */
static long g_acme_star_renew_before_secs = 0;     /* 0 => default to lifetime/2 at use time */
/* Populated from the CA directory's meta.auto-renewal object each time
 * acme_directory() runs; g_acme_star_supported gates whether the
 * auto-renewal order extension is even attempted. */
static long g_acme_star_min_lifetime = 0;
static long g_acme_star_max_duration = 0;
static int g_acme_star_ca_allow_get = 0;
static int g_acme_star_supported = 0;
static char g_acme_client_cert_pem[MAX_PEM] = "";
static char g_acme_client_key_pem[MAX_PEM] = "";
static char g_acme_ca_pem[MAX_PEM] = "";
static char g_est_server[512] = "";
static char g_est_domain[256] = "";
static char g_est_client_cert_pem[MAX_PEM] = "";
static char g_est_client_key_pem[MAX_PEM] = "";
static char g_est_ca_pem[MAX_PEM] = "";

/* Active certificate, mirrored from cert:current (read-only for decisions
 * and as fallback mTLS identity for EST re-enrollment). */
static char g_tls_cert_pem[MAX_PEM] = "";
static char g_tls_key_pem[MAX_PEM] = "";

static EVP_PKEY *g_acme_key = NULL;
static char g_acme_account_url[512] = "";
static char g_acme_dir_newnonce[512] = "";
static char g_acme_dir_newacct[512] = "";
static char g_acme_dir_neworder[512] = "";
static char g_acme_dir_renewalinfo[512] = ""; /* RFC 9773 ARI; empty if the CA doesn't offer it */
static char g_acme_nonce[256] = "";

static const char *cfgenv(const char *k, const char *def) {
    const char *v = getenv(k);
    return v ? v : def;
}

static void sha256(const uint8_t *in, int n, uint8_t out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx)
        return;
    unsigned int dl = 32;
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, in, n);
    EVP_DigestFinal_ex(ctx, out, &dl);
    EVP_MD_CTX_free(ctx);
}

static int json_str(const char *j, const char *key, char *out, int olen) {
    char nd[256];
    snprintf(nd, sizeof(nd), "\"%s\"", key);
    const char *p = strstr(j, nd);
    if (!p)
        return 0;
    p += strlen(nd);
    while (*p == ' ' || *p == ':' || *p == '\t' || *p == '\n')
        p++;
    if (*p != '"')
        return 0;
    p++;
    int i = 0;
    while (*p && *p != '"' && i < olen - 1) {
        if (*p == '\\' && p[1])
            p++;
        out[i++] = *p++;
    }
    out[i] = 0;
    return 1;
}

/* json_str only reads quoted-string values. RFC 8739's directory meta
 * fields (min-lifetime, max-duration) are bare JSON integers/booleans, so
 * they need their own tiny scanners rather than stretching json_str's
 * quote-based contract. */
static long json_int(const char *j, const char *key, long defval) {
    char nd[256];
    snprintf(nd, sizeof(nd), "\"%s\"", key);
    const char *p = strstr(j, nd);
    if (!p)
        return defval;
    p += strlen(nd);
    while (*p == ' ' || *p == ':' || *p == '\t' || *p == '\n')
        p++;
    char *end;
    long v = strtol(p, &end, 10);
    return end != p ? v : defval;
}
static int json_bool(const char *j, const char *key, int defval) {
    char nd[256];
    snprintf(nd, sizeof(nd), "\"%s\"", key);
    const char *p = strstr(j, nd);
    if (!p)
        return defval;
    p += strlen(nd);
    while (*p == ' ' || *p == ':' || *p == '\t' || *p == '\n')
        p++;
    if (!strncmp(p, "true", 4))
        return 1;
    if (!strncmp(p, "false", 5))
        return 0;
    return defval;
}

/* ── Valkey — thin wrappers over the shared libdnswire RESP client (see
 * dns_wire.h: vkc_connect_to/vkc_ensure_to/vkc_cmd). certd used to carry its
 * own copy (same shape as dns_server.c's, minus the RFC 8767 stale-shadow
 * keys certd doesn't own); repointed at the shared version so a parser fix
 * only has to happen once. ──────────────────────────────────────────────── */
static vkc_conn_t vk = {.fd = -1};
static pthread_mutex_t g_vk_mutex = PTHREAD_MUTEX_INITIALIZER;

__attribute__((warn_unused_result)) static int vk_set(const char *key, const char *val,
                                                      uint32_t ttl) {
    pthread_mutex_lock(&g_vk_mutex);
    if (vkc_ensure_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        return 0;
    }
    vkc_reply_t r;
    int ok;
    if (ttl > 0) {
        char ts[32];
        snprintf(ts, sizeof(ts), "%u", ttl);
        ok = vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 5, "SET", key,
                         val, "EX", ts);
    } else
        ok = vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 3, "SET", key,
                         val);
    if (ok < 0) {
        vkc_drop(&vk);
        pthread_mutex_unlock(&g_vk_mutex);
        return 0;
    }
    pthread_mutex_unlock(&g_vk_mutex);
    return r.type == 0;
}
static int vk_get(const char *key, char *out, int olen) {
    pthread_mutex_lock(&g_vk_mutex);
    if (vkc_ensure_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        return 0;
    }
    vkc_reply_t r;
    if (vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 2, "GET", key) < 0) {
        vkc_drop(&vk);
        pthread_mutex_unlock(&g_vk_mutex);
        return 0;
    }
    pthread_mutex_unlock(&g_vk_mutex);
    if (r.type != 2)
        return 0;
    safe_strcpy(out, r.str, olen);
    return 1;
}
/* Read a secret, sealed or not (secret_vk.h): 1 found, 0 absent, negative = cannot
 * be read or opened, which must never be taken for absent. */
static int vk_get_secret(const char *key, char *out, size_t olen) {
    sec_vk_t v = {&vk, &g_vk_mutex, g_valkey_host, g_valkey_port, g_valkey_pass, dns_log};
    return sec_vk_get(&v, key, out, olen, NULL);
}
static int vk_set_secret(const char *key, const char *plain) {
    sec_vk_t v = {&vk, &g_vk_mutex, g_valkey_host, g_valkey_port, g_valkey_pass, dns_log};
    return sec_vk_set(&v, key, plain) == SEC_READ_OK;
}
/* Could a secret be stored under this name now? Asked before a certificate is ordered:
 * one that cannot be stored is lost, and counts against the CA's rate limit. */
static int secret_storable(const char *key) {
    sec_vk_t v = {&vk, &g_vk_mutex, g_valkey_host, g_valkey_port, g_valkey_pass, dns_log};
    char probe[256];
    return sec_vk_prepare(&v, key, "x", 0, probe, sizeof(probe)) == SEC_READ_OK;
}
static int vk_del(const char *key) {
    pthread_mutex_lock(&g_vk_mutex);
    if (vkc_ensure_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        return 0;
    }
    vkc_reply_t r;
    if (vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 2, "DEL", key) < 0) {
        vkc_drop(&vk);
        pthread_mutex_unlock(&g_vk_mutex);
        return 0;
    }
    pthread_mutex_unlock(&g_vk_mutex);
    return r.type == 3 ? (int) r.integer : 0;
}
/* CSA-KEY-002: a Valkey that was emptied, or is another one, is not an empty one.
 * DNS_STORE_ID names the one to expect; else it is the first one seen. */
static char g_store_id[VKC_STORE_IDLEN] = "";
static int store_lost(void) {
    pthread_mutex_lock(&g_vk_mutex);
    int rc = vkc_store_check(g_store_id, &vk, g_valkey_host, g_valkey_port, g_valkey_pass);
    pthread_mutex_unlock(&g_vk_mutex);
    if (rc == 0)
        dns_log(LOG_ERR, "[Store] this Valkey does not have the data of store %s: not renewing\n",
                g_store_id);
    return rc == 0;
}
static int store_open(void) {
    safe_strcpy(g_store_id, cfgenv("DNS_STORE_ID", ""), sizeof(g_store_id));
    return store_lost() ? -1 : 0;
}
/* Only needed for the CAA pre-flight check's zone_table:* scan — mirrors
 * eppd's own vk_list_keys exactly (same shared vkc_ client, same shape).
 * SCAN cursor loop (ADR-004), not a blocking KEYS. */
static int vk_list_keys(const char *pattern, char out[][256], int maxkeys) {
    pthread_mutex_lock(&g_vk_mutex);
    if (vkc_ensure_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        return -1;
    }
    int n = vkc_scan_keys(&vk, pattern, out, maxkeys);
    pthread_mutex_unlock(&g_vk_mutex);
    return n;
}

/* ── EC helpers (P-256 JWK + ECDSA raw signatures for JWS) ───────────────── */
static int ec_pub_xy(EVP_PKEY *k, uint8_t xy[64]) {
    BIGNUM *x = NULL, *y = NULL;
    if (EVP_PKEY_get_bn_param(k, "qx", &x) != 1)
        return 0;
    if (EVP_PKEY_get_bn_param(k, "qy", &y) != 1) {
        BN_free(x);
        return 0;
    }
    BN_bn2binpad(x, xy, 32);
    BN_bn2binpad(y, xy + 32, 32);
    BN_free(x);
    BN_free(y);
    return 1;
}
static int ecdsa_der_to_raw(const uint8_t *der, int dl, uint8_t raw[64]) {
    const uint8_t *p = der;
    ECDSA_SIG *s = d2i_ECDSA_SIG(NULL, &p, (long) dl);
    if (!s)
        return 0;
    const BIGNUM *r, *sg;
    ECDSA_SIG_get0(s, &r, &sg);
    BN_bn2binpad(r, raw, 32);
    BN_bn2binpad(sg, raw + 32, 32);
    ECDSA_SIG_free(s);
    return 1;
}

/* ── cert:current handling ───────────────────────────────────────────────── */
/* Split one PEM blob into cert chain + private key (same logic as dnsd's
 * watcher; the blob is the cert:current contract format). */
/* cert_current_split lives in libdnswire (dns_wire.c) — shared with dnsd,
 * apid, and mdnsd so the cert:current parsing exists once. */

/* Refresh the local mirror of the active cert from cert:current. -1 if that cannot
 * be read or opened: there may well be a certificate, so do not order another. */
static int cert_current_load(void) {
    static char blob[MAX_PEM];
    int got = vk_get_secret("cert:current", blob, sizeof(blob));
    if (got < 0)
        return -1;
    if (!got || !blob[0])
        return 0;
    static char cert[MAX_PEM], key[MAX_PEM];
    if (cert_current_split(blob, cert, sizeof(cert), key, sizeof(key)) < 0)
        return 0;
    safe_strcpy(g_tls_cert_pem, cert, sizeof(g_tls_cert_pem));
    safe_strcpy(g_tls_key_pem, key, sizeof(g_tls_key_pem));
    return 0;
}

/* cert_post_issue — publish an issued certificate.
 * Writes cert chain + key as one blob to cert:current; dnsd watches that key,
 * hot-reloads TLS and publishes TLSA + NOTIFY itself. certd intentionally
 * writes nothing else (no config:*, no zone:* except the DNS-01 TXT). */
static void cert_post_issue(const char *domain, const char *cert_pem, const char *key_pem) {
    static char blob[2 * MAX_PEM];
    snprintf(blob, sizeof(blob), "%s%s%s", cert_pem,
             cert_pem[strlen(cert_pem) - 1] == '\n' ? "" : "\n", key_pem);
    int stored = vk_set_secret("cert:current", blob);
    /* A certificate that is not stored is lost, and counts against the CA's rate
     * limit: outlast a restart or a failover of Valkey. */
    for (int i = 0; i < 12 && !stored; i++) {
        dns_log(LOG_WARNING, "[PKI] cannot store the new certificate, trying again\n");
        sleep(5);
        stored = vk_set_secret("cert:current", blob);
    }
    OPENSSL_cleanse(blob, sizeof(blob));
    if (!stored) {
        dns_log(LOG_ERR, "[PKI] Failed to write cert:current\n");
        return;
    }
    safe_strcpy(g_tls_cert_pem, cert_pem, sizeof(g_tls_cert_pem));
    safe_strcpy(g_tls_key_pem, key_pem, sizeof(g_tls_key_pem));
    dns_log(LOG_NOTICE, "[PKI] cert:current updated for %s\n", domain);
}

/* ── HTTPS client (optionally mTLS) ──────────────────────────────────────── */
/* Bind the expected peer identity so the handshake fails on a cert that does not
 * match `host` (CSA-TLS-002). SSL_set_tlsext_host_name() only sets SNI; identity
 * is checked via set1_host (DNS) or set1_ip (IP literal). */
static void tls_verify_peer_name(SSL *ssl, const char *host) {
    X509_VERIFY_PARAM *vp = SSL_get0_param(ssl);
    X509_VERIFY_PARAM_set_hostflags(vp, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    unsigned char addr[16];
    if (inet_pton(AF_INET, host, addr) == 1 || inet_pton(AF_INET6, host, addr) == 1)
        X509_VERIFY_PARAM_set1_ip_asc(vp, host);
    else
        X509_VERIFY_PARAM_set1_host(vp, host, 0);
}

static char *https_req_mtls(const char *host, int port, const char *method, const char *path,
                            const char *body, const char *client_cert_pem,
                            const char *client_key_pem, const char *server_ca_pem,
                            const char *content_type, int *code, char *resp_hdrs, int hl) {
    char portstr[8];
    snprintf(portstr, sizeof(portstr), "%d", port);
    struct addrinfo hints = {0}, *res;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, portstr, &hints, &res) != 0)
        return NULL;
    int fd = socket(res->ai_family, res->ai_socktype, 0);
    if (fd < 0) {
        freeaddrinfo(res);
        return NULL;
    }
    struct timeval tv = {.tv_sec = 20};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd);
        freeaddrinfo(res);
        return NULL;
    }
    freeaddrinfo(res);
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    if (!cctx) {
        close(fd);
        return NULL;
    }
    if (server_ca_pem && server_ca_pem[0]) {
        X509_STORE *st = SSL_CTX_get_cert_store(cctx);
        BIO *bca = BIO_new_mem_buf(server_ca_pem, -1);
        X509 *cx;
        while ((cx = PEM_read_bio_X509(bca, NULL, NULL, NULL)) != NULL) {
            X509_STORE_add_cert(st, cx);
            X509_free(cx);
        }
        BIO_free(bca);
    } else {
        SSL_CTX_set_default_verify_paths(cctx);
    }
    /* Verify the CA chain on BOTH paths (CSA-TLS-001): previously SSL_VERIFY_PEER
     * was set only when an explicit CA PEM was configured, so the normal
     * system-trust path (public ACME CA) accepted ANY certificate. */
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    if (client_cert_pem && client_cert_pem[0] && client_key_pem && client_key_pem[0]) {
        BIO *bc = BIO_new_mem_buf(client_cert_pem, -1);
        X509 *cc = PEM_read_bio_X509_AUX(bc, NULL, NULL, NULL);
        if (cc) {
            SSL_CTX_use_certificate(cctx, cc);
            X509_free(cc);
        }
        X509 *ci;
        while ((ci = PEM_read_bio_X509(bc, NULL, NULL, NULL)) != NULL)
            SSL_CTX_add_extra_chain_cert(cctx, ci);
        BIO_free(bc);
        BIO *bk = BIO_new_mem_buf(client_key_pem, -1);
        EVP_PKEY *ck = PEM_read_bio_PrivateKey(bk, NULL, NULL, NULL);
        BIO_free(bk);
        if (ck) {
            SSL_CTX_use_PrivateKey(cctx, ck);
            EVP_PKEY_free(ck);
        }
        if (!SSL_CTX_check_private_key(cctx)) {
            dns_log(LOG_ERR, "[PKI] mTLS cert/key mismatch\n");
            SSL_CTX_free(cctx);
            close(fd);
            return NULL;
        }
    }
    SSL *ssl = SSL_new(cctx);
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, host);
    tls_verify_peer_name(ssl, host);
    if (SSL_connect(ssl) <= 0) {
        dns_log(LOG_ERR, "[PKI] TLS handshake/verify to %s:%d failed\n", host, port);
        SSL_free(ssl);
        SSL_CTX_free(cctx);
        close(fd);
        return NULL;
    }
    char req[HTTP_BUF];
    int rp = 0;
    rp += snprintf(req + rp, sizeof(req) - rp,
                   "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: dns-server/2.0\r\nAccept: */*\r\n",
                   method, path, host);
    if (body) {
        const char *ct = content_type ? content_type : "application/jose+json";
        rp += snprintf(req + rp, sizeof(req) - rp,
                       "Content-Type: %s\r\nContent-Length: %zu\r\n\r\n%s", ct, strlen(body), body);
    } else {
        rp += snprintf(req + rp, sizeof(req) - rp, "Connection: close\r\n\r\n");
    }
    SSL_write(ssl, req, rp);
    char *rbuf = malloc(HTTP_BUF);
    if (!rbuf) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        SSL_CTX_free(cctx);
        close(fd);
        return NULL;
    }
    int rtotal = 0, cap = HTTP_BUF;
    for (;;) {
        if (rtotal >= cap - 1) {
            char *nbuf = realloc(rbuf, cap * 2);
            if (!nbuf) {
                break;
            }
            rbuf = nbuf;
            cap *= 2;
        }
        int n = SSL_read(ssl, rbuf + rtotal, cap - rtotal - 1);
        if (n <= 0)
            break;
        rtotal += n;
    }
    rbuf[rtotal] = 0;
    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(cctx);
    close(fd);
    *code = 0;
    sscanf(rbuf, "HTTP/1.%*c %d", code);
    char *sep = strstr(rbuf, "\r\n\r\n");
    if (!sep) {
        free(rbuf);
        return NULL;
    }
    if (resp_hdrs && hl > 0) {
        int nn = (int) (sep - rbuf);
        if (nn >= hl)
            nn = hl - 1;
        memcpy(resp_hdrs, rbuf, nn);
        resp_hdrs[nn] = 0;
    }
    char *ret = strdup(sep + 4);
    free(rbuf);
    if (!ret)
        return NULL;
    return ret;
}

static int hdr_val(const char *h, const char *k, char *out, int olen) {
    char nd[256];
    snprintf(nd, sizeof(nd), "%s:", k);
    const char *p = strcasestr(h, nd);
    if (!p)
        return 0;
    p += strlen(nd);
    while (*p == ' ')
        p++;
    int i = 0;
    while (*p && *p != '\r' && *p != '\n' && i < olen - 1)
        out[i++] = *p++;
    out[i] = 0;
    return 1;
}
static void parse_url(const char *url, char *host, int *port, char *path, int plen) {
    *port = 443;
    strcpy(path, "/");
    const char *p = url;
    if (strncmp(p, "https://", 8) == 0)
        p += 8;
    else if (strncmp(p, "http://", 7) == 0) {
        p += 7;
        *port = 80;
    }
    const char *sl = strchr(p, '/');
    int hl = sl ? (int) (sl - p) : (int) strlen(p);
    memcpy(host, p, hl);
    host[hl] = 0;
    if (sl)
        safe_strcpy(path, sl, plen);
    char *col = strchr(host, ':');
    if (col) {
        *port = atoi(col + 1);
        *col = 0;
    }
}

/* ── ACME client (RFC 8555) ──────────────────────────────────────────────── */
static void acme_jwk(EVP_PKEY *k, char *out, int olen) {
    uint8_t xy[64];
    if (!ec_pub_xy(k, xy)) {
        snprintf(out, olen, "{}");
        return;
    }
    char xb[64], yb[64];
    b64url_enc(xy, 32, xb, sizeof(xb));
    b64url_enc(xy + 32, 32, yb, sizeof(yb));
    snprintf(out, olen, "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"%s\",\"y\":\"%s\"}", xb, yb);
}
static void acme_thumbprint(EVP_PKEY *k, char *out, int olen) {
    char jwk[512];
    acme_jwk(k, jwk, sizeof(jwk));
    uint8_t h32[32];
    sha256((uint8_t *) jwk, strlen(jwk), h32);
    b64url_enc(h32, 32, out, olen);
}
static char *acme_jws(EVP_PKEY *key, const char *url, const char *nonce, const char *payload) {
    char hj[1024];
    if (g_acme_account_url[0])
        snprintf(hj, sizeof(hj),
                 "{\"alg\":\"ES256\",\"nonce\":\"%s\",\"url\":\"%s\",\"kid\":\"%s\"}", nonce, url,
                 g_acme_account_url);
    else {
        char jwk[512];
        acme_jwk(key, jwk, sizeof(jwk));
        snprintf(hj, sizeof(hj), "{\"alg\":\"ES256\",\"nonce\":\"%s\",\"url\":\"%s\",\"jwk\":%s}",
                 nonce, url, jwk);
    }
    char hb[1024], pb[4096];
    b64url_enc((uint8_t *) hj, strlen(hj), hb, sizeof(hb));
    if (payload)
        b64url_enc((uint8_t *) payload, strlen(payload), pb, sizeof(pb));
    else
        strcpy(pb, "");
    char si[8192];
    snprintf(si, sizeof(si), "%s.%s", hb, pb);
    /* Fail closed: with no key, or a failed init, the update/final calls
     * would run on an unset context (a NULL method call). */
    EVP_MD_CTX *mc = key ? EVP_MD_CTX_new() : NULL;
    if (!mc || EVP_DigestSignInit(mc, NULL, EVP_sha256(), NULL, key) != 1 ||
        EVP_DigestSignUpdate(mc, si, strlen(si)) != 1) {
        EVP_MD_CTX_free(mc);
        dns_log(LOG_ERR, "[ACME] cannot sign the request (no account key?)\n");
        return NULL;
    }
    size_t sl = 0;
    if (EVP_DigestSignFinal(mc, NULL, &sl) != 1 || sl == 0) {
        EVP_MD_CTX_free(mc);
        return NULL; /* never send an unsigned body in place of a JWS */
    }
    uint8_t *der = malloc(sl);
    if (!der) {
        EVP_MD_CTX_free(mc);
        return NULL;
    }
    if (EVP_DigestSignFinal(mc, der, &sl) != 1) {
        EVP_MD_CTX_free(mc);
        free(der);
        return NULL;
    }
    EVP_MD_CTX_free(mc);
    uint8_t raw[64];
    ecdsa_der_to_raw(der, sl, raw);
    free(der);
    char sb[256];
    b64url_enc(raw, 64, sb, sizeof(sb));
    char *jws = malloc(HTTP_BUF);
    if (!jws)
        return NULL;
    snprintf(jws, HTTP_BUF, "{\"protected\":\"%s\",\"payload\":\"%s\",\"signature\":\"%s\"}", hb,
             pb, sb);
    return jws;
}
static int acme_nonce_fetch(const char *host, int port) {
    char path[512];
    int p2;
    char h2[256];
    parse_url(g_acme_dir_newnonce, h2, &p2, path, sizeof(path));
    char hdrs[4096] = {0};
    int code = 0;
    /* Same trust settings as acme_post: a private ACME CA (config:acme_ca_pem)
     * failed verification here, so every JWS went out with an empty nonce. */
    char *b = https_req_mtls(
        h2, p2, "HEAD", path, NULL, g_acme_client_cert_pem[0] ? g_acme_client_cert_pem : NULL,
        g_acme_client_key_pem[0] ? g_acme_client_key_pem : NULL,
        g_acme_ca_pem[0] ? g_acme_ca_pem : NULL, NULL, &code, hdrs, sizeof(hdrs));
    free(b);
    hdr_val(hdrs, "Replay-Nonce", g_acme_nonce, sizeof(g_acme_nonce));
    return g_acme_nonce[0] ? 0 : -1;
    (void) host;
    (void) port;
}
/* Load the ACME account key from acme:account_key, or create and persist a
 * new P-256 key. Every signed request needs it: a fresh `certd --once` whose
 * STAR refresh or cancel ran acme_post before anything loaded the key used to
 * sign with a NULL key and crash. Returns 0, or -1 if no key is available. */
static int acme_account_key_ensure(void) {
    if (g_acme_key)
        return 0;
    char pem[MAX_PEM] = {0};
    int got = vk_get_secret("acme:account_key", pem, sizeof(pem));
    if (got == 1) {
        static char nopass[1] = ""; /* an encrypted PEM fails instead of prompting */
        BIO *b = BIO_new_mem_buf(pem, -1);
        g_acme_key = b ? PEM_read_bio_PrivateKey(b, NULL, NULL, nopass) : NULL;
        BIO_free(b);
    }
    OPENSSL_cleanse(pem, sizeof(pem));
    if (g_acme_key)
        return 0;
    /* Only a key that does not exist is created. Replacing one that merely could
     * not be read would lose the ACME account (CSA-KEY-001). */
    if (got != 0) {
        dns_log(LOG_ERR,
                got < 0 ? "[ACME] cannot read or open acme:account_key — not creating another\n"
                        : "[ACME] acme:account_key is not a usable private key — left as it is; "
                          "restore it, or delete it to register a new account\n");
        return -1;
    }
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!kctx || EVP_PKEY_keygen_init(kctx) != 1 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) != 1 ||
        EVP_PKEY_keygen(kctx, &g_acme_key) != 1) {
        EVP_PKEY_CTX_free(kctx);
        dns_log(LOG_ERR, "[ACME] cannot create an account key\n");
        return -1;
    }
    EVP_PKEY_CTX_free(kctx);
    BIO *b = BIO_new(BIO_s_mem());
    int stored = 0;
    if (b && PEM_write_bio_PrivateKey(b, g_acme_key, NULL, NULL, 0, NULL, NULL) == 1) {
        char *pp;
        long pl = BIO_get_mem_data(b, &pp);
        char p2[MAX_PEM];
        int nn = (int) (pl < MAX_PEM - 1 ? pl : MAX_PEM - 1);
        memcpy(p2, pp, nn);
        p2[nn] = 0;
        stored = vk_set_secret("acme:account_key", p2);
        OPENSSL_cleanse(p2, sizeof(p2));
    }
    BIO_free(b);
    if (!stored) { /* used now, it would leave an account that nobody has the key of */
        EVP_PKEY_free(g_acme_key);
        g_acme_key = NULL;
        dns_log(LOG_ERR, "[ACME] cannot store a new account key — not using it\n");
        return -1;
    }
    return 0;
}

static int acme_directory(const char *host, int port);

static char *acme_post(const char *url, const char *payload, const char *host, int port, int *code,
                       char *rh, int rhl) {
    if (acme_account_key_ensure() != 0)
        return NULL;
    /* A fresh `certd --once` doing a STAR refresh/cancel has not read the
     * directory yet: without newNonce there is no nonce to sign with. */
    if (!g_acme_dir_newnonce[0] && acme_directory(host, port) != 0)
        return NULL;
    if (acme_nonce_fetch(host, port) != 0) {
        dns_log(LOG_ERR, "[ACME] no Replay-Nonce from %s — not sending the request\n",
                g_acme_dir_newnonce);
        return NULL;
    }
    char *jws = acme_jws(g_acme_key, url, g_acme_nonce, payload);
    if (!jws)
        return NULL;
    char path[512];
    int p2;
    char h2[256];
    parse_url(url, h2, &p2, path, sizeof(path));
    char *body = https_req_mtls(h2, p2, "POST", path, jws,
                                g_acme_client_cert_pem[0] ? g_acme_client_cert_pem : NULL,
                                g_acme_client_key_pem[0] ? g_acme_client_key_pem : NULL,
                                g_acme_ca_pem[0] ? g_acme_ca_pem : NULL, NULL, code, rh, rhl);
    free(jws);
    hdr_val(rh, "Replay-Nonce", g_acme_nonce, sizeof(g_acme_nonce));
    return body;
}
static int acme_directory(const char *host, int port) {
    char path[512];
    int p2;
    char h2[256];
    parse_url(g_acme_ca, h2, &p2, path, sizeof(path));
    char hdrs[4096] = {0};
    int code = 0;
    char *body = https_req_mtls(
        h2, p2, "GET", path, NULL, g_acme_client_cert_pem[0] ? g_acme_client_cert_pem : NULL,
        g_acme_client_key_pem[0] ? g_acme_client_key_pem : NULL,
        g_acme_ca_pem[0] ? g_acme_ca_pem : NULL, NULL, &code, hdrs, sizeof(hdrs));
    if (!body || code != 200) {
        free(body);
        return -1;
    }
    json_str(body, "newNonce", g_acme_dir_newnonce, sizeof(g_acme_dir_newnonce));
    json_str(body, "newAccount", g_acme_dir_newacct, sizeof(g_acme_dir_newacct));
    json_str(body, "newOrder", g_acme_dir_neworder, sizeof(g_acme_dir_neworder));
    g_acme_dir_renewalinfo[0] = 0;
    json_str(body, "renewalInfo", g_acme_dir_renewalinfo, sizeof(g_acme_dir_renewalinfo));
    /* RFC 8739 STAR capability discovery: meta.auto-renewal.{min-lifetime,
     * max-duration} are both required if the CA supports it at all;
     * allow-certificate-get is optional (defaults to authenticated
     * POST-as-GET only). */
    g_acme_star_min_lifetime = json_int(body, "min-lifetime", 0);
    g_acme_star_max_duration = json_int(body, "max-duration", 0);
    g_acme_star_ca_allow_get = json_bool(body, "allow-certificate-get", 0);
    g_acme_star_supported = g_acme_star_min_lifetime > 0 && g_acme_star_max_duration > 0;
    free(body);
    dns_log(LOG_NOTICE, "[ACME] Directory OK\n");
    (void) host;
    (void) port;
    return 0;
}

/* RFC 8738 — an ACME identifier is either "dns" (a name) or "ip" (an address
 * literal). is_ip_literal drives that split everywhere an identifier value
 * is used: the order request, the CSR/challenge-cert SAN, and (since dns-01
 * has no defined meaning for the "ip" type) the forced challenge type. */
static int is_ip_literal(const char *s) {
    unsigned char buf[16];
    return inet_pton(AF_INET, s, buf) == 1 || inet_pton(AF_INET6, s, buf) == 1;
}

/* Shared SAN builder — one identifier, DNS or IP, used by both the real CSR
 * and the ephemeral TLS-ALPN-01 challenge cert (RFC 8737/8738). */
static X509_EXTENSION *make_san_ext(const char *value, int is_ip) {
    char san[512];
    snprintf(san, sizeof(san), "%s:%s", is_ip ? "IP" : "DNS", value);
    return X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
}

/* make_csr_der — PKCS#10 DER with CN=<value> and a single SAN entry (DNS or
 * IP per RFC 8738). */
static uint8_t *make_csr_der(const char *value, int is_ip, EVP_PKEY **dkout, int *derlen) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY_keygen_init(kctx);
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1);
    EVP_PKEY *dk = NULL;
    EVP_PKEY_keygen(kctx, &dk);
    EVP_PKEY_CTX_free(kctx);
    if (!dk) {
        *dkout = NULL;
        return NULL;
    }
    *dkout = dk;
    X509_REQ *req = X509_REQ_new();
    X509_REQ_set_pubkey(req, dk);
    X509_NAME *nm = X509_REQ_get_subject_name(req);
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (unsigned char *) value, -1, -1, 0);
    STACK_OF(X509_EXTENSION) *exts = sk_X509_EXTENSION_new_null();
    X509_EXTENSION *ext = make_san_ext(value, is_ip);
    if (ext)
        sk_X509_EXTENSION_push(exts, ext);
    X509_REQ_add_extensions(req, exts);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    X509_REQ_sign(req, dk, EVP_sha256());
    int n = i2d_X509_REQ(req, NULL);
    if (n <= 0) {
        X509_REQ_free(req);
        EVP_PKEY_free(dk);
        *dkout = NULL;
        return NULL;
    }
    uint8_t *der = malloc((size_t) n);
    if (!der) {
        X509_REQ_free(req);
        EVP_PKEY_free(dk);
        *dkout = NULL;
        return NULL;
    }
    uint8_t *p = der;
    i2d_X509_REQ(req, (unsigned char **) &p);
    X509_REQ_free(req);
    *derlen = n;
    return der;
}

static char *acme_gen_csr(const char *value, int is_ip, EVP_PKEY **dkout) {
    int derlen = 0;
    uint8_t *der = make_csr_der(value, is_ip, dkout, &derlen);
    if (!der)
        return NULL;
    char *cb64 = malloc((size_t) derlen * 2 + 4);
    if (!cb64) {
        free(der);
        EVP_PKEY_free(*dkout);
        *dkout = NULL;
        return NULL;
    }
    b64url_enc(der, derlen, cb64, (int) ((size_t) derlen * 2 + 4));
    free(der);
    return cb64;
}

/* ── RFC 8737: TLS-ALPN-01 challenge ─────────────────────────────────────── */
#define ACME_TLS_ALPN_PROTO "acme-tls/1"
#define OID_ACME_IDENTIFIER "1.3.6.1.5.5.7.1.31"

/* RFC 8737 §3: a critical id-pe-acmeIdentifier extension whose value is a DER
 * OCTET STRING wrapping the 32-byte SHA-256 "acmeValidation" digest (the same
 * SHA-256(keyAuthorization) digest dns-01 base64url-encodes into its TXT
 * record — computed once in acme_issue and passed in raw here). */
static X509_EXTENSION *make_acme_identifier_ext(const uint8_t hash32[32]) {
    ASN1_OCTET_STRING *inner = ASN1_OCTET_STRING_new();
    if (!inner)
        return NULL;
    if (!ASN1_OCTET_STRING_set(inner, hash32, 32)) {
        ASN1_OCTET_STRING_free(inner);
        return NULL;
    }
    int ilen = i2d_ASN1_OCTET_STRING(inner, NULL);
    unsigned char *ibuf = ilen > 0 ? malloc((size_t) ilen) : NULL;
    if (!ibuf) {
        ASN1_OCTET_STRING_free(inner);
        return NULL;
    }
    unsigned char *pp = ibuf;
    i2d_ASN1_OCTET_STRING(inner, &pp);
    ASN1_OCTET_STRING_free(inner);
    ASN1_OCTET_STRING *extval = ASN1_OCTET_STRING_new();
    if (!extval || !ASN1_OCTET_STRING_set(extval, ibuf, ilen)) {
        free(ibuf);
        if (extval)
            ASN1_OCTET_STRING_free(extval);
        return NULL;
    }
    free(ibuf);
    ASN1_OBJECT *obj = OBJ_txt2obj(OID_ACME_IDENTIFIER, 1);
    X509_EXTENSION *ext =
        obj ? X509_EXTENSION_create_by_OBJ(NULL, obj, 1 /* critical */, extval) : NULL;
    if (obj)
        ASN1_OBJECT_free(obj);
    ASN1_OCTET_STRING_free(extval);
    return ext;
}

/* Ephemeral, self-signed challenge certificate: a fresh EC P-256 key, a SAN
 * matching the identifier under validation, and the acmeIdentifier extension
 * above. Never touches the real server key/cert:current — the key and cert
 * are discarded the moment the challenge window closes (tlsalpn01_stop). */
static int tlsalpn01_make_cert(const char *value, int is_ip, const uint8_t hash32[32],
                               X509 **out_cert, EVP_PKEY **out_key) {
    *out_cert = NULL;
    *out_key = NULL;
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!kctx)
        return -1;
    EVP_PKEY_keygen_init(kctx);
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1);
    EVP_PKEY *key = NULL;
    EVP_PKEY_keygen(kctx, &key);
    EVP_PKEY_CTX_free(kctx);
    if (!key)
        return -1;
    X509 *cert = X509_new();
    if (!cert) {
        EVP_PKEY_free(key);
        return -1;
    }
    ASN1_INTEGER_set(X509_get_serialNumber(cert), (long) time(NULL));
    X509_gmtime_adj(X509_get_notBefore(cert), -60);
    X509_gmtime_adj(X509_get_notAfter(cert), 300);
    X509_set_pubkey(cert, key);
    X509_NAME *nm = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (unsigned char *) value, -1, -1, 0);
    X509_set_issuer_name(cert, nm);
    X509_EXTENSION *san = make_san_ext(value, is_ip);
    X509_EXTENSION *acid = make_acme_identifier_ext(hash32);
    if (!san || !acid) {
        if (san)
            X509_EXTENSION_free(san);
        if (acid)
            X509_EXTENSION_free(acid);
        X509_free(cert);
        EVP_PKEY_free(key);
        return -1;
    }
    X509_add_ext(cert, san, -1);
    X509_add_ext(cert, acid, -1);
    X509_EXTENSION_free(san);
    X509_EXTENSION_free(acid);
    if (!X509_sign(cert, key, EVP_sha256())) {
        X509_free(cert);
        EVP_PKEY_free(key);
        return -1;
    }
    *out_cert = cert;
    *out_key = key;
    return 0;
}

typedef struct {
    int fd[SVC_ADDR_MAX];
    int nfd;
    volatile int stop;
    SSL_CTX *ctx;
} tlsalpn01_listener_t;

/* RFC 8737 §3: the server MUST negotiate the "acme-tls/1" ALPN protocol and
 * MUST NOT negotiate anything else on this listener. Our server-side
 * preference list contains only that one protocol, so SSL_select_next_proto
 * can never pick anything else — a client that didn't offer it gets
 * OPENSSL_NPN_NO_OVERLAP and the handshake is aborted. */
static int tlsalpn01_alpn_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                             const unsigned char *in, unsigned int inlen, void *arg) {
    (void) ssl;
    (void) arg;
    /* Protocol-list format: a 1-byte length prefix followed by the bytes
     * (same wire format the client's offered list arrives in as in/inlen).
     * The literal-concatenation split below keeps the octal length escape
     * ("\012" == 10 == strlen(ACME_TLS_ALPN_PROTO)) in its own string
     * literal so it can't absorb the following letters as more octal
     * digits. */
    static const unsigned char proto[] = "\012" ACME_TLS_ALPN_PROTO;
    if (SSL_select_next_proto((unsigned char **) out, outlen, proto, sizeof(proto) - 1, in,
                              inlen) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    return SSL_TLSEXT_ERR_OK;
}

/* Accept loop: handshake-only, no application data (RFC 8737 §3) — the CA's
 * validator proves possession purely by completing the TLS handshake against
 * the acmeIdentifier-bearing cert over the negotiated acme-tls/1 protocol.
 * Polls with a short timeout so tlsalpn01_stop can join it promptly. A
 * low-concurrency accept-and-close loop is adequate for a private/internal
 * registry's validation traffic; it is not meant to survive a flood. */
static void *tlsalpn01_accept_loop(void *arg) {
    tlsalpn01_listener_t *l = (tlsalpn01_listener_t *) arg;
    struct pollfd pfd[SVC_ADDR_MAX];
    for (int i = 0; i < l->nfd; i++) {
        pfd[i].fd = l->fd[i];
        pfd[i].events = POLLIN;
        pfd[i].revents = 0;
    }
    int next = 0; /* the socket looked at first, so that none starves the others */
    while (!l->stop) {
        if (poll(pfd, (nfds_t) l->nfd, 500) <= 0)
            continue;
        int cfd = -1;
        for (int i = 0; i < l->nfd && cfd < 0; i++) {
            int k = (next + i) % l->nfd;
            if (pfd[k].revents & POLLIN) {
                cfd = accept(l->fd[k], NULL, NULL);
                next = k + 1;
            }
        }
        if (cfd < 0)
            continue;
        struct timeval tv = {.tv_sec = 10};
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        SSL *ssl = SSL_new(l->ctx);
        SSL_set_fd(ssl, cfd);
        if (SSL_accept(ssl) <= 0)
            dns_log(LOG_DEBUG, "[ACME] tls-alpn-01: handshake did not complete (ok if a "
                               "probe/unrelated connection)\n");
        else
            dns_log(LOG_NOTICE, "[ACME] tls-alpn-01: served a validation handshake\n");
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(cfd);
    }
    return NULL;
}

/* The wildcard: a dual-stack IPv6 bind first (so a v4 validator source still
 * reaches it via v4-mapped addresses), IPv4 only if that fails. */
static int tlsalpn01_bind_wildcard(int port) {
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd >= 0) {
        int v6only = 0;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in6 sa6 = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t) port)};
        if (bind(fd, (struct sockaddr *) &sa6, sizeof(sa6)) < 0) {
            close(fd);
            fd = -1;
        }
    }
    if (fd < 0) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0)
            return -1;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in sa4 = {.sin_family = AF_INET, .sin_port = htons((uint16_t) port)};
        if (bind(fd, (struct sockaddr *) &sa4, sizeof(sa4)) < 0) {
            close(fd);
            return -1;
        }
    }
    if (listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* The sockets of config:certd_alpn_listen / CERTD_ALPN_LISTEN, and only those,
 * so that port 443 of another address stays free for public DoH; without a list
 * the wildcard. Returns their number, -1 if the challenge cannot be served. */
static int tlsalpn01_listen(int port, int *fds) {
    char list[2048] = "";
    const char *env = getenv("CERTD_ALPN_LISTEN");
    if (!env || !*env) {
        pthread_mutex_lock(&g_vk_mutex);
        int rc = vkc_get3(&vk, g_valkey_host, g_valkey_port, g_valkey_pass,
                          "config:certd_alpn_listen", list, sizeof(list));
        pthread_mutex_unlock(&g_vk_mutex);
        if (rc < 0) {
            dns_log(LOG_ERR, "[ACME] config:certd_alpn_listen cannot be read\n");
            return -1;
        }
    }
    svc_addr_t addrs[SVC_ADDR_MAX];
    int n = svc_listen_load("CERTD_ALPN_LISTEN", "config:certd_alpn_listen", list, addrs,
                            SVC_ADDR_MAX, dns_log);
    if (n < 0)
        return -1;
    if (n == 0) {
        fds[0] = tlsalpn01_bind_wildcard(port);
        return fds[0] < 0 ? -1 : 1;
    }
    for (int i = 0; i < n; i++) {
        const char *what = "";
        fds[i] = svc_bind(&addrs[i], port, SOCK_STREAM, 16, 0, &what);
        if (fds[i] < 0) {
            int e = errno;
            char text[INET6_ADDRSTRLEN];
            dns_log(LOG_ERR, "[ACME] tls-alpn-01: cannot listen on %s port %d (%s): %s\n",
                    svc_addr_text(&addrs[i], text), port, what, strerror(e));
            while (i-- > 0)
                close(fds[i]);
            return -1;
        }
    }
    return n;
}

static void tlsalpn01_close(const int *fds, int n) {
    for (int i = 0; i < n; i++)
        close(fds[i]);
}

/* Binds and listens synchronously — so the caller knows the port is actually
 * held before telling the CA to validate — then hands the sockets to a
 * background accept-loop thread. */
static int tlsalpn01_start(int port, X509 *cert, EVP_PKEY *key, tlsalpn01_listener_t **out,
                           pthread_t *tid) {
    int fds[SVC_ADDR_MAX];
    int nfd = tlsalpn01_listen(port, fds);
    if (nfd < 0)
        return -1;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        tlsalpn01_close(fds, nfd);
        return -1;
    }
    SSL_CTX_use_certificate(ctx, cert);
    SSL_CTX_use_PrivateKey(ctx, key);
    if (!SSL_CTX_check_private_key(ctx)) {
        SSL_CTX_free(ctx);
        tlsalpn01_close(fds, nfd);
        return -1;
    }
    SSL_CTX_set_alpn_select_cb(ctx, tlsalpn01_alpn_cb, NULL);
    tlsalpn01_listener_t *l = calloc(1, sizeof(*l));
    if (!l) {
        SSL_CTX_free(ctx);
        tlsalpn01_close(fds, nfd);
        return -1;
    }
    memcpy(l->fd, fds, (size_t) nfd * sizeof(fds[0]));
    l->nfd = nfd;
    l->ctx = ctx;
    if (pthread_create(tid, NULL, tlsalpn01_accept_loop, l) != 0) {
        SSL_CTX_free(ctx);
        tlsalpn01_close(fds, nfd);
        free(l);
        return -1;
    }
    *out = l;
    return 0;
}

static void tlsalpn01_stop(tlsalpn01_listener_t *l, pthread_t tid) {
    if (!l)
        return;
    l->stop = 1;
    pthread_join(tid, NULL);
    SSL_CTX_free(l->ctx);
    tlsalpn01_close(l->fd, l->nfd);
    free(l);
}

/* ── RFC 8659: CAA pre-flight check ──────────────────────────────────────
 * Before requesting a cert, certd checks whether the zone's CAA policy
 * even authorizes the configured CA — reading zone:<zone>:CAA:<name>
 * directly off the Valkey bus rather than making a real DNS query, since
 * Valkey is the integration bus between daemons (CLAUDE.md design
 * principle #2) and dnsd already owns/serves this data. Read-only: certd
 * writes nothing new here. Failing fast avoids wasting an ACME order (and
 * the CA's rate limit) on a request the CA would reject anyway once it
 * does its own CAA check. */

/* Longest-suffix match against configured zone_table:<zone> entries —
 * mirrors dnsd's own zone_for_qname and eppd's find_parent_zone. */
static int name_in_zone(const char *name, const char *zone) {
    size_t nl = strlen(name), zl = strlen(zone);
    if (zl == 0 || zl > nl)
        return 0;
    if (zl == nl)
        return strcasecmp(name, zone) == 0;
    return nl > zl + 1 && name[nl - zl - 1] == '.' && strcasecmp(name + nl - zl, zone) == 0;
}

static int find_owning_zone(const char *name, char *zone_out, int cap) {
    char keys[64][256];
    int n = vk_list_keys("zone_table:*", keys, 64);
    size_t best = 0;
    zone_out[0] = 0;
    for (int i = 0; i < n; i++) {
        const char *zn = keys[i] + strlen("zone_table:");
        if (!dns_view_base(zn) && name_in_zone(name, zn)) {
            size_t zl = strlen(zn);
            if (zl > best) {
                best = zl;
                safe_strcpy(zone_out, zn, cap);
            }
        }
    }
    /* The primary zone has no zone_table:<name> key of its own (seeded from
     * config:zone_name/config:soa_* at boot) — same fallback apid/eppd use. */
    if (!zone_out[0])
        vk_get("config:zone_name", zone_out, cap);
    return zone_out[0] ? 0 : -1;
}

/* The key of a zone's serial counter (as in apid and eppd). */
static void zone_serial_key(const char *zone, char *out, size_t outsz) {
    char primary[256] = "";
    vk_get("config:zone_name", primary, sizeof(primary));
    if (strcasecmp(zone, primary) == 0)
        safe_strcpy(out, "config:zone_serial", outsz);
    else
        snprintf(out, outsz, "config:zone:%s:serial", zone);
}

/* Store (val) or delete (NULL) a record of `zone`, with one step of its serial, so
 * that secondaries get it as well: the CA may ask any of them. */
static int zone_change(const char *zone, const char *key, const char *val) {
    char ikey[320];
    vkc_batch_t b = {0};
    zone_serial_key(zone, ikey, sizeof(ikey));
    if (val)
        vkc_batch_set(&b, key, val, 0);
    else
        vkc_batch_del(&b, key);
    vkc_batch_incr(&b, ikey);
    pthread_mutex_lock(&g_vk_mutex);
    int ok = vkc_batch_commit(&b, &vk, g_valkey_host, g_valkey_port, g_valkey_pass);
    pthread_mutex_unlock(&g_vk_mutex);
    vkc_batch_free(&b);
    return ok;
}

/* Publish a DNS-01 challenge in the zone that `name` is in. 1 = stored; `key` is what
 * challenge_txt_remove() takes. */
static int challenge_txt(const char *name, const char *val, char *key, size_t keysz) {
    char zone[256];
    if (find_owning_zone(name, zone, sizeof(zone)) < 0 || !name_in_zone(name, zone))
        return 0;
    int n = snprintf(key, keysz, "zone:%s:TXT:%s", zone, name);
    if (n > 0 && (size_t) n < keysz && zone_change(zone, key, val))
        return 1;
    key[0] = 0;
    return 0;
}

static void challenge_txt_remove(const char *key) {
    char zone[256];
    safe_strcpy(zone, key + strlen("zone:"), sizeof(zone));
    char *end = strstr(zone, ":TXT:");
    if (!end)
        return;
    *end = 0;
    if (!zone_change(zone, key, NULL))
        dns_log(LOG_WARNING, "[ACME] could not delete %s: delete it by hand\n", key);
}

/* One CAA record "flags|tag|value": 1 = an "issue" that names ca_host, 0 = an "issue" for
 * another CA, -1 = another tag. Flags are not looked at: only "issue" is ever checked, so
 * an unknown critical tag changes nothing. */
static int caa_issue_ok(char *rec, const char *ca_host) {
    char *sp = NULL;
    strtok_r(rec, "|", &sp);
    char *tag = strtok_r(NULL, "|", &sp);
    char *caaval = strtok_r(NULL, "|", &sp);
    if (!tag || strcasecmp(tag, "issue") != 0)
        return -1;
    size_t hl = strlen(ca_host), vl = caaval ? strlen(caaval) : 0;
    return vl > 0 &&
           (strcasecmp(ca_host, caaval) == 0 ||
            (hl > vl && ca_host[hl - vl - 1] == '.' && strcasecmp(ca_host + hl - vl, caaval) == 0));
}

/* RFC 8659 §5.3 tree-climbing: starting at `name`, walk up one label at a
 * time (stopping at the zone apex) until a CAA RRset is found or the apex
 * is reached with none. Returns 1 if `ca_host` (the configured ACME
 * endpoint's hostname) is authorized — including the RFC 8659 default of
 * "no CAA RRset anywhere in the chain" — 0 if a CAA RRset was found and
 * none of its issue properties match, or -1 if the check could not be
 * performed at all (no owning zone found). A -1 is treated as "proceed" by
 * the caller: this is a fast, best-effort pre-flight, not a substitute for
 * the CA's own mandatory CAA check, so an infra hiccup here must not block
 * every renewal the way an ARI-fetch failure doesn't either. Only an
 * explicit, successfully-read CAA denial refuses issuance. */
static int caa_authorizes(const char *name, const char *ca_host) {
    char zone[256];
    if (find_owning_zone(name, zone, sizeof(zone)) < 0)
        return -1;
    char cur[256];
    safe_strcpy(cur, name, sizeof(cur));
    for (;;) {
        char key[560], val[8300];
        snprintf(key, sizeof(key), "zone:%s:CAA:%s", zone, cur);
        if (vk_get(key, val, sizeof(val)) && val[0]) {
            char *rec = strchr(val, '|'); /* ttl — unused here */
            int raw = rec && strncmp(rec + 1, STORED_RAW, strlen(STORED_RAW)) == 0;
            if (!rec)
                return 0;
            if (!raw)
                return caa_issue_ok(rec + 1, ca_host) == 1;
            /* several records, or one that the text form cannot hold */
            int issue = 0;
            char *sp = NULL;
            for (char *e = strtok_r(rec + 1 + strlen(STORED_RAW), "|", &sp); e;
                 e = strtok_r(NULL, "|", &sp)) {
                uint8_t rd[512];
                char text[600];
                int n = hex_dec(e, rd, sizeof(rd));
                if (n < 2 || 2 + rd[1] > n)
                    return 0;
                snprintf(text, sizeof(text), "%u|%.*s|%.*s", rd[0], rd[1], (char *) rd + 2,
                         n - 2 - rd[1], (char *) rd + 2 + rd[1]);
                int ok = caa_issue_ok(text, ca_host);
                if (ok == 1)
                    return 1;
                issue |= ok == 0;
            }
            return !issue; /* iodef and the like alone restrict nothing (RFC 8659 §4.2) */
        }
        if (!strcasecmp(cur, zone))
            break; /* reached the apex with nothing found */
        char *dot = strchr(cur, '.');
        if (!dot)
            break;
        memmove(cur, dot + 1, strlen(dot + 1) + 1);
    }
    return 1; /* no CAA RRset anywhere in the chain: default allow */
}

/* ── RFC 8739 STAR: order cancellation + recurrent-cert fetch ───────────── */

/* RFC 8739 §5: cancel a recurrent order by POSTing {"status":"canceled"} to
 * the order URL — only valid while the order is still "valid" per the RFC;
 * a late/duplicate cancel just draws a 4xx from the CA, logged and ignored
 * since the local acme:star_* state is cleared by the caller either way. */
static void acme_star_cancel(const char *order_url) {
    char h[256];
    int p = 443;
    char path[512];
    parse_url(order_url, h, &p, path, sizeof(path));
    char hdrs[4096] = {0};
    int code = 0;
    char *body = acme_post(order_url, "{\"status\":\"canceled\"}", h, p, &code, hdrs, sizeof(hdrs));
    free(body);
    if (code < 200 || code >= 300)
        dns_log(LOG_WARNING,
                "[ACME-STAR] cancel request returned %d (order may already be inactive)\n", code);
}

/* Fetch the current cert chain from a star-certificate URL: an
 * unauthenticated GET if the CA granted allow-certificate-get, else an
 * authenticated POST-as-GET (acme_post with a NULL payload — the same
 * primitive already used to poll authz/order status). */
static char *acme_star_fetch_cert(const char *url, int allow_get, int *code) {
    char h[256];
    int p = 443;
    char path[512];
    parse_url(url, h, &p, path, sizeof(path));
    char hdrs[4096] = {0};
    if (allow_get)
        return https_req_mtls(h, p, "GET", path, NULL, NULL, NULL,
                              g_acme_ca_pem[0] ? g_acme_ca_pem : NULL, NULL, code, hdrs,
                              sizeof(hdrs));
    return acme_post(url, NULL, h, p, code, hdrs, sizeof(hdrs));
}

static int acme_issue(void) {
    if (!g_acme_domain[0])
        return 0;
    dns_log(LOG_NOTICE, "[ACME] Requesting cert for %s\n", g_acme_domain);
    char achost[256];
    int acport = 443;
    char acpath[512];
    parse_url(g_acme_ca, achost, &acport, acpath, sizeof(acpath));
    int is_ip = is_ip_literal(g_acme_domain);
    if (!is_ip) {
        int caa = caa_authorizes(g_acme_domain, achost);
        if (caa == 0) {
            dns_log(LOG_ERR,
                    "[ACME] CAA policy for %s does not authorize %s — refusing to request "
                    "(RFC 8659)\n",
                    g_acme_domain, achost);
            return -1;
        }
        if (caa < 0)
            dns_log(LOG_DEBUG, "[ACME] CAA pre-flight check skipped (no owning zone found)\n");
    }
    if (acme_account_key_ensure() != 0)
        return -1;
    if (acme_directory(achost, acport) < 0) {
        dns_log(LOG_ERR, "[ACME] Directory failed\n");
        return -1;
    }
    if (!g_acme_account_url[0]) {
        char pay[512];
        snprintf(pay, sizeof(pay), "{\"termsOfServiceAgreed\":true,\"contact\":[\"mailto:%s\"]}",
                 g_acme_email[0] ? g_acme_email : "admin@example.com");
        char hdrs[4096] = {0};
        int code = 0;
        char *body = acme_post(g_acme_dir_newacct, pay, achost, acport, &code, hdrs, sizeof(hdrs));
        free(body);
        hdr_val(hdrs, "Location", g_acme_account_url, sizeof(g_acme_account_url));
        if (g_acme_account_url[0]) {
            /* not stored: asked for again next time, the CA answers with the same */
            if (!vk_set("acme:account_url", g_acme_account_url, 0))
                dns_log(LOG_WARNING, "[ACME] could not store the account URL\n");
            dns_log(LOG_NOTICE, "[ACME] Account: %s\n", g_acme_account_url);
        }
    }
    const char *chal_type = is_ip ? "tls-alpn-01" : g_acme_challenge_type;
    if (is_ip && strcmp(g_acme_challenge_type, "tls-alpn-01") != 0)
        dns_log(LOG_NOTICE,
                "[ACME] %s is an IP identifier — dns-01 has no defined meaning for it "
                "(RFC 8555 §8.4); forcing tls-alpn-01\n",
                g_acme_domain);
    /* RFC 8739 STAR: request a recurrent order — one authorization yields
     * many short-lived certs over [now, star_end_epoch] instead of the
     * normal one-cert-per-order model. Skipped for an IP identifier (RFC
     * 8739 doesn't address "ip" identifiers) and if the CA doesn't
     * advertise support. star_end_epoch stays in scope for the whole
     * function — used later to persist acme:star_end_epoch on success. */
    char extra[300] = "";
    time_t star_end_epoch = 0;
    if (g_acme_star_enabled && !is_ip) {
        if (!g_acme_star_supported)
            dns_log(LOG_WARNING, "[ACME-STAR] CA directory has no meta.auto-renewal — issuing a "
                                 "normal certificate instead\n");
        else {
            time_t now_t = time(NULL);
            int duration = g_acme_star_duration_secs > 0 ? g_acme_star_duration_secs : 30 * 86400;
            if (g_acme_star_max_duration > 0 && duration > g_acme_star_max_duration)
                duration = (int) g_acme_star_max_duration;
            star_end_epoch = now_t + duration;
            int lifetime = g_acme_star_lifetime_secs > 0 ? g_acme_star_lifetime_secs : 345600;
            if (g_acme_star_min_lifetime > 0 && lifetime < g_acme_star_min_lifetime)
                lifetime = (int) g_acme_star_min_lifetime;
            char end_iso[32];
            struct tm tmv;
            gmtime_r(&star_end_epoch, &tmv);
            strftime(end_iso, sizeof(end_iso), "%Y-%m-%dT%H:%M:%SZ", &tmv);
            snprintf(
                extra, sizeof(extra),
                ",\"auto-renewal\":{\"end-date\":\"%s\",\"lifetime\":%d,\"lifetime-adjust\":%d}",
                end_iso, lifetime, g_acme_star_lifetime_adjust_secs);
        }
    }
    char pay[1024];
    snprintf(pay, sizeof(pay), "{\"identifiers\":[{\"type\":\"%s\",\"value\":\"%s\"}]%s}",
             is_ip ? "ip" : "dns", g_acme_domain, extra);
    char ord_hdrs[4096] = {0};
    int code = 0;
    char *ord_body =
        acme_post(g_acme_dir_neworder, pay, achost, acport, &code, ord_hdrs, sizeof(ord_hdrs));
    if (!ord_body || code < 200 || code >= 300) {
        dns_log(LOG_ERR, "[ACME] newOrder failed %d\n", code);
        free(ord_body);
        return -1;
    }
    char order_url[512] = {0};
    hdr_val(ord_hdrs, "Location", order_url, sizeof(order_url));
    char authz_url[512] = {0};
    {
        char *p = strstr(ord_body, "authorizations");
        if (p) {
            p = strchr(p, '[');
            if (p) {
                p = strchr(p, '"');
                if (p) {
                    p++;
                    int i = 0;
                    while (*p && *p != '"' && i < (int) sizeof(authz_url) - 1)
                        authz_url[i++] = *p++;
                    authz_url[i] = 0;
                }
            }
        }
    }
    char finalize_url[512] = {0};
    json_str(ord_body, "finalize", finalize_url, sizeof(finalize_url));
    free(ord_body);
    char ah[256];
    int ap = 443;
    char apath[512];
    parse_url(authz_url, ah, &ap, apath, sizeof(apath));
    char azh[4096] = {0};
    char *az_body = acme_post(authz_url, NULL, ah, ap, &code, azh, sizeof(azh));
    if (!az_body) {
        dns_log(LOG_ERR, "[ACME] authz failed\n");
        return -1;
    }
    char ch_tok[256] = {0}, ch_url[512] = {0};
    {
        char needle[32];
        snprintf(needle, sizeof(needle), "\"%s\"", chal_type);
        char *p = az_body;
        while ((p = strstr(p, needle)) != NULL) {
            char *obj = p - 300;
            if (obj < az_body)
                obj = az_body;
            char tok2[256] = {0}, uv[512] = {0};
            json_str(obj, "token", tok2, sizeof(tok2));
            json_str(obj, "url", uv, sizeof(uv));
            if (tok2[0] && uv[0]) {
                safe_strcpy(ch_tok, tok2, sizeof(ch_tok));
                safe_strcpy(ch_url, uv, sizeof(ch_url));
            }
            break;
        }
    }
    free(az_body);
    if (!ch_tok[0]) {
        dns_log(LOG_ERR, "[ACME] No %s challenge offered\n", chal_type);
        return -1;
    }
    char thumb[256];
    acme_thumbprint(g_acme_key, thumb, sizeof(thumb));
    char kauth[512];
    snprintf(kauth, sizeof(kauth), "%s.%s", ch_tok, thumb);
    uint8_t h32[32];
    sha256((uint8_t *) kauth, strlen(kauth), h32);

    char acme_vk[560] = {0};
    tlsalpn01_listener_t *alpn_listener = NULL;
    pthread_t alpn_tid;
    X509 *alpn_cert = NULL;
    EVP_PKEY *alpn_key = NULL;

    if (!strcmp(chal_type, "tls-alpn-01")) {
        if (tlsalpn01_make_cert(g_acme_domain, is_ip, h32, &alpn_cert, &alpn_key) < 0) {
            dns_log(LOG_ERR, "[ACME] tls-alpn-01: failed to build the challenge cert\n");
            return -1;
        }
        if (tlsalpn01_start(g_acme_tls_alpn_port, alpn_cert, alpn_key, &alpn_listener, &alpn_tid) <
            0) {
            dns_log(LOG_ERR,
                    "[ACME] tls-alpn-01: failed to bind :%d (a port <1024 needs "
                    "CAP_NET_BIND_SERVICE or root)\n",
                    g_acme_tls_alpn_port);
            X509_free(alpn_cert);
            EVP_PKEY_free(alpn_key);
            return -1;
        }
        dns_log(LOG_NOTICE, "[ACME] tls-alpn-01: listening on :%d for %s\n", g_acme_tls_alpn_port,
                g_acme_domain);
    } else {
        char dns01val[256];
        b64url_enc(h32, 32, dns01val, sizeof(dns01val));
        dns_log(LOG_NOTICE, "[ACME] DNS-01 TXT: %s\n", dns01val);
        char acme_name[512];
        snprintf(acme_name, sizeof(acme_name), "_acme-challenge.%s", g_acme_domain);
        strlower(acme_name);
        char acme_val[512];
        snprintf(acme_val, sizeof(acme_val), "120|%s", dns01val);
        if (!challenge_txt(acme_name, acme_val, acme_vk, sizeof(acme_vk))) {
            dns_log(LOG_ERR,
                    "[ACME] cannot publish the DNS-01 TXT record for %s (Valkey, or no "
                    "zone of dnsd has that name)\n",
                    acme_name);
            return -1;
        }
        dns_log(LOG_NOTICE, "[ACME] TXT %s set — waiting 5s\n", acme_name);
        sleep(5);
    }
    char ch_hdrs[4096] = {0};
    char *ch_body = acme_post(ch_url, "{}", achost, acport, &code, ch_hdrs, sizeof(ch_hdrs));
    free(ch_body);
    if (code < 200 || code >= 300) {
        if (acme_vk[0])
            challenge_txt_remove(acme_vk);
        if (alpn_listener)
            tlsalpn01_stop(alpn_listener, alpn_tid);
        if (alpn_cert) {
            X509_free(alpn_cert);
            EVP_PKEY_free(alpn_key);
        }
        return -1;
    }
    dns_log(LOG_NOTICE, "[ACME] Polling authz (up to 3min)\n");
    int validated = 0;
    for (int i = 0; i < 30; i++) {
        sleep(6);
        char ph[4096] = {0};
        char *pb = acme_post(authz_url, NULL, ah, ap, &code, ph, sizeof(ph));
        if (!pb) {
            dns_log(LOG_DEBUG, "[ACME] Polling authz...\n");
            continue;
        }
        char status[64] = {0};
        json_str(pb, "status", status, sizeof(status));
        free(pb);
        dns_log(LOG_INFO, "[ACME] authz status: %s\n", status);
        if (!strcmp(status, "valid")) {
            validated = 1;
            break;
        }
        if (!strcmp(status, "invalid"))
            break;
    }
    if (acme_vk[0])
        challenge_txt_remove(acme_vk);
    if (alpn_listener)
        tlsalpn01_stop(alpn_listener, alpn_tid);
    if (alpn_cert) {
        X509_free(alpn_cert);
        EVP_PKEY_free(alpn_key);
    }
    dns_log(LOG_NOTICE, "[ACME] Polling done\n");
    if (!validated) {
        return -1;
    }
    EVP_PKEY *dkey = NULL;
    char *csr = acme_gen_csr(g_acme_domain, is_ip, &dkey);
    if (!csr)
        return -1;
    char fin_pay[4096];
    snprintf(fin_pay, sizeof(fin_pay), "{\"csr\":\"%s\"}", csr);
    free(csr);
    char fh[256];
    int fp = 443;
    char fpath[512];
    parse_url(finalize_url, fh, &fp, fpath, sizeof(fpath));
    char fin_hdrs[4096] = {0};
    char *fb = acme_post(finalize_url, fin_pay, fh, fp, &code, fin_hdrs, sizeof(fin_hdrs));
    free(fb);
    char cert_url[512] = {0};
    char star_cert_url[512] = {0};
    dns_log(LOG_NOTICE, "[ACME] Polling order (up to 3min)\n");
    for (int i = 0; i < 30; i++) {
        sleep(6);
        char oh[4096] = {0};
        char *ob = acme_post(order_url, NULL, achost, acport, &code, oh, sizeof(oh));
        if (!ob) {
            dns_log(LOG_DEBUG, "[ACME] Polling order...\n");
            continue;
        }
        char status[64] = {0};
        json_str(ob, "status", status, sizeof(status));
        json_str(ob, "certificate", cert_url, sizeof(cert_url));
        json_str(ob, "star-certificate", star_cert_url, sizeof(star_cert_url));
        free(ob);
        dns_log(LOG_INFO, "[ACME] order status: %s\n", status);
        if (!strcmp(status, "valid") && (cert_url[0] || star_cert_url[0]))
            break;
    }
    dns_log(LOG_NOTICE, "[ACME] Order poll done\n");
    if (!cert_url[0] && !star_cert_url[0]) {
        EVP_PKEY_free(dkey);
        return -1;
    }
    BIO *kb = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(kb, dkey, NULL, NULL, 0, NULL, NULL);
    char *kpp;
    long kpl = BIO_get_mem_data(kb, &kpp);
    char key_pem[MAX_PEM];
    int kn = (int) (kpl < MAX_PEM - 1 ? kpl : MAX_PEM - 1);
    memcpy(key_pem, kpp, kn);
    key_pem[kn] = 0;
    BIO_free(kb);
    EVP_PKEY_free(dkey);

    if (star_cert_url[0]) {
        /* RFC 8739: this order recurs — there is no new CSR/finalize per
         * refresh, so the CSR key generated above must be persisted and
         * reused for every future star-certificate fetch (acme_star_tick).
         * Persist state, then do the first fetch to populate cert:current
         * right away rather than waiting for the next renewal tick. */
        if (!vk_set_secret("acme:star_key_pem", key_pem)) {
            dns_log(LOG_ERR, "[ACME-STAR] cannot store the order's key — canceling the order\n");
            OPENSSL_cleanse(key_pem, sizeof(key_pem));
            acme_star_cancel(order_url);
            return -1;
        }
        char end_s[32];
        snprintf(end_s, sizeof(end_s), "%lld", (long long) star_end_epoch);
        vkc_batch_t b = {0};
        vkc_batch_set(&b, "acme:star_order_url", order_url, 0);
        vkc_batch_set(&b, "acme:star_cert_url", star_cert_url, 0);
        vkc_batch_set(&b, "acme:star_end_epoch", end_s, 0);
        vkc_batch_set(&b, "acme:star_allow_get", g_acme_star_ca_allow_get ? "1" : "0", 0);
        pthread_mutex_lock(&g_vk_mutex);
        int kept = vkc_batch_commit(&b, &vk, g_valkey_host, g_valkey_port, g_valkey_pass);
        pthread_mutex_unlock(&g_vk_mutex);
        vkc_batch_free(&b);
        if (!kept) { /* unknown to the next refresh, it would renew for nobody */
            dns_log(LOG_ERR, "[ACME-STAR] cannot store the order — canceling it\n");
            OPENSSL_cleanse(key_pem, sizeof(key_pem));
            acme_star_cancel(order_url);
            return -1;
        }
        dns_log(LOG_NOTICE, "[ACME-STAR] recurrent order established for %s: %s\n", g_acme_domain,
                star_cert_url);
        int code2 = 0;
        char *pem = acme_star_fetch_cert(star_cert_url, g_acme_star_ca_allow_get, &code2);
        if (!pem || code2 < 200 || code2 >= 300) {
            dns_log(LOG_ERR, "[ACME-STAR] initial star-certificate fetch failed (%d)\n", code2);
            free(pem);
            return -1;
        }
        cert_post_issue(g_acme_domain, pem, key_pem);
        free(pem);
        return 0;
    }

    char ch2[256];
    int cp = 443;
    char cpath[512];
    parse_url(cert_url, ch2, &cp, cpath, sizeof(cpath));
    char cdh[4096] = {0};
    char *cert_pem = acme_post(cert_url, NULL, ch2, cp, &code, cdh, sizeof(cdh));
    if (!cert_pem || code < 200 || code >= 300) {
        free(cert_pem);
        return -1;
    }
    cert_post_issue(g_acme_domain, cert_pem, key_pem);
    free(cert_pem);
    return 0;
}

/* RFC 8739 STAR: is the currently-active cert (from cert:current, mirrored
 * into g_tls_cert_pem by cert_current_load) close enough to its own expiry
 * to need a fresh star-certificate fetch? Absent/unparseable cert => yes.
 * config:acme_star_renew_before_secs overrides the default of half the
 * configured per-cert lifetime. */
static int acme_star_needs_refresh(void) {
    if (!g_tls_cert_pem[0])
        return 1;
    BIO *b = BIO_new_mem_buf(g_tls_cert_pem, -1);
    X509 *cert = PEM_read_bio_X509(b, NULL, NULL, NULL);
    BIO_free(b);
    if (!cert)
        return 1;
    int days = 0, secs = 0;
    ASN1_TIME_diff(&days, &secs, NULL, X509_get0_notAfter(cert));
    X509_free(cert);
    long remaining = (long) days * 86400 + secs;
    long threshold = g_acme_star_renew_before_secs > 0 ? g_acme_star_renew_before_secs
                                                       : g_acme_star_lifetime_secs / 2;
    return remaining <= threshold;
}

/* RFC 8739 STAR tick, called from renewal_check() in place of the normal
 * acme_needs_renewal()/acme_issue() pair whenever config:acme_star_enabled
 * is set OR a previously-established recurrent order is still on record
 * (so turning the feature off cleanly cancels rather than orphaning it at
 * the CA). Three outcomes: cancel-and-clear (disabled but state exists),
 * establish a new recurrent order (enabled but no active/unexpired order —
 * this reuses acme_issue()'s entire challenge/CSR machinery, CAA pre-flight
 * included), or a lightweight cert-only refresh (active order, current
 * cert nearing its own expiry) that never touches the authorization/
 * challenge flow at all — the whole point of STAR. */
static int acme_star_tick(void) {
    char order_url[512] = "";
    vk_get("acme:star_order_url", order_url, sizeof(order_url));
    if (!g_acme_star_enabled) {
        if (order_url[0]) {
            dns_log(LOG_NOTICE,
                    "[ACME-STAR] feature disabled with an active recurrent order — canceling\n");
            acme_star_cancel(order_url);
            vk_del("acme:star_order_url");
            vk_del("acme:star_cert_url");
            vk_del("acme:star_end_epoch");
            vk_del("acme:star_allow_get");
            vk_del("acme:star_key_pem");
        }
        return 0;
    }
    if (!g_acme_domain[0])
        return 0;
    char cert_url[512] = "", end_s[32] = "";
    vk_get("acme:star_cert_url", cert_url, sizeof(cert_url));
    vk_get("acme:star_end_epoch", end_s, sizeof(end_s));
    time_t end_epoch = end_s[0] ? (time_t) atoll(end_s) : 0;
    time_t now = time(NULL);
    if (!order_url[0] || !cert_url[0] || end_epoch <= now) {
        dns_log(LOG_NOTICE, "[ACME-STAR] establishing a new recurrent order for %s\n",
                g_acme_domain);
        if (!secret_storable("cert:current") || !secret_storable("acme:star_key_pem")) {
            dns_log(LOG_ERR, "[PKI] a new certificate could not be stored — not ordering one\n");
            return -1;
        }
        return acme_issue();
    }
    if (!acme_star_needs_refresh())
        return 0;
    char allow_get_s[8] = "", key_pem[MAX_PEM] = "";
    vk_get("acme:star_allow_get", allow_get_s, sizeof(allow_get_s));
    if (vk_get_secret("acme:star_key_pem", key_pem, sizeof(key_pem)) != 1 || !key_pem[0]) {
        dns_log(LOG_ERR,
                "[ACME-STAR] missing or unreadable persisted key for the active recurrent order\n");
        return -1;
    }
    int code = 0;
    char *pem = acme_star_fetch_cert(cert_url, allow_get_s[0] == '1', &code);
    if (!pem || code < 200 || code >= 300) {
        dns_log(LOG_ERR, "[ACME-STAR] star-certificate refresh failed (%d)\n", code);
        free(pem);
        return -1;
    }
    dns_log(LOG_NOTICE, "[ACME-STAR] refreshed cert for %s\n", g_acme_domain);
    cert_post_issue(g_acme_domain, pem, key_pem);
    free(pem);
    return 0;
}

/* RFC 9773 §4.1: CertID = base64url(AKI keyIdentifier) + "." +
 * base64url(DER value bytes of the Serial Number, i.e. without the ASN.1
 * tag/length octets that wrap it) — both halves unpadded. Returns 0 on
 * success (out is NUL-terminated), -1 if the cert lacks an AKI extension
 * (self-signed / non-ACME certs — ARI simply isn't offered for those). */
static int ari_cert_id(X509 *cert, char *out, size_t outsz) {
    AUTHORITY_KEYID *akid = X509_get_ext_d2i(cert, NID_authority_key_identifier, NULL, NULL);
    if (!akid || !akid->keyid) {
        if (akid)
            AUTHORITY_KEYID_free(akid);
        return -1;
    }
    const ASN1_INTEGER *serial = X509_get0_serialNumber(cert);
    if (!serial) {
        AUTHORITY_KEYID_free(akid);
        return -1;
    }
    char akid_b64[128], serial_b64[64];
    int akid_n = b64url_enc(ASN1_STRING_get0_data(akid->keyid), ASN1_STRING_length(akid->keyid),
                            akid_b64, sizeof(akid_b64));
    int serial_n = b64url_enc(serial->data, serial->length, serial_b64, sizeof(serial_b64));
    AUTHORITY_KEYID_free(akid);
    if (akid_n <= 0 || serial_n <= 0)
        return -1;
    snprintf(out, outsz, "%s.%s", akid_b64, serial_b64);
    return 0;
}

/* Parse an RFC 3339 UTC timestamp ("2025-01-02T04:00:00Z") to epoch seconds.
 * RFC 9773's suggestedWindow is always UTC, so timegm (not mktime) is
 * correct here — it must not apply the local timezone. */
static time_t rfc3339_to_epoch(const char *s) {
    struct tm tmv = {0};
    if (!strptime(s, "%Y-%m-%dT%H:%M:%S", &tmv))
        return (time_t) -1;
    return timegm(&tmv);
}

/* RFC 9773 §4.2: unauthenticated GET {renewalInfo}/{certID}. On success,
 * fills win_start and win_end from suggestedWindow and returns 0; returns -1
 * (window untouched) if ARI isn't offered, unreachable, or malformed — the
 * caller must fall back to the fixed-threshold check, never block renewal on
 * ARI availability. */
static int ari_fetch_window(const char *cert_id, time_t *win_start, time_t *win_end) {
    if (!g_acme_dir_renewalinfo[0])
        return -1;
    char host[256], path[512];
    int port;
    parse_url(g_acme_dir_renewalinfo, host, &port, path, sizeof(path));
    size_t plen = strlen(path);
    if (plen > 0 && path[plen - 1] == '/')
        path[plen - 1] = 0;
    char fullpath[768];
    snprintf(fullpath, sizeof(fullpath), "%s/%s", path, cert_id);
    int code = 0;
    char hdrs[2048] = {0};
    /* Unauthenticated: no client cert/key (RFC 9773 §4.2 "unauthenticated GET"). */
    char *body =
        https_req_mtls(host, port, "GET", fullpath, NULL, NULL, NULL,
                       g_acme_ca_pem[0] ? g_acme_ca_pem : NULL, NULL, &code, hdrs, sizeof(hdrs));
    if (!body || code < 200 || code >= 300) {
        free(body);
        return -1;
    }
    char start_s[64] = "", end_s[64] = "";
    int have = json_str(body, "start", start_s, sizeof(start_s)) &&
               json_str(body, "end", end_s, sizeof(end_s));
    free(body);
    if (!have)
        return -1;
    time_t s = rfc3339_to_epoch(start_s), e = rfc3339_to_epoch(end_s);
    if (s == (time_t) -1 || e == (time_t) -1 || e < s)
        return -1;
    char ra[16] = {0};
    if (hdr_val(hdrs, "Retry-After", ra, sizeof(ra)) && ra[0])
        dns_log(LOG_NOTICE,
                "[ACME] ARI Retry-After: %ss (next check follows the normal %ds tick)\n", ra,
                RENEW_CHECK_SECS);
    *win_start = s;
    *win_end = e;
    return 0;
}

/* RFC 9773: ARI-driven renewal when the CA offers a renewalInfo endpoint,
 * falling back to the fixed remaining-lifetime check otherwise — ARI
 * unavailable/unreachable must never block renewal (guardrail in
 * CLAUDE-certd.md Add 1). */
static int acme_needs_renewal(void) {
    if (!g_acme_domain[0])
        return 0;
    if (!g_tls_cert_pem[0])
        return 1;
    BIO *b = BIO_new_mem_buf(g_tls_cert_pem, -1);
    X509 *cert = PEM_read_bio_X509(b, NULL, NULL, NULL);
    BIO_free(b);
    if (!cert)
        return 1;
    /* Refresh the directory so a freshly (re)started certd (which has never
     * run acme_issue and so never populated g_acme_dir_renewalinfo) still
     * gets to use ARI on its very first renewal check. Best-effort: a failed
     * fetch just leaves g_acme_dir_renewalinfo as it was (possibly empty),
     * and the ARI branch below degrades to the fixed-threshold fallback. */
    acme_directory(NULL, 0);
    char cert_id[256];
    int have_ari = 0, due = 0;
    time_t s = 0, e = 0;
    if (g_acme_dir_renewalinfo[0] && ari_cert_id(cert, cert_id, sizeof(cert_id)) == 0 &&
        ari_fetch_window(cert_id, &s, &e) == 0) {
        /* Renew at a random point within the window (RFC 9773 §4.1) to spread
         * load — never exactly at window start. */
        time_t span = e > s ? (e - s) : 1;
        time_t target = s + (time_t) (((double) rand() / ((double) RAND_MAX + 1)) * span);
        have_ari = 1;
        due = time(NULL) >= target;
        dns_log(LOG_NOTICE, "[ACME] ARI window [%lld,%lld], target %lld — %s\n", (long long) s,
                (long long) e, (long long) target, due ? "renewing" : "not yet due");
    }
    if (!have_ari) {
        int days = 0, secs = 0;
        ASN1_TIME_diff(&days, &secs, NULL, X509_get0_notAfter(cert));
        dns_log(LOG_NOTICE, "[ACME] Cert expires in %d days\n", days);
        due = days < ACME_RENEW_DAYS;
    }
    X509_free(cert);
    return due;
}

/* ── EST client (RFC 7030) ───────────────────────────────────────────────── */
static char *est_pkcs7_to_pem(const char *body, int blen) {
    PKCS7 *p7 = NULL;
    if (blen > 5 && body[0] == '-') {
        BIO *bp = BIO_new_mem_buf(body, blen);
        p7 = PEM_read_bio_PKCS7(bp, NULL, NULL, NULL);
        BIO_free(bp);
    }
    if (!p7) {
        char *stripped = malloc(blen + 1);
        if (!stripped)
            return NULL;
        int si = 0;
        for (int i = 0; i < blen; i++)
            if (body[i] != '\n' && body[i] != '\r' && body[i] != ' ')
                stripped[si++] = body[i];
        stripped[si] = 0;
        uint8_t *der = malloc(si + 4);
        int derlen = 0;
        if (der) {
            derlen = b64std_dec(stripped, (uint8_t *) der, si + 4);
        }
        free(stripped);
        if (der && derlen > 0) {
            const unsigned char *pp = (const unsigned char *) der;
            p7 = d2i_PKCS7(NULL, &pp, (long) derlen);
        }
        free(der);
    }
    if (!p7) {
        dns_log(LOG_ERR, "[EST] Failed to parse PKCS#7\n");
        return NULL;
    }
    STACK_OF(X509) *certs = NULL;
    if (PKCS7_type_is_signed(p7))
        certs = p7->d.sign->cert;
    else if (PKCS7_type_is_signedAndEnveloped(p7))
        certs = p7->d.signed_and_enveloped->cert;
    if (!certs || sk_X509_num(certs) == 0) {
        PKCS7_free(p7);
        dns_log(LOG_ERR, "[EST] No certificates in PKCS#7\n");
        return NULL;
    }
    BIO *pb = BIO_new(BIO_s_mem());
    for (int i = 0; i < sk_X509_num(certs); i++)
        PEM_write_bio_X509(pb, sk_X509_value(certs, i));
    PKCS7_free(p7);
    char *ptr;
    long plen = BIO_get_mem_data(pb, &ptr);
    char *result = NULL;
    if (plen > 0) {
        result = malloc(plen + 1);
        if (result) {
            memcpy(result, ptr, plen);
            result[plen] = 0;
        }
    }
    BIO_free(pb);
    return result;
}

static char *est_cacerts(const char *host, int port, const char *cc, const char *ck,
                         const char *ca) {
    int code = 0;
    char *body = https_req_mtls(host, port, "GET", "/.well-known/est/cacerts", NULL, cc, ck, ca,
                                NULL, &code, NULL, 0);
    if (!body || code != 200) {
        dns_log(LOG_ERR, "[EST] cacerts failed HTTP %d\n", code);
        free(body);
        return NULL;
    }
    char *pem = est_pkcs7_to_pem(body, (int) strlen(body));
    free(body);
    return pem;
}

static char *est_enroll(const char *host, int port, const char *domain, const char *op,
                        const char *cc, const char *ck, const char *ca, char **key_pem_out) {
    EVP_PKEY *dk = NULL;
    int derlen = 0;
    uint8_t *csr = make_csr_der(domain, 0 /* EST enrolls DNS names only */, &dk, &derlen);
    if (!csr) {
        dns_log(LOG_ERR, "[EST] CSR generation failed\n");
        return NULL;
    }
    /* Standard base64 (RFC 7030 requires non-URL-safe base64) */
    int b64sz = (derlen / 3 + 1) * 4 + 2;
    char *b64 = malloc(b64sz);
    if (!b64) {
        free(csr);
        EVP_PKEY_free(dk);
        return NULL;
    }
    b64url_enc(csr, derlen, b64, b64sz);
    free(csr);
    for (char *p = b64; *p; p++) {
        if (*p == '-')
            *p = '+';
        else if (*p == '_')
            *p = '/';
    }
    char path[128];
    snprintf(path, sizeof(path), "/.well-known/est/%s", op);
    int code = 0;
    char rhdrs[2048] = {0};
    dns_log(LOG_NOTICE, "[EST] Submitting CSR to %s:%d%s for %s\n", host, port, path, domain);
    char *body = https_req_mtls(host, port, "POST", path, b64, cc, ck, ca, "application/pkcs10",
                                &code, rhdrs, sizeof(rhdrs));
    free(b64);
    if (code == 202) {
        char ra[16] = {0};
        hdr_val(rhdrs, "Retry-After", ra, sizeof(ra));
        int delay = ra[0] ? atoi(ra) : 30;
        if (delay > 120)
            delay = 120;
        dns_log(LOG_NOTICE, "[EST] Deferred — retrying in %ds\n", delay);
        free(body);
        body = NULL; /* CSA-MEM-001: a failed retry below must not free it again */
        sleep(delay);
        uint8_t *csr2 = make_csr_der(domain, 0 /* EST enrolls DNS names only */, &dk, &derlen);
        /* Size from the new CSR: an ECDSA signature's length varies. */
        int b64bsz = csr2 ? (derlen / 3 + 1) * 4 + 2 : 0;
        char *b64b = csr2 ? malloc(b64bsz) : NULL;
        if (b64b) {
            b64url_enc(csr2, derlen, b64b, b64bsz);
            for (char *p = b64b; *p; p++) {
                if (*p == '-')
                    *p = '+';
                else if (*p == '_')
                    *p = '/';
            }
            body = https_req_mtls(host, port, "POST", path, b64b, cc, ck, ca, "application/pkcs10",
                                  &code, NULL, 0);
            free(b64b);
        }
        free(csr2);
    }
    if (!body || (code != 200 && code != 201)) {
        dns_log(LOG_ERR, "[EST] Enrollment failed HTTP %d\n", code);
        free(body);
        EVP_PKEY_free(dk);
        return NULL;
    }
    char *cert_pem = est_pkcs7_to_pem(body, (int) strlen(body));
    free(body);
    if (!cert_pem) {
        EVP_PKEY_free(dk);
        return NULL;
    }
    BIO *kb = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(kb, dk, NULL, NULL, 0, NULL, NULL);
    char *kptr;
    long klen = BIO_get_mem_data(kb, &kptr);
    char *key_pem = NULL;
    if (klen > 0) {
        key_pem = malloc(klen + 1);
        if (key_pem) {
            memcpy(key_pem, kptr, klen);
            key_pem[klen] = 0;
        }
    }
    BIO_free(kb);
    EVP_PKEY_free(dk);
    if (!key_pem) {
        free(cert_pem);
        return NULL;
    }
    *key_pem_out = key_pem;
    dns_log(LOG_NOTICE, "[EST] Certificate issued for %s\n", domain);
    return cert_pem;
}

static int est_issue(void) {
    if (!g_est_server[0])
        return -1;
    const char *domain = g_est_domain[0] ? g_est_domain : g_acme_domain;
    if (!domain[0]) {
        dns_log(LOG_ERR, "[EST] No domain configured\n");
        return -1;
    }
    char host[256] = "";
    int port = 443;
    char path[512];
    parse_url(g_est_server, host, &port, path, sizeof(path));
    const char *cc = g_est_client_cert_pem[0] ? g_est_client_cert_pem : NULL;
    const char *ck = g_est_client_key_pem[0] ? g_est_client_key_pem : NULL;
    const char *ca = g_est_ca_pem[0] ? g_est_ca_pem : NULL;
    const char *op = g_tls_cert_pem[0] ? "simplereenroll" : "simpleenroll";
    /* Re-enrollment: use existing server cert as mTLS identity if no EST client cert */
    if (!cc && g_tls_cert_pem[0] && g_tls_key_pem[0]) {
        cc = g_tls_cert_pem;
        ck = g_tls_key_pem;
        dns_log(LOG_NOTICE, "[EST] Using server cert as mTLS identity for re-enrollment\n");
    }
    char *key_pem = NULL;
    char *cert_pem = est_enroll(host, port, domain, op, cc, ck, ca, &key_pem);
    if (!cert_pem)
        return -1;
    cert_post_issue(domain, cert_pem, key_pem);
    free(cert_pem);
    free(key_pem);
    return 0;
}

static int est_needs_renewal(void) {
    if (!g_est_server[0])
        return 0;
    if (!g_tls_cert_pem[0])
        return 1;
    BIO *b = BIO_new_mem_buf(g_tls_cert_pem, -1);
    X509 *cert = PEM_read_bio_X509(b, NULL, NULL, NULL);
    BIO_free(b);
    if (!cert)
        return 1;
    int days = 0, secs = 0;
    ASN1_TIME_diff(&days, &secs, NULL, X509_get0_notAfter(cert));
    X509_free(cert);
    return days < ACME_RENEW_DAYS;
}

/* ── Config + main loop ──────────────────────────────────────────────────── */
/* Must run before the first Valkey command, the schema gate included. */
static void valkey_env_load(void) {
    vkc_log = dns_log;
    safe_strcpy(g_valkey_host, cfgenv("DNS_VALKEY_HOST", "127.0.0.1"), sizeof(g_valkey_host));
    g_valkey_port = atoi(cfgenv("DNS_VALKEY_PORT", "6379"));
    safe_strcpy(g_valkey_pass, cfgenv("DNS_VALKEY_PASSWORD", ""), sizeof(g_valkey_pass));
}
/* A client key from config:*, kept as it is when absent or unreadable. */
static int config_key_load(const char *key, char dst[MAX_PEM]) {
    static char pem[MAX_PEM];
    int got = vk_get_secret(key, pem, sizeof(pem));
    if (got == 1)
        safe_strcpy(dst, pem, MAX_PEM);
    OPENSSL_cleanse(pem, sizeof(pem));
    return got;
}
/* -1 if a client key is set but cannot be read or opened. */
static int load_config(void) {
    int bad = 0;
    char val[512];
    if (vk_get("config:acme_domain", val, sizeof(val)) && val[0])
        safe_strcpy(g_acme_domain, val, sizeof(g_acme_domain));
    if (vk_get("config:acme_email", val, sizeof(val)) && val[0])
        safe_strcpy(g_acme_email, val, sizeof(g_acme_email));
    if (vk_get("config:acme_ca", val, sizeof(val)) && val[0])
        safe_strcpy(g_acme_ca, val, sizeof(g_acme_ca));
    if (vk_get("config:acme_challenge_type", val, sizeof(val)) && val[0])
        safe_strcpy(g_acme_challenge_type, val, sizeof(g_acme_challenge_type));
    if (strcmp(g_acme_challenge_type, "dns-01") != 0 &&
        strcmp(g_acme_challenge_type, "tls-alpn-01") != 0) {
        dns_log(LOG_WARNING,
                "[ACME] Unknown config:acme_challenge_type '%s' — defaulting to dns-01\n",
                g_acme_challenge_type);
        safe_strcpy(g_acme_challenge_type, "dns-01", sizeof(g_acme_challenge_type));
    }
    if (vk_get("config:acme_tls_alpn_port", val, sizeof(val)) && val[0])
        g_acme_tls_alpn_port = atoi(val);
    g_acme_star_enabled = vk_get("config:acme_star_enabled", val, sizeof(val)) && !strcmp(val, "1");
    if (vk_get("config:acme_star_lifetime_secs", val, sizeof(val)) && val[0])
        g_acme_star_lifetime_secs = atoi(val);
    if (vk_get("config:acme_star_lifetime_adjust_secs", val, sizeof(val)) && val[0])
        g_acme_star_lifetime_adjust_secs = atoi(val);
    if (vk_get("config:acme_star_duration_secs", val, sizeof(val)) && val[0])
        g_acme_star_duration_secs = atoi(val);
    if (vk_get("config:acme_star_renew_before_secs", val, sizeof(val)) && val[0])
        g_acme_star_renew_before_secs = atol(val);
    vk_get("config:acme_client_cert_pem", g_acme_client_cert_pem, sizeof(g_acme_client_cert_pem));
    if (config_key_load("config:acme_client_key_pem", g_acme_client_key_pem) < 0)
        bad = -1;
    vk_get("config:acme_ca_pem", g_acme_ca_pem, sizeof(g_acme_ca_pem));
    if (vk_get("config:est_server", val, sizeof(val)) && val[0])
        safe_strcpy(g_est_server, val, sizeof(g_est_server));
    if (vk_get("config:est_domain", val, sizeof(val)) && val[0])
        safe_strcpy(g_est_domain, val, sizeof(g_est_domain));
    vk_get("config:est_client_cert_pem", g_est_client_cert_pem, sizeof(g_est_client_cert_pem));
    if (config_key_load("config:est_client_key_pem", g_est_client_key_pem) < 0)
        bad = -1;
    vk_get("config:est_ca_pem", g_est_ca_pem, sizeof(g_est_ca_pem));
    vk_get("acme:account_url", g_acme_account_url, sizeof(g_acme_account_url));
    return bad;
}

static int renewal_check(void) {
    if (store_lost()) /* a new account and certificate would not be used by anyone */
        return -1;
    int unreadable = load_config() < 0;
    unreadable |= cert_current_load() < 0;
    if (!g_acme_domain[0] && !g_est_server[0]) {
        dns_log(LOG_INFO,
                "[PKI] Nothing configured (config:acme_domain / config:est_server empty)\n");
        return 0;
    }
    if (unreadable) {
        dns_log(LOG_ERR, "[PKI] cert:current or a client key cannot be read — no certificate "
                         "is ordered until it can\n");
        return -1;
    }
    if (g_acme_domain[0]) {
        char leftover[512] = "";
        vk_get("acme:star_order_url", leftover, sizeof(leftover));
        /* STAR (enabled, or disabled-but-still-has-an-order-to-cancel) owns
         * the whole renewal decision for this domain — it is a different
         * cadence (short-lived certs, no per-renewal reauthorization) from
         * the fixed-threshold model below, not a variant of it. */
        if (g_acme_star_enabled || leftover[0]) {
            int ok = acme_star_tick();
            if (ok < 0)
                dns_log(LOG_ERR, "[ACME-STAR] recurrent renewal failed\n");
            return ok;
        }
    }
    if (!est_needs_renewal() && !acme_needs_renewal())
        return 0;
    dns_log(LOG_WARNING, "[PKI] Certificate renewal needed\n");
    if (!secret_storable("cert:current")) {
        dns_log(LOG_ERR, "[PKI] a new certificate could not be stored — not ordering one\n");
        return -1;
    }
    int ok = -1;
    if (g_est_server[0]) {
        dns_log(LOG_NOTICE, "[PKI] Trying EST renewal\n");
        ok = est_issue();
        if (ok < 0)
            dns_log(LOG_WARNING, "[PKI] EST failed, trying ACME\n");
    }
    if (ok < 0 && g_acme_domain[0]) {
        dns_log(LOG_NOTICE, "[PKI] Trying ACME renewal\n");
        ok = acme_issue();
    }
    if (ok < 0)
        dns_log(LOG_ERR, "[PKI] All renewal methods failed\n");
    return ok;
}

/* ADR-003 schema-version gate. certd is NOT the seeder (dnsd writes
 * schema:version); it only checks. Absent/Valkey-down is "assume current" and
 * never blocks; an incompatible major (or unparseable value) refuses. Returns 0
 * to proceed, -1 to refuse. */
static int schema_gate(void) {
    char sv[32] = "";
    vk_get("schema:version", sv, sizeof(sv));
    switch (schema_version_check(sv)) {
        case SCHEMA_OK:
            return 0;
        case SCHEMA_MINOR_DIFF:
            dns_log(LOG_WARNING,
                    "[Schema] schema:version %s differs in minor from compiled %s — continuing\n",
                    sv, SCHEMA_VERSION_STR);
            return 0;
        case SCHEMA_ABSENT:
            dns_log(LOG_INFO, "[Schema] schema:version absent — assuming compiled %s\n",
                    SCHEMA_VERSION_STR);
            return 0;
        default: /* SCHEMA_MAJOR_DIFF or SCHEMA_MALFORMED */
            dns_log(
                LOG_ERR,
                "[Schema] schema:version %s incompatible with compiled %s — refusing to start\n",
                sv[0] ? sv : "(unparseable)", SCHEMA_VERSION_STR);
            return -1;
    }
}

#ifndef UNIT_TEST
/* CSA-SBX-002: certd parses CA responses (ACME JSON, EST) and, for
 * tls-alpn-01, briefly accepts inbound TLS, so it confines itself like the
 * other daemons: privilege drop (when started as root), optional
 * chroot/mountns, seccomp. Config: config:certd_{chroot_dir,isolation_mode,
 * privdrop_user,privdrop_group,seccomp_mode}, env CERTD_{CHROOT,ISOLATION,
 * USER,GROUP,SECCOMP}, read before confinement. seccomp defaults to audit
 * until a syscall harvest validates enforce. GETADDRINFO: certd resolves the
 * CA/EST host names. It keeps CAP_NET_BIND_SERVICE (and nothing else) because
 * the tls-alpn-01 listener is bound on demand, after confinement, on
 * config:certd_alpn_listen (env CERTD_ALPN_LISTEN wins; CLAUDE-anycast.md):
 * the addresses to serve the challenge on, and no others. Not set: the
 * wildcard, which cannot share port 443 with public DoH. An anycast address
 * cannot be validated this way; use dns-01 with anycast.
 *
 * config:acme_tls_alpn_port (default 443 — the port the validator dials). A
 * chroot must carry resolv.conf/nsswitch.conf and the system CA bundle at its
 * usual path: each request loads the default verify paths. */
static void apply_certd_sandbox(void) {
    sandbox_config_t sb;
    sandbox_config_load(&sb, "certd", "CERTD", vk_get);
    sb.seccomp_default = SANDBOX_SECCOMP_AUDIT;
    sb.extra_syscall_groups = SANDBOX_SYS_GETADDRINFO;
    sb.keep_net_bind_service = 1;
    sb.log = dns_log;
    sb.tag = "certd";
    sandbox_apply(&sb);
}

int main(int argc, char **argv) {
    int once = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--once"))
            once = 1;
        else {
            fprintf(stderr, "usage: %s [--once]\n", argv[0]);
            return 2;
        }
    }
    /* Add 2 (RFC 8737) gives certd its first inbound listener — a validator
     * that resets the connection mid-write would otherwise SIGPIPE-kill the
     * whole daemon, same reason every other listening daemon ignores it. */
    signal(SIGPIPE, SIG_IGN);
    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    dns_log(LOG_NOTICE, "[certd] Starting (renewal check every %ds%s)\n", RENEW_CHECK_SECS,
            once ? ", --once" : "");
    /* est_cacerts is exercised on demand only; reference it so a build with
     * the function unused still compiles clean under -Wall. */
    (void) est_cacerts;
    if (sec_startup("certd", dns_log) != 0)
        return 1;
    valkey_env_load();
    if (store_open() != 0 || schema_gate() != 0)
        return 1;
    /* No thread exists yet; the tls-alpn-01 accept thread is created later
     * from this one and inherits the sandbox (and the kept capability). */
    apply_certd_sandbox();
    if (once)
        return renewal_check() < 0 ? 1 : 0;
    for (;;) {
        renewal_check();
        sleep(RENEW_CHECK_SECS);
    }
    return 0;
}
#endif /* UNIT_TEST */
