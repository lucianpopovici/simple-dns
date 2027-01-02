/* apid.c — HTTP/HTTPS front for DoH and management (migration Step 4).
 *
 * The in-house alternative to a reverse proxy (decision recorded in
 * CLAUDE-migration.md Step 4): one small daemon owns every HTTP surface that
 * used to be embedded in dns_server.c, so the authoritative core never parses
 * HTTP or terminates web TLS again.
 *
 *   - DoH (RFC 8484): GET/POST /dns-query. The DNS message is forwarded to
 *     dnsd over loopback UDP (TCP retry when the reply is truncated) — apid
 *     never interprets DNS payloads.
 *   - Management API (same endpoints the monolith served): list, update,
 *     delete, zone, config, zone/list, zone/add, zone/del. Every write
 *     goes to Valkey only — apid calls nothing inside dnsd. dnsd applies the
 *     in-memory state it derives from those keys (SOA serial, zone table,
 *     TLS PEMs) live via Valkey keyspace notifications (migration Step 6);
 *     zone records themselves are read live per query already.
 *   - /health (apid itself) and /metrics (proxied from dnsd's localhost-only
 *     read-only endpoint).
 *
 * Listeners, one protocol each (CLAUDE-apid-http2.md Add 3); 0 turns one off:
 *   config:apid_mgmt_listen   Addresses of http_port, http1_port and https_port
 *   config:apid_doh_listen    Addresses of doh_tls_port (public DoH)
 *                             (env APID_MGMT_LISTEN / APID_DOH_LISTEN win;
 *                             CLAUDE-anycast.md). Not set: the wildcard, IPv4
 *                             and IPv6. apid_doh_listen needs apid_mgmt_listen,
 *                             and no address may be in both.
 *   config:http_port   (8053) cleartext — is_mgmt=0: DoH, health, metrics,
 *                      DDNS /update + /delete gated by config:ddns_secret and
 *                      config:ddns_allow_suffix. HTTP/1.0 unless http1_port
 *                      says otherwise.
 *   config:http1_port  (= http_port)  HTTP/1.0 cleartext, the same endpoints.
 *                      Equal to http_port, that port serves HTTP/1.0 only; 0
 *                      or another number gives http_port HTTP/2 (prior
 *                      knowledge).
 *   config:doh_tls_port (0)   HTTP/2 over TLS for the public: /dns-query and
 *                      /health only, no client certificate ever requested,
 *                      relayed to config:doh_backend (dnsd or resolverd)
 *   config:https_port  (8443) HTTP/2 over TLS — is_mgmt=1 when mTLS verifies the
 *                      client against config:mtls_ca_pem; required for
 *                      /list, /zone, /config, /zone/{list,add,del},
 *                      /reverse/classless, /enum/provision
 *                      (CSA-AUTH-003/004: the DDNS secret opens only
 *                      /update and /delete)
 *
 * TLS material: cert:current (written by certd), falling back to
 * config:tls_cert_pem / config:tls_key_pem; hot-reloaded live via Valkey
 * keyspace notifications (migration Step 6). Env: DNS_VALKEY_HOST/PORT/PASSWORD.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <ctype.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <pthread.h>
#include <syslog.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "apid_h2.h"
#include "apid_req.h"
#include "dns_wire.h"
#include "secret_vk.h"
#include "policy_store.h"
#include "relay_pool.h"
#include "policy_live.h"
#include "sandbox.h"
#include "svc_listen.h"

#define HTTP_BUF 16384
#define MAX_PEM 65536
#define DNS_BUF 65535
#define RELAY_WORKERS 64
#define RELAY_QUEUE 1024
#define RESOLVER_MAX_DNS 8192                  /* resolverd's DNS_BUF */
#define RESOLVER_TIMEOUT_MS 8000               /* it recurses before it says SERVFAIL */
#define HTTP1_BUF (APID_MAX_TARGET + HTTP_BUF) /* a full-size DoH GET or POST */
#define DEFAULT_TTL 60
#define MAX_ZONES_LIST 64  /* cap on zones scanned for longest-suffix resolution */
#define LIST_KEYS_MAX 1024 /* cap on keys collected per prefix by /list and /zone/list */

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
static int g_http_port = 8053;
static int g_https_port = 8443;
static int g_http1_port = -1; /* HTTP/1.0 cleartext; unset means g_http_port */
static relay_pool_t *g_relay_pool = NULL;
/* The public DoH port (CLAUDE-apid-http2.md Add 4). */
static int g_doh_tls_port = 0;
static int g_doh_resolver = 0; /* config:doh_backend=resolverd */
static int g_doh_resolver_port = 5354;
static int g_doh_alt_svc_port = 0;
static char g_doh3_adn[256] = "";
static SSL_CTX *g_doh_ctx = NULL;
static int g_dns_port = 5353; /* dnsd's UDP/TCP port on loopback */
static char g_tls_cert_pem[MAX_PEM] = "";
static char g_tls_key_pem[MAX_PEM] = "";
static char g_mtls_ca_pem[MAX_PEM] = "";
static SSL_CTX *g_https_ctx = NULL;
static pthread_mutex_t g_tls_mutex = PTHREAD_MUTEX_INITIALIZER;

static const char *cfgenv(const char *k, const char *def) {
    const char *v = getenv(k);
    return v ? v : def;
}

/* ── Valkey — thin wrappers over the shared libdnswire RESP client (see
 * dns_wire.h: vkc_connect_to/vkc_ensure_to/vkc_cmd). apid used to carry its
 * own copy (same shape as certd.c/mdnsd.c); repointed at the shared version
 * so a parser fix only has to happen once. ─────────────────────────────── */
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
/* A read of this request failed: an empty result says nothing. */
static __thread int t_vk_err;

static int vk_get(const char *key, char *out, int olen) {
    vkc_reply_t r;
    pthread_mutex_lock(&g_vk_mutex);
    int rc = vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 2, "GET", key);
    pthread_mutex_unlock(&g_vk_mutex);
    if (rc < 0 || r.type == 1)
        t_vk_err = 1;
    if (rc < 0 || r.type != 2)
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
    return sec_vk_set(&v, key, plain);
}
/* CSA-KEY-002: a Valkey that was emptied, or is another one, is not an empty control plane.
 * DNS_STORE_ID names the one to expect; else it is the first one seen. */
static char g_store_id[VKC_STORE_IDLEN] = "";
static int store_lost(void) {
    pthread_mutex_lock(&g_vk_mutex);
    int rc = vkc_store_check(g_store_id, &vk, g_valkey_host, g_valkey_port, g_valkey_pass);
    pthread_mutex_unlock(&g_vk_mutex);
    if (rc == 0)
        dns_log(LOG_ERR, "[Store] this Valkey does not have the data of store %s: answering 503\n",
                g_store_id);
    return rc == 0;
}
static int store_open(void) {
    safe_strcpy(g_store_id, cfgenv("DNS_STORE_ID", ""), sizeof(g_store_id));
    return store_lost() ? -1 : 0;
}
/* Number of keys deleted, or -1 on failure. */
static int vk_del(const char *key) {
    vkc_reply_t r;
    pthread_mutex_lock(&g_vk_mutex);
    int rc = vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 2, "DEL", key);
    pthread_mutex_unlock(&g_vk_mutex);
    return rc == 0 && r.type == 3 ? (int) r.integer : -1;
}

/* Resolve the most-specific configured zone (zone_table:<z>) that `name`
 * belongs to.  Falls back to config:zone_name.  This is how the management API
 * decides which zone's namespace (zone:<z>:* / ddns:<z>:*) a record is written
 * to, mirroring dnsd's longest-suffix zone selection. */
static void resolve_zone(const char *name, char *out, int outsz) {
    out[0] = 0;
    size_t best = 0, nl = strlen(name);
    char keys[MAX_ZONES_LIST][256];
    int nz = 0;
    pthread_mutex_lock(&g_vk_mutex);
    if (vkc_ensure_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass) >= 0) {
        int n = vkc_scan_keys(&vk, "zone_table:*", keys, MAX_ZONES_LIST); /* SCAN, ADR-004 */
        if (n > 0)
            nz = n;
        else if (n < 0)
            t_vk_err = 1;
    } else {
        t_vk_err = 1;
    }
    pthread_mutex_unlock(&g_vk_mutex);
    char zns[MAX_ZONES_LIST][256];
    for (int i = 0; i < nz; i++)
        safe_strcpy(zns[i], keys[i] + 11, sizeof(zns[i])); /* skip "zone_table:" */
    for (int i = 0; i < nz; i++) {
        const char *z = zns[i];
        size_t zl = strlen(z);
        if (zl == 0 || zl > nl || dns_view_base(z))
            continue; /* a view is only ever named by view= */
        int m = (zl == nl && strcasecmp(name, z) == 0) ||
                (nl > zl + 1 && name[nl - zl - 1] == '.' && strcasecmp(name + nl - zl, z) == 0);
        if (m && zl > best) {
            best = zl;
            safe_strcpy(out, z, outsz);
        }
    }
    if (!out[0])
        vk_get("config:zone_name", out, outsz);
}

/* ADR-004: compute the config:zone_serial / config:zone:<z>:serial key for
 * `zn`, mirroring serial_bump_zone's own primary-vs-named-zone logic — used
 * by the transactional helpers below so a write and its serial bump can be
 * queued into the SAME MULTI/EXEC instead of two separate round trips. */
static void zone_serial_key(const char *zn, char *out, size_t outsz) {
    char primary[256] = "";
    vk_get("config:zone_name", primary, sizeof(primary));
    if (!zn || !zn[0] || strcasecmp(zn, primary) == 0)
        safe_strcpy(out, "config:zone_serial", outsz);
    else
        snprintf(out, outsz, "config:zone:%s:serial", zn);
}

/* ADR-004: SET (or SET+EX) key=val and bump zn's serial as one atomic
 * transaction — a management-API client can never observe the new serial
 * without the new record, or vice versa. Returns 1 on success, 0 on failure
 * (already logged at LOG_ERR). */
__attribute__((warn_unused_result)) static int txn_set_and_bump(const char *zn, const char *key,
                                                                const char *val, uint32_t ttl) {
    char ikey[320];
    zone_serial_key(zn, ikey, sizeof(ikey));
    pthread_mutex_lock(&g_vk_mutex);
    if (vkc_ensure_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        dns_log(LOG_ERR, "[apid] Valkey unreachable — %s not applied\n", key);
        return 0;
    }
    vkc_txn_t t;
    vkc_txn_begin(&t, &vk);
    if (ttl > 0) {
        char ts[16];
        snprintf(ts, sizeof(ts), "%u", ttl);
        vkc_txn_queue(&t, 5, "SET", key, val, "EX", ts);
    } else {
        vkc_txn_queue(&t, 3, "SET", key, val);
    }
    vkc_txn_queue(&t, 2, "INCR", ikey);
    vkc_reply_t out[2];
    int ok = vkc_txn_commit(&t, out) == 2;
    pthread_mutex_unlock(&g_vk_mutex);
    if (!ok)
        dns_log(LOG_ERR, "[apid] transaction failed for %s — not applied\n", key);
    return ok;
}

/* ADR-004: DEL 1..n keys and bump zn's serial as one atomic transaction.
 * Returns the number of keys actually deleted (summed from each DEL's
 * integer reply), or -1 on a failed transaction (already logged). */
__attribute__((warn_unused_result)) static int txn_del_and_bump(const char *zn,
                                                                const char *const *keys, int n) {
    char ikey[320];
    zone_serial_key(zn, ikey, sizeof(ikey));
    pthread_mutex_lock(&g_vk_mutex);
    if (vkc_ensure_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        dns_log(LOG_ERR, "[apid] Valkey unreachable — delete not applied\n");
        return -1;
    }
    vkc_txn_t t;
    vkc_txn_begin(&t, &vk);
    for (int i = 0; i < n; i++)
        vkc_txn_queue(&t, 2, "DEL", keys[i]);
    vkc_txn_queue(&t, 2, "INCR", ikey);
    vkc_reply_t out[24];
    int ok = vkc_txn_commit(&t, out) == n + 1;
    pthread_mutex_unlock(&g_vk_mutex);
    if (!ok) {
        dns_log(LOG_ERR, "[apid] delete transaction failed — not applied\n");
        return -1;
    }
    int deleted = 0;
    for (int i = 0; i < n; i++)
        if (out[i].type == 3)
            deleted += (int) out[i].integer;
    return deleted;
}

/* Record-type name <-> number come from libdnswire (type2str/str2type in
 * dns_wire.h) — the single shared table. apid no longer keeps its own copy. */

/* ── TLS context (server side; mTLS when CA provided) ────────────────────── */
static SSL_CTX *tls_ctx_from_pem(const char *cert_pem, const char *key_pem, const char *ca_pem,
                                 int verify_client) {
    if (!cert_pem || !cert_pem[0] || !key_pem || !key_pem[0]) {
        dns_log(LOG_ERR, "[TLS] No cert/key PEM\n");
        return NULL;
    }
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx)
        return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    BIO *bc = BIO_new_mem_buf(cert_pem, -1);
    X509 *cert = PEM_read_bio_X509_AUX(bc, NULL, NULL, NULL);
    if (!cert) {
        BIO_free(bc);
        SSL_CTX_free(ctx);
        dns_log(LOG_ERR, "[TLS] Bad cert PEM\n");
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

/* cert_current_split lives in libdnswire (dns_wire.c) — shared with dnsd and
 * mdnsd so the cert:current parsing exists once. */

/* HTTPS is HTTP/2 only (RFC 9113 §3.2). A client that offers ALPN without h2
 * gets no_application_protocol; one that offers none never reaches the
 * callback and is closed after the handshake. */
static int alpn_select_h2(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg) {
    (void) ssl;
    (void) arg;
    for (unsigned int i = 0; i < inlen && i + 1 + in[i] <= inlen; i += 1u + in[i]) {
        if (in[i] == 2 && !memcmp(in + i + 1, "h2", 2)) {
            *out = in + i + 1;
            *outlen = 2;
            return SSL_TLSEXT_ERR_OK;
        }
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

/* RFC 9113 §9.2: TLS 1.2 only with ephemeral AEAD suites, no renegotiation, no
 * compression. TLS 1.3 needs nothing extra. */
static void tls_ctx_require_h2(SSL_CTX *ctx) {
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_h2, NULL);
    if (SSL_CTX_set_cipher_list(ctx, "ECDHE+AESGCM:ECDHE+CHACHA20") != 1)
        dns_log(LOG_ERR, "[TLS] cannot restrict the TLS 1.2 cipher list\n");
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
}

static void tls_reload(void) {
    pthread_mutex_lock(&g_tls_mutex);
    if (g_https_ctx) {
        SSL_CTX_free(g_https_ctx);
        g_https_ctx = NULL;
    }
    g_https_ctx =
        tls_ctx_from_pem(g_tls_cert_pem, g_tls_key_pem, g_mtls_ca_pem, g_mtls_ca_pem[0] ? 1 : 0);
    if (g_https_ctx) {
        tls_ctx_require_h2(g_https_ctx);
    }
    if (g_doh_ctx) {
        SSL_CTX_free(g_doh_ctx);
        g_doh_ctx = NULL;
    }
    if (g_doh_tls_port) {
        g_doh_ctx = tls_ctx_from_pem(g_tls_cert_pem, g_tls_key_pem, NULL, 0);
        if (g_doh_ctx)
            tls_ctx_require_h2(g_doh_ctx);
    }
    pthread_mutex_unlock(&g_tls_mutex);
    dns_log(LOG_INFO, "[TLS] HTTPS context %s (mTLS %s)\n",
            g_https_ctx ? "loaded" : "unavailable (no cert yet)", g_mtls_ca_pem[0] ? "on" : "off");
}

/* Load TLS material: cert:current preferred, config:tls_*_pem fallback. */
static int tls_material_load(void) {
    static char blob[MAX_PEM], cert[MAX_PEM], key[MAX_PEM];
    int got = vk_get_secret("cert:current", blob, sizeof(blob));
    if (got < 0) { /* not a reason to fall back to an older one */
        dns_log(LOG_ERR, "[TLS] cert:current cannot be read — keeping the current certificate\n");
        return 0;
    }
    if (got && blob[0] && cert_current_split(blob, cert, sizeof(cert), key, sizeof(key)) == 0) {
        if (strcmp(cert, g_tls_cert_pem) || strcmp(key, g_tls_key_pem)) {
            safe_strcpy(g_tls_cert_pem, cert, sizeof(g_tls_cert_pem));
            safe_strcpy(g_tls_key_pem, key, sizeof(g_tls_key_pem));
            return 1;
        }
        return 0;
    }
    char c2[MAX_PEM] = "", k2[MAX_PEM] = "";
    vk_get("config:tls_cert_pem", c2, sizeof(c2));
    vk_get_secret("config:tls_key_pem", k2, sizeof(k2)); /* empty if it cannot be read */
    if (c2[0] && k2[0] && (strcmp(c2, g_tls_cert_pem) || strcmp(k2, g_tls_key_pem))) {
        safe_strcpy(g_tls_cert_pem, c2, sizeof(g_tls_cert_pem));
        safe_strcpy(g_tls_key_pem, k2, sizeof(g_tls_key_pem));
        return 1;
    }
    return 0;
}

/* Reload the HTTPS cert/key (cert:current or config:tls_*) and the mTLS CA,
 * rebuilding the TLS context if anything changed. Used for the boot/reconnect
 * catch-up and on a keyspace notification. */
static void tls_material_reload(void) {
    char ca2[MAX_PEM] = "";
    vk_get("config:mtls_ca_pem", ca2, sizeof(ca2));
    int changed = tls_material_load();
    if (strcmp(ca2, g_mtls_ca_pem)) {
        safe_strcpy(g_mtls_ca_pem, ca2, sizeof(g_mtls_ca_pem));
        changed = 1;
    }
    if (changed) {
        dns_log(LOG_NOTICE, "[TLS] Certificate material changed — reloading\n");
        tls_reload();
    }
}

/* Live reload via Valkey keyspace notifications (migration Step 6). apid owns
 * the HTTPS TLS material, so it watches cert:current plus the config tls_cert_pem,
 * tls_key_pem and mtls_ca_pem keys and hot-reloads — replacing the old 30s poll.
 * A dedicated subscriber connection (separate from the request/reply `vk`);
 * reconnects use capped backoff and re-run the catch-up so nothing is missed. */
#define KEYSPACE_DB 0
/* apid doesn't care which of the 4 watched keys changed — all four feed the
 * one tls_material_reload() catch-up, so both the reconnect callback and the
 * per-key callback just call it unconditionally (matching the hand-rolled
 * loop this replaces, which never inspected the channel name either). */
static void apid_keyspace_catchup(void *ctx) {
    (void) ctx;
    tls_material_reload();
}
static void apid_keyspace_on_key(const char *key, void *ctx) {
    (void) key;
    (void) ctx;
    tls_material_reload();
}

/* ── HTTP plumbing ───────────────────────────────────────────────────────── */
/* Owner-name check for anything that becomes part of a Valkey key
 * (zone:<zone>:<type>:<name>, ddns:<zone>:<type>:<name>). Strips one trailing
 * dot in place, then requires labels of [a-z0-9_-] (the caller lowercases
 * first), 1-63 octets each, 253 octets total; with allow_wild a leading "*"
 * label is also accepted. Rejects ':' (shifts key fields), '|' (pipe
 * encoding), control bytes and empty labels (CSA-AUTH-004). */
static int api_name_ok(char *name, int allow_wild) {
    size_t n = strlen(name);
    if (n > 0 && name[n - 1] == '.')
        name[--n] = 0;
    if (n == 0 || n > 253)
        return 0;
    const char *p = name;
    if (allow_wild && p[0] == '*' && (p[1] == '.' || p[1] == 0)) {
        if (p[1] == 0)
            return 0; /* a bare "*" names no zone */
        p += 2;
    }
    int ll = 0;
    for (; *p; p++) {
        unsigned char c = (unsigned char) *p;
        if (c == '.') {
            if (ll == 0)
                return 0;
            ll = 0;
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return 0;
        if (++ll > 63)
            return 0;
    }
    return ll > 0;
}

/* A field that is stored inside a pipe-encoded value: no '|' (would add a
 * field) and no control bytes (CSA-AUTH-004). */
static int api_value_ok(const char *v) {
    for (const unsigned char *p = (const unsigned char *) v; *p; p++)
        if (*p == '|' || *p < 0x20 || *p == 0x7f)
            return 0;
    return 1;
}

static int api_digits_ok(const char *v);

#define API_RRS_MAX 32 /* records of one SRV or NAPTR set: as many as dnsd signs together */

/* Is `v` a well-formed SRV "priority|weight|port|target" or NAPTR
 * "order|preference|flags|services|regexp|replacement"? NULL, or what is wrong. The
 * regexp may contain '|' (as in stored_rdata). */
static const char *api_rr_error(uint16_t type, const char *v) {
    char b[1200], *f[6] = {b, b, b, b, b, b}, *p = b;
    int naptr = type == DNS_TYPE_NAPTR, nf = naptr ? 6 : 4;
    for (const unsigned char *c = (const unsigned char *) v; *c; c++)
        if (*c < 0x20 || *c == 0x7f)
            return "control characters are not allowed";
    if (strlen(v) >= sizeof(b))
        return "too long";
    safe_strcpy(b, v, sizeof(b));
    for (int i = 0; i < nf; i++) {
        f[i] = p;
        char *bar = naptr && i == 4 ? strrchr(p, '|') : strchr(p, '|');
        if (i == nf - 1 ? bar != NULL : bar == NULL)
            return naptr ? "want order|preference|flags|services|regexp|replacement"
                         : "want priority|weight|port|target";
        if (bar) {
            *bar = 0;
            p = bar + 1;
        }
    }
    for (int i = 0; i < (naptr ? 2 : 3); i++)
        if (!f[i][0] || !api_digits_ok(f[i]) || strlen(f[i]) > 5 || atoi(f[i]) > 65535)
            return "a number must be 0 to 65535";
    char *name = f[nf - 1];
    strlower(name);
    if (strcmp(name, ".") != 0 && !api_name_ok(name, 0))
        return "bad target or replacement name";
    if (naptr) {
        for (const char *c = f[2]; *c; c++)
            if (!isalnum((unsigned char) *c))
                return "flags are letters and digits";
        if (strlen(f[2]) > 255 || strlen(f[3]) > 255 || strlen(f[4]) > 255)
            return "flags, services or regexp is longer than 255";
        if (f[4][0] && strcmp(name, ".") != 0)
            return "a regexp and a replacement exclude each other (RFC 3403 4.1)";
    }
    return NULL;
}

/* The value to store for all `value`s of the request, malloc'd; or NULL and *err. */
static char *api_rrset(uint16_t type, uint32_t ttl, const char *params, const char **err) {
    char one[4096]; /* cut off only if the text is too long for api_rr_error() anyway */
    stored_set_t t = {.ttl = ttl};
    char *val = NULL;
    *err = NULL;
    for (int i = 0; !*err && qs_get_nth(params, "value", i, one, sizeof(one)); i++) {
        uint8_t rd[RDATA_MAX], c[RDATA_MAX];
        *err = i >= API_RRS_MAX ? "too many records" : api_rr_error(type, one);
        if (*err)
            break;
        int n = stored_rdata(type, one, rd, sizeof(rd));
        int cl = n > 0 ? canon_rdata(rd, n, 0, n, type, c, sizeof(c)) : -1;
        if (cl <= 0)
            *err = "a record cannot be encoded";
        else
            stored_set_add(&t, c, (uint16_t) cl);
    }
    if (!*err && (t.failed || !t.n || !(val = stored_set_value(type, &t))))
        *err = "the records do not fit";
    stored_set_free(&t);
    return val;
}

static int api_digits_ok(const char *v) {
    if (!v[0])
        return 1; /* optional field, caller applies the default */
    for (const char *p = v; *p; p++)
        if (*p < '0' || *p > '9')
            return 0;
    return strlen(v) <= 10;
}

/* ── DNS forwarding to dnsd over loopback ────────────────────────────────── */
/* UDP first; if the response has TC set, retry over TCP (RFC 7766 framing).
 * Returns response length or -1. */

/* DoH relayed on the calling thread: forward and answer as
 * application/dns-message. The relay prefixes a PROXY v2 header carrying this
 * HTTP client's address, so dnsd's RRL, cookies and ACLs see the real DoH
 * client, not apid's 127.0.0.1 (CSA-AUTH-006). Shared relay: libdnswire. */
static void handle_doh(const api_req_t *rq, api_resp_t *rs) {
    if (api_doh_token(rq->path)) {
        api_send(rs, 404, "unknown endpoint\n"); /* cleartext: no tokens */
        return;
    }
    uint8_t pkt[DNS_BUF];
    int plen = doh_extract(rq, pkt, sizeof(pkt), rs);
    if (plen < 0)
        return;
    uint8_t resp[DNS_BUF];
    int rlen =
        dns_relay_loopback(g_dns_port, rq->have_peer ? (const struct sockaddr *) &rq->peer : NULL,
                           pkt, plen, resp, sizeof(resp));
    if (rlen < 0) {
        api_send(rs, 502, "dns relay failed\n");
        return;
    }
    api_reply(rs, 200, "application/dns-message", resp, rlen);
}

/* /metrics — proxied from dnsd's localhost-only read-only endpoint */
static void handle_metrics(api_resp_t *rs) {
    char dnsd_http[16];
    snprintf(dnsd_http, sizeof(dnsd_http), "%d", g_http_port);
    char port_s[64];
    int dport = 0;
    if (vk_get("config:metrics_port", port_s, sizeof(port_s)) && port_s[0])
        dport = atoi(port_s);
    if (dport <= 0)
        dport = 8054; /* dnsd's fixed default */
    int tfd = socket(AF_INET, SOCK_STREAM, 0);
    if (tfd < 0) {
        api_send(rs, 502, "metrics unavailable\n");
        return;
    }
    struct timeval tv = {.tv_sec = 3};
    setsockopt(tfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(tfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(dport)};
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (connect(tfd, (struct sockaddr *) &sa, sizeof(sa)) != 0) {
        close(tfd);
        api_send(rs, 502, "metrics unavailable\n");
        return;
    }
    const char *req = "GET /metrics HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    if (send(tfd, req, strlen(req), MSG_NOSIGNAL) < 0) {
        close(tfd);
        api_send(rs, 502, "metrics unavailable\n");
        return;
    }
    char buf[HTTP_BUF];
    int total = 0;
    for (;;) {
        ssize_t n = recv(tfd, buf + total, sizeof(buf) - 1 - total, 0);
        if (n <= 0)
            break;
        total += (int) n;
        if (total >= (int) sizeof(buf) - 1)
            break;
    }
    close(tfd);
    buf[total] = 0;
    if (total <= 0) {
        api_send(rs, 502, "metrics unavailable\n");
        return;
    }
    /* take status, content type and body from dnsd's HTTP/1.0 reply */
    int code = 0;
    char *body = strstr(buf, "\r\n\r\n");
    if (!body || sscanf(buf, "HTTP/%*s %d", &code) != 1) {
        api_send(rs, 502, "metrics unavailable\n");
        return;
    }
    char ctype[96] = "text/plain";
    char *ct = strcasestr(buf, "content-type:");
    if (ct && ct < body) {
        ct += 13;
        while (*ct == ' ')
            ct++;
        size_t n = strcspn(ct, "\r\n");
        if (n > 0 && n < sizeof(ctype)) {
            memcpy(ctype, ct, n);
            ctype[n] = 0;
        }
    }
    body += 4;
    api_reply(rs, code, ctype, body, total - (int) (body - buf));
}

/* Read an HTTP request: loop until the CRLFCRLF header terminator, then until the
 * Content-Length body bytes are present — all bounded by `bufsz` and the socket's
 * SO_RCVTIMEO. A single recv() (the old behaviour) truncated any DoH POST body
 * split across TCP segments and had no body-size handling (CSA-DOS-001). Returns
 * total bytes read (NUL-terminated) or -1. */
static int http_read_request(int fd, SSL *ssl, char *buf, int bufsz) {
    int total = 0;
    int hdr_end = -1;
    long content_len = -1;
    while (total < bufsz - 1) {
        int n = ssl ? SSL_read(ssl, buf + total, bufsz - 1 - total)
                    : (int) recv(fd, buf + total, bufsz - 1 - total, 0);
        if (n <= 0)
            break; /* EOF / timeout / error */
        total += n;
        buf[total] = 0;
        if (hdr_end < 0) {
            char *e = strstr(buf, "\r\n\r\n");
            if (e) {
                hdr_end = (int) (e - buf) + 4;
                char *cl = strcasestr(buf, "content-length:");
                if (cl && cl < buf + hdr_end) {
                    content_len = strtol(cl + 15, NULL, 10);
                    if (content_len < 0)
                        content_len = 0;
                    if (content_len > bufsz - 1)
                        content_len = bufsz - 1; /* capped by the buffer */
                }
            }
        }
        if (hdr_end >= 0 && (content_len < 0 || total - hdr_end >= content_len))
            break; /* headers complete and full body (or no body) received */
    }
    return total > 0 ? total : -1;
}

/* ── Policy versions (CLAUDE-policy.md Add 2), management only ───────────── */
#define POLICY_WARN_MAX 8192
#define POLICY_REPLY_MAX (3 * POLICY_WARN_MAX)

/* {"ok":...,"version":N,"warnings":[...]} from newline-separated warnings. */
static void policy_reply(api_resp_t *rs, long version, char *warnings) {
    char *out = malloc(POLICY_REPLY_MAX);
    if (!out) {
        api_send(rs, 500, "out of memory\n");
        return;
    }
    int n = snprintf(out, POLICY_REPLY_MAX, "{\"ok\":true,\"version\":%ld,\"warnings\":[", version);
    const char *sep = "";
    char *sp = NULL;
    for (char *w = strtok_r(warnings, "\n", &sp); w && n < POLICY_REPLY_MAX - 1024;
         w = strtok_r(NULL, "\n", &sp)) {
        char esc[900];
        json_escape(w, esc, sizeof(esc));
        n += snprintf(out + n, (size_t) (POLICY_REPLY_MAX - n), "%s\"%s\"", sep, esc);
        sep = ",";
    }
    n += snprintf(out + n, (size_t) (POLICY_REPLY_MAX - n), "]}\n");
    api_reply(rs, 200, "application/json", out, n);
    free(out);
}

static void policy_error(api_resp_t *rs, int code, const char *msg) {
    char esc[600];
    char out[700];
    json_escape(msg, esc, sizeof(esc));
    int n = snprintf(out, sizeof(out), "{\"ok\":false,\"error\":\"%s\"}\n", esc);
    api_reply(rs, code, "application/json", out, n);
}

/* POST /policy/check and /policy/put take the bundle as the body;
 * POST /policy/activate?version=N. */
static void handle_policy(const api_req_t *rq, api_resp_t *rs) {
    int check = !strcmp(rq->path, "/policy/check");
    int put = !strcmp(rq->path, "/policy/put");
    int activate = !strcmp(rq->path, "/policy/activate");
    if (!check && !put && !activate) {
        api_send(rs, 404, "not found\n");
        return;
    }
    if (strcasecmp(rq->method, "POST") != 0) {
        api_send(rs, 405, "use POST\n");
        return;
    }
    if (!activate && (rq->blen == 0 || strlen((const char *) rq->body) != (size_t) rq->blen)) {
        policy_error(rs, 400, "the body must be the policy text");
        return;
    }
    long version = 0;
    if (activate) {
        char v[24] = "";
        char *end = NULL;
        qs_get(rq->qs, "version", v, sizeof(v));
        version = strtol(v, &end, 10);
        if (!v[0] || *end || version <= 0) {
            policy_error(rs, 400, "version=N is required");
            return;
        }
    }
    pol_served_t *served = malloc(sizeof(*served));
    char *warnings = calloc(1, POLICY_WARN_MAX);
    char err[512] = "cannot read from Valkey";
    int rc = -1;
    int code = 503;
    pthread_mutex_lock(&g_vk_mutex);
    pol_store_t st = {&vk, g_valkey_host, g_valkey_port, g_valkey_pass};
    if (served && warnings && vkc_ensure_to(&vk, st.host, st.port, st.pass) >= 0 &&
        pol_store_served(&st, served) == 0) {
        pol_env_t env = {.apexes = served->ptrs,
                         .napexes = served->n,
                         .warnings = warnings,
                         .warnlen = POLICY_WARN_MAX,
                         .dnsd_deny = served->dnsd_deny};
        code = 400;
        pol_store_fill_env(&st, &env);
        policy_t *p = NULL;
        char *bundle = NULL;
        if (check) {
            rc = pol_bundle_check((const char *) rq->body, &env, &p, err, sizeof(err));
        } else if (put) {
            version = pol_store_put(&st, (const char *) rq->body, &env, err, sizeof(err));
            rc = version > 0 ? 0 : -1;
            if (rc == 0)
                rc = pol_bundle_check((const char *) rq->body, &env, &p, err, sizeof(err));
        } else {
            bundle = pol_store_bundle(&st, version, err, sizeof(err));
            if (bundle)
                rc = pol_bundle_check(bundle, &env, &p, err, sizeof(err));
        }
        if (rc == 0 && activate) {
            /* activation compiles again; keep the warnings of the pass above */
            pol_env_t quiet = env;
            quiet.warnings = NULL;
            rc = pol_store_activate(&st, version, &quiet, err, sizeof(err));
        }
        policy_free(p);
        free(bundle);
    }
    pthread_mutex_unlock(&g_vk_mutex);
    if (rc == 0) {
        if (activate)
            dns_log(LOG_INFO, "[apid] policy version %ld activated\n", version);
        policy_reply(rs, version, warnings);
    } else {
        policy_error(rs, code, err);
    }
    free(served);
    free(warnings);
}

/* ── Request handler (ported from the monolith's handle_api; every side
 *    effect is a Valkey write — nothing reaches into dnsd's memory) ──────── */
/* "No such zone" may only mean that Valkey could not be asked. 1 = answered 503. */
static int api_valkey_down(api_resp_t *rs) {
    if (t_vk_err)
        api_send(rs, 503, "Valkey cannot be read\n");
    return t_vk_err;
}

/* The view= of a management call, in the body or the query: 1 found, 0 none, or -1 with the
 * answer sent. An empty or bad one is an error: without it, the record would be public. */
static int req_view(const api_req_t *rq, api_resp_t *rs, char *view, int cap) {
    char other[DNS_VIEW_LEN + 8] = "";
    int in_body = rq->body && qs_get((const char *) rq->body, "view", view, cap);
    int in_qs = qs_get(rq->qs, "view", in_body ? other : view, in_body ? (int) sizeof(other) : cap);
    if (!in_body && !in_qs)
        return 0;
    if (!dns_view_name_ok(view) || (in_body && in_qs && strcmp(view, other) != 0)) {
        api_send(rs, 400, "bad view: 1 to 32 of a-z, 0-9 and '-'\n");
        return -1;
    }
    return 1;
}

/* The zone_table entry of a view of zn: 1 there, 0 absent, -1 = not known (answer sent) or no
 * possible name. vz gets the name of its zone. */
static int view_lookup(api_resp_t *rs, const char *view, const char *zn, char *vz, size_t cap) {
    char k[300], val[2048];
    int n = snprintf(vz, cap, "%s" DNS_VIEW_LABEL "%s", view, zn);
    if (n < 0 || n > 240) { /* zone_table:<it> has to fit where keys are listed */
        api_send(rs, 400, "the zone's name is too long for a view\n");
        return -1;
    }
    snprintf(k, sizeof(k), "zone_table:%s", vz);
    int there = vk_get(k, val, sizeof(val));
    return !there && api_valkey_down(rs) ? -1 : there;
}

/* Replace zn, the zone of `name`, by the given view of it. 0 = the answer is sent. */
static int view_for_record(api_resp_t *rs, const char *view, const char *name, uint16_t type,
                           char *zn, size_t cap) {
    char vz[256];
    if (!dns_name_in_suffix(name, zn)) { /* resolve_zone falls back to the primary zone */
        api_send(rs, 400, "no authoritative zone for that name\n");
        return 0;
    }
    if (strcasecmp(name, zn) == 0 &&
        (type == DNS_TYPE_SOA || type == DNS_TYPE_NS || type == DNS_TYPE_DS ||
         type == DNS_TYPE_CNAME || type == DNS_TYPE_DNSKEY || type == DNS_TYPE_CDS ||
         type == DNS_TYPE_CDNSKEY || type == DNS_TYPE_ZONEMD || type == DNS_TYPE_CSYNC)) {
        api_send(rs, 400, "a view cannot have that type at the zone's own name\n");
        return 0;
    }
    int there = view_lookup(rs, view, zn, vz, sizeof(vz));
    if (there == 0)
        api_send(rs, 404, "that zone has no such view: make it with /zone/add\n");
    if (there <= 0)
        return 0;
    safe_strcpy(zn, vz, cap);
    return 1;
}

/* RFC 6672 2.3, 2.4 and 3.3: why a DNAME, CNAME or NS cannot be stored at `name`, or NULL. */
static const char *dname_clash(uint16_t type, const char *zn, const char *name, const char *value) {
    char k[600], v[ZVAL_MAX], lower[512];
    const char *base = dns_view_base(zn);
    int apex = strcasecmp(name, base ? base : zn) == 0;
    if (type == DNS_TYPE_DNAME) {
        safe_strcpy(lower, value, sizeof(lower));
        strlower(lower);
        size_t l = strlen(lower);
        if (l > 1 && lower[l - 1] == '.')
            lower[--l] = 0;
        if (strcmp(lower, ".") != 0 && !api_name_ok(lower, 0))
            return "bad DNAME target\n";
        if (name[0] == '*')
            return "a DNAME does not work as a wildcard\n";
        snprintf(k, sizeof(k), "zone:%s:CNAME:%s", zn, name);
        if (vk_get(k, v, sizeof(v)))
            return "that name has a CNAME: it cannot have a DNAME too\n";
        snprintf(k, sizeof(k), "zone:%s:NS:%s", zn, name);
        if (!apex && vk_get(k, v, sizeof(v)))
            return "that name is delegated (NS): it cannot have a DNAME too\n";
    } else if (type == DNS_TYPE_CNAME || (type == DNS_TYPE_NS && !apex)) {
        snprintf(k, sizeof(k), "zone:%s:DNAME:%s", zn, name);
        if (vk_get(k, v, sizeof(v)))
            return "that name has a DNAME: it cannot have a CNAME or a delegation too\n";
    }
    return NULL;
}

/* A comma-separated list of addresses, with a prefix length or a port. */
static int addr_list_ok(const char *v) {
    return strspn(v, "0123456789abcdefABCDEF.:/, ") == strlen(v);
}

/* Put new lists (NULL: keep) into fields 8 and 9 of a zone_table value. */
static int view_set_lists(const char *old, const char *allow, const char *notify, char *head,
                          size_t hcap, char *out, size_t cap) {
    const char *f[9] = {old};
    for (int i = 1; i < 9; i++) {
        const char *bar = strchr(f[i - 1], '|');
        if (!bar)
            return 0;
        f[i] = bar + 1;
    }
    if ((size_t) (f[7] - old) >= hcap)
        return 0;
    memcpy(head, old, (size_t) (f[7] - old));
    head[f[7] - old] = 0;
    const char *rest = f[8] + strcspn(f[8], "|"); /* "" or |soa_ttl */
    int n =
        snprintf(out, cap, "%s%.*s|%.*s%s", head,
                 allow ? (int) strlen(allow) : (int) (f[8] - f[7] - 1), allow ? allow : f[7],
                 notify ? (int) strlen(notify) : (int) (rest - f[8]), notify ? notify : f[8], rest);
    return n > 0 && (size_t) n < cap;
}

/* How many zone_table entries match, or -1. */
static int count_zones(const char *pattern) {
    char keys[MAX_ZONES_LIST][256];
    int n = -1;
    pthread_mutex_lock(&g_vk_mutex);
    if (vkc_ensure_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass) >= 0)
        n = vkc_scan_keys(&vk, pattern, keys, MAX_ZONES_LIST);
    pthread_mutex_unlock(&g_vk_mutex);
    return n;
}

static void api_handle(const api_req_t *rq, api_resp_t *rs) {
    t_vk_err = 0;
    const char *method = rq->method;
    const char *path = rq->path;
    const char *qs = rq->qs;
    int is_mgmt = rq->is_mgmt;

    /* DoH endpoint (RFC 8484) */
    if (api_doh_path(path)) {
        handle_doh(rq, rs);
        return;
    }

    if (!strcmp(path, "/health")) {
        api_send(rs, 200, "ok\n");
        return;
    }
    if (!strcmp(path, "/metrics")) {
        handle_metrics(rs);
        return;
    }

    /* /list dumps every zone:* and ddns:* record — operator-only, never
     * unlocked by the DDNS secret (CSA-AUTH-003). */
    if (!strcmp(path, "/list")) {
        if (!is_mgmt) {
            api_send(rs, 403, "forbidden\n");
            return;
        }
        char body[HTTP_BUF];
        int bp = 0;
        char zn[256] = "", zs[32] = "";
        vk_get("config:zone_name", zn, sizeof(zn));
        vk_get("config:zone_serial", zs, sizeof(zs));
        bp += snprintf(body + bp, sizeof(body) - bp, "Zone: %s  Serial: %s\n\n", zn, zs);
        pthread_mutex_lock(&g_vk_mutex);
        if (vkc_ensure_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass) >= 0) {
            const char *pfxs[] = {"ddns:*", "zone:*", NULL};
            char keys[LIST_KEYS_MAX][256]; /* per-call stack buffer — not static, api_handle can
                                               run concurrently on the HTTP and HTTPS threads */
            for (int pi = 0; pfxs[pi]; pi++) {
                int nk = vkc_scan_keys(&vk, pfxs[pi], keys, LIST_KEYS_MAX); /* SCAN, ADR-004 */
                for (int i = 0; i < nk && bp < (int) sizeof(body) - 256; i++) {
                    vkc_reply_t vr;
                    vkc_cmd(&vk, &vr, 2, "GET", keys[i]);
                    vkc_reply_t tr;
                    vkc_cmd(&vk, &tr, 2, "TTL", keys[i]);
                    bp += snprintf(body + bp, sizeof(body) - bp, "  %-50s = %s  TTL=%ld\n", keys[i],
                                   vr.str, tr.type == 3 ? tr.integer : -1L);
                }
            }
        }
        pthread_mutex_unlock(&g_vk_mutex);
        api_send(rs, 200, body);
        return;
    }

    if (!strncmp(path, "/policy/", 8)) {
        if (!is_mgmt)
            api_send(rs, 403, "forbidden\n");
        else
            handle_policy(rq, rs);
        return;
    }

    /* Auth for the write paths below: mTLS listener, or ?key=<ddns_secret> */
    char akey[128] = {0};
    qs_get(qs, "key", akey, sizeof(akey));
    if (!is_mgmt) {
        char secret[256] = "";
        /* empty, so 403, if it cannot be read or opened */
        vk_get_secret("config:ddns_secret", secret, sizeof(secret));
        /* Constant-time compare (CSA-TIME-001): strcmp short-circuits on the
         * first differing byte, leaking a timing oracle on the DDNS secret. */
        size_t la = strlen(akey);
        size_t ls = strlen(secret);
        if (!secret[0] || la != ls || CRYPTO_memcmp(akey, secret, ls) != 0) {
            api_send(rs, 403, "forbidden\n");
            return;
        }
    }
    /* /zone writes are an operator action: the DDNS secret must not reach
     * them (CSA-AUTH-004 — it could write NS at the apex or an ACME TXT). */
    if (!strcmp(path, "/zone") && !is_mgmt) {
        api_send(rs, 403, "forbidden\n");
        return;
    }
    if (store_lost()) {
        api_send(rs, 503, "Valkey has lost its data\n");
        return;
    }
    char view[DNS_VIEW_LEN + 8] = "";
    if (req_view(rq, rs, view, sizeof(view)) < 0)
        return;
    if (view[0] && strcmp(path, "/zone") && strcmp(path, "/zone/add") &&
        strcmp(path, "/zone/del")) {
        api_send(rs, 400, "view= is for /zone, /zone/add and /zone/del\n");
        return;
    }
    char hostname[256] = {0};
    qs_get(qs, "hostname", hostname, sizeof(hostname));
    if (hostname[0])
        strlower(hostname);
    /* DDNS: hostname must be a plain owner name inside
     * config:ddns_allow_suffix — the same ACL dnsd applies to RFC 2136
     * UPDATE, one shared implementation (dns_name_in_suffix). */
    if (!strcmp(path, "/update") || !strcmp(path, "/delete")) {
        if (hostname[0] && !api_name_ok(hostname, 0)) {
            api_send(rs, 400, "bad hostname\n");
            return;
        }
        char suffix[256] = "";
        vk_get("config:ddns_allow_suffix", suffix, sizeof(suffix));
        if (hostname[0] && !dns_name_in_suffix(hostname, suffix)) {
            dns_log(LOG_WARNING, "[DDNS] REFUSED %s of %s — outside ddns_allow_suffix [%s]\n", path,
                    hostname, suffix);
            api_send(rs, 403, "hostname outside ddns_allow_suffix\n");
            return;
        }
    }

    /* DDNS update */
    if (!strcmp(path, "/update")) {
        char ip[64] = {0}, ip6[64] = {0}, ttls[16] = {0};
        qs_get(qs, "ip", ip, sizeof(ip));
        qs_get(qs, "ip6", ip6, sizeof(ip6));
        qs_get(qs, "ttl", ttls, sizeof(ttls));
        if (!hostname[0]) {
            api_send(rs, 400, "missing hostname\n");
            return;
        }
        uint32_t ttl = ttls[0] ? (uint32_t) atoi(ttls) : DEFAULT_TTL;
        if (ttl < 10)
            ttl = 10;
        char zn[256];
        resolve_zone(hostname, zn, sizeof(zn));
        if (!zn[0]) {
            if (api_valkey_down(rs))
                return;
            api_send(rs, 400, "no authoritative zone for that hostname\n");
            return;
        }
        char vkey[600], rbody[700];
        if (ip[0]) {
            struct in_addr a4;
            if (inet_pton(AF_INET, ip, &a4) != 1) {
                api_send(rs, 400, "bad ip\n");
                return;
            }
            snprintf(vkey, sizeof(vkey), "ddns:%s:A:%s", zn, hostname);
            if (!txn_set_and_bump(zn, vkey, ip, ttl)) {
                api_send(rs, 503, "not stored: Valkey did not take the change\n");
                return;
            }
            snprintf(rbody, sizeof(rbody), "ok: %s A %s TTL=%u\n", hostname, ip, ttl);
            api_send(rs, 200, rbody);
        } else if (ip6[0]) {
            struct in6_addr a6;
            if (inet_pton(AF_INET6, ip6, &a6) != 1) {
                api_send(rs, 400, "bad ip6\n");
                return;
            }
            snprintf(vkey, sizeof(vkey), "ddns:%s:AAAA:%s", zn, hostname);
            if (!txn_set_and_bump(zn, vkey, ip6, ttl)) {
                api_send(rs, 503, "not stored: Valkey did not take the change\n");
                return;
            }
            snprintf(rbody, sizeof(rbody), "ok: %s AAAA %s TTL=%u\n", hostname, ip6, ttl);
            api_send(rs, 200, rbody);
        } else
            api_send(rs, 400, "missing ip or ip6\n");
        return;
    }
    if (!strcmp(path, "/delete")) {
        if (!hostname[0]) {
            api_send(rs, 400, "missing hostname\n");
            return;
        }
        char zn[256];
        resolve_zone(hostname, zn, sizeof(zn));
        if (!zn[0]) {
            if (api_valkey_down(rs))
                return;
            api_send(rs, 400, "no authoritative zone for that hostname\n");
            return;
        }
        char typestr[16] = {0};
        qs_get(qs, "type", typestr, sizeof(typestr));
        char vk2a[600], vk2aaaa[600];
        const char *dkeys[2];
        int ndkeys = 0;
        if (!typestr[0] || !strcasecmp(typestr, "A")) {
            snprintf(vk2a, sizeof(vk2a), "ddns:%s:A:%s", zn, hostname);
            dkeys[ndkeys++] = vk2a;
        }
        if (!typestr[0] || !strcasecmp(typestr, "AAAA")) {
            snprintf(vk2aaaa, sizeof(vk2aaaa), "ddns:%s:AAAA:%s", zn, hostname);
            dkeys[ndkeys++] = vk2aaaa;
        }
        int d = txn_del_and_bump(zn, dkeys, ndkeys);
        if (d < 0) {
            api_send(rs, 503, "not stored: Valkey did not take the change\n");
            return;
        }
        char rbody[128];
        snprintf(rbody, sizeof(rbody), "ok: deleted %d key(s)\n", d);
        api_send(rs, 200, rbody);
        return;
    }

    /* Zone record provisioning */
    if (!strcmp(path, "/zone") && (!strcasecmp(method, "POST") || !strcasecmp(method, "PUT"))) {
        const char *bdy = (const char *) rq->body;
        if (!bdy) {
            api_send(rs, 400, "no body\n");
            return;
        }
        char name[256] = {0}, type[16] = {0}, value[512] = {0}, ttls[16] = {0}, pref[16] = {0};
        qs_get(bdy, "name", name, sizeof(name));
        strlower(name);
        qs_get(bdy, "type", type, sizeof(type));
        qs_get(bdy, "value", value, sizeof(value));
        qs_get(bdy, "ttl", ttls, sizeof(ttls));
        qs_get(bdy, "pref", pref, sizeof(pref));
        if (!name[0])
            qs_get(qs, "name", name, sizeof(name));
        if (!type[0])
            qs_get(qs, "type", type, sizeof(type));
        if (!value[0])
            qs_get(qs, "value", value, sizeof(value));
        if (!name[0] || !type[0] || !value[0]) {
            api_send(rs, 400, "missing name/type/value\n");
            return;
        }
        strlower(name); /* a query-string fallback name was not lowercased above */
        if (!api_name_ok(name, 1)) {
            api_send(rs, 400, "bad name\n");
            return;
        }
        uint16_t rt = str2type(type);
        /* SRV and NAPTR have '|' between their fields, and are checked field by field */
        int set = rt == DNS_TYPE_SRV || rt == DNS_TYPE_NAPTR;
        if ((!set && !api_value_ok(value)) || !api_value_ok(pref) || !api_digits_ok(ttls) ||
            !api_digits_ok(pref)) {
            api_send(rs, 400, "bad value/ttl/pref ('|' and control characters are not allowed)\n");
            return;
        }
        if (!rt) {
            api_send(rs, 400, "unknown type\n");
            return;
        }
        uint32_t ttl = ttls[0] ? (uint32_t) atoi(ttls) : 300;
        const char *params = qs_get_nth(bdy, "value", 0, value, sizeof(value)) ? bdy : qs;
        if (!set && qs_get_nth(params, "value", 1, value, sizeof(value))) {
            api_send(rs, 400, "only SRV and NAPTR take more than one value\n");
            return;
        }
        qs_get_nth(params, "value", 0, value, sizeof(value));
        char zn[256];
        resolve_zone(name, zn, sizeof(zn));
        if (!zn[0]) {
            if (api_valkey_down(rs))
                return;
            api_send(rs, 400, "no authoritative zone for that name\n");
            return;
        }
        if (view[0] && !view_for_record(rs, view, name, rt, zn, sizeof(zn)))
            return;
        char vkey[600], vval[ZVAL_MAX];
        const char *clash = dname_clash(rt, zn, name, value);
        if (clash) {
            if (!api_valkey_down(rs))
                api_send(rs, 400, clash);
            return;
        }
        snprintf(vkey, sizeof(vkey), "zone:%s:%s:%s", zn, type2str(rt), name);
        if (set) { /* the request replaces the whole set */
            const char *err;
            char *val = api_rrset(rt, ttl, params, &err);
            if (!val) {
                char eb[160];
                snprintf(eb, sizeof(eb), "bad %s: %s\n", type2str(rt), err);
                api_send(rs, 400, eb);
                return;
            }
            safe_strcpy(vval, val, sizeof(vval));
            free(val);
        } else if (rt == 15)
            snprintf(vval, sizeof(vval), "%u|%s|%s", ttl, pref[0] ? pref : "10", value);
        else
            snprintf(vval, sizeof(vval), "%u|%s", ttl, value);
        if (!txn_set_and_bump(zn, vkey, vval, 0)) {
            api_send(rs, 503, "not stored: Valkey did not take the change\n");
            return;
        }
        dns_log(LOG_NOTICE, "[ZONE] %s %s:%s = %s\n", type2str(rt), zn, name, vval);
        char rb[640];
        snprintf(rb, sizeof(rb), "ok: %s\n", vkey);
        api_send(rs, 201, rb);
        return;
    }
    if (!strcmp(path, "/zone") && !strcasecmp(method, "DELETE")) {
        char name[256] = {0}, type[16] = {0};
        qs_get(qs, "name", name, sizeof(name));
        strlower(name);
        qs_get(qs, "type", type, sizeof(type));
        if (!name[0]) {
            api_send(rs, 400, "missing name\n");
            return;
        }
        if (!api_name_ok(name, 1)) {
            api_send(rs, 400, "bad name\n");
            return;
        }
        char zn[256];
        resolve_zone(name, zn, sizeof(zn));
        if (!zn[0]) {
            if (api_valkey_down(rs))
                return;
            api_send(rs, 400, "no authoritative zone for that name\n");
            return;
        }
        if (view[0] && !view_for_record(rs, view, name, DNS_TYPE_ANY, zn, sizeof(zn)))
            return;
        char keybufs[18][600];
        const char *dkeys[18];
        int nd = 0;
        if (type[0]) {
            uint16_t rt = str2type(type);
            if (!rt) {
                api_send(rs, 400, "unknown type\n");
                return;
            }
            snprintf(keybufs[0], sizeof(keybufs[0]), "zone:%s:%s:%s", zn, type2str(rt), name);
            dkeys[nd++] = keybufs[0];
        } else {
            const char *ts[] = {"A",    "AAAA",  "CNAME", "MX",    "TXT", "NS",  "SRV",
                                "CAA",  "SSHFP", "TLSA",  "DNAME", "LOC", "URI", "NAPTR",
                                "SVCB", "HTTPS", "PTR",   "DS",    NULL};
            for (int i = 0; ts[i]; i++) {
                snprintf(keybufs[nd], sizeof(keybufs[nd]), "zone:%s:%s:%s", zn, ts[i], name);
                dkeys[nd] = keybufs[nd];
                nd++;
            }
        }
        int d = txn_del_and_bump(zn, dkeys, nd);
        if (d < 0) {
            api_send(rs, 503, "not stored: Valkey did not take the change\n");
            return;
        }
        char rb[128];
        snprintf(rb, sizeof(rb), "ok: deleted %d record(s)\n", d);
        api_send(rs, 200, rb);
        return;
    }

    /* Config management (mgmt only) */
    if (is_mgmt && !strcmp(path, "/config") && !strcasecmp(method, "POST")) {
        const char *bdy = (const char *) rq->body;
        if (!bdy) {
            api_send(rs, 400, "no body\n");
            return;
        }
        char cfgkey[128] = {0}, cfgval[4096] = {0};
        qs_get(bdy, "key", cfgkey, sizeof(cfgkey));
        qs_get(bdy, "value", cfgval, sizeof(cfgval));
        if (!cfgkey[0]) {
            api_send(rs, 400, "missing key\n");
            return;
        }
        char fullkey[160];
        snprintf(fullkey, sizeof(fullkey), "config:%s", cfgkey);
        if (sec_class_of(fullkey) != SEC_NONE) {
            int rc = vk_set_secret(fullkey, cfgval);
            OPENSSL_cleanse(cfgval, sizeof(cfgval));
            if (rc != SEC_READ_OK) {
                api_send(rs, rc == SEC_READ_BAD ? 409 : 503,
                         "secret not stored: see the log of apid\n");
                return;
            }
        } else if (!vk_set(fullkey, cfgval, 0)) {
            api_send(rs, 503, "not stored: Valkey did not take the change\n");
            return;
        }
        char rb[320];
        /* apid's own ports are bound before it drops privileges */
        int restart = !strcmp(cfgkey, "http_port") || !strcmp(cfgkey, "https_port") ||
                      !strcmp(cfgkey, "http1_port") || !strcmp(cfgkey, "doh_tls_port") ||
                      !strcmp(cfgkey, "doh_backend") || !strcmp(cfgkey, "doh_resolver_port") ||
                      !strcmp(cfgkey, "doh_max_conns") || !strcmp(cfgkey, "apid_mgmt_listen") ||
                      !strcmp(cfgkey, "apid_doh_listen");
        snprintf(rb, sizeof(rb), "ok: config:%s updated (%s)\n", cfgkey,
                 restart ? "restart apid" : "dnsd applies it live");
        api_send(rs, 200, rb);
        return;
    }

    /* Multi-zone management (zone_table:* — the format dnsd loads at boot) */
    if (is_mgmt && !strcasecmp(method, "GET") && !strcmp(path, "/zone/list")) {
        char body[HTTP_BUF];
        int bp = 0;
        pthread_mutex_lock(&g_vk_mutex);
        if (vkc_ensure_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass) >= 0) {
            char keys[LIST_KEYS_MAX][256];
            int nk = vkc_scan_keys(&vk, "zone_table:*", keys, LIST_KEYS_MAX); /* SCAN, ADR-004 */
            if (nk >= 0) {
                bp += snprintf(body + bp, sizeof(body) - bp, "zones: %d\n", nk);
                for (int i = 0; i < nk && bp < (int) sizeof(body) - 512; i++) {
                    vkc_reply_t vr;
                    vkc_cmd(&vk, &vr, 2, "GET", keys[i]);
                    bp += snprintf(body + bp, sizeof(body) - bp, "  %-40s = %s\n", keys[i] + 11,
                                   vr.type == 2 ? vr.str : "?");
                }
            } else
                snprintf(body + bp, sizeof(body) - bp, "zones: 0\n");
        } else
            snprintf(body + bp, sizeof(body) - bp, "valkey unavailable\n");
        pthread_mutex_unlock(&g_vk_mutex);
        api_send(rs, 200, body);
        return;
    }
    if (is_mgmt && !strcasecmp(method, "POST") && !strcmp(path, "/zone/add")) {
        const char *bdy = (const char *) rq->body;
        if (!bdy) {
            api_send(rs, 400, "no body\n");
            return;
        }
        char zn[256] = {0}, zmn[320] = {0}, zrn[320] = {0};
        qs_get(bdy, "name", zn, sizeof(zn));
        strlower(zn);
        qs_get(bdy, "mname", zmn, sizeof(zmn));
        qs_get(bdy, "rname", zrn, sizeof(zrn));
        if (!zn[0]) {
            api_send(rs, 400, "name required\n");
            return;
        }
        if (!zmn[0]) {
            snprintf(zmn, sizeof(zmn), "ns1.%s", zn);
        }
        if (!zrn[0]) {
            snprintf(zrn, sizeof(zrn), "hostmaster.%s", zn);
        }
        char zkey[300], zval[2048];
        if (strstr(zn, DNS_VIEW_LABEL) || (view[0] && !api_name_ok(zn, 0))) {
            api_send(rs, 400, "bad name (a view is made with view=)\n");
            return;
        }
        if (view[0]) {
            char vz[256], primary[256] = "", val[2048];
            snprintf(zkey, sizeof(zkey), "zone_table:%s", zn);
            vk_get("config:zone_name", primary, sizeof(primary));
            int served = strcasecmp(zn, primary) == 0 || vk_get(zkey, val, sizeof(val));
            if (!served) {
                if (!api_valkey_down(rs))
                    api_send(rs, 404, "zone not found\n");
                return;
            }
            /* who may transfer it, and whom to tell: with one of these, also for a view that
             * exists; what is not given stays */
            char allow[1024] = "", notify[1024] = "";
            int lists = qs_get(bdy, "axfr_allow", allow, sizeof(allow)) ? 1 : 0;
            lists |= qs_get(bdy, "notify", notify, sizeof(notify)) ? 2 : 0;
            if (!addr_list_ok(allow) || !addr_list_ok(notify)) {
                api_send(rs, 400, "bad axfr_allow or notify: addresses, separated by commas\n");
                return;
            }
            int there = view_lookup(rs, view, zn, vz, sizeof(vz));
            if (there < 0)
                return;
            if (there && !lists) {
                api_send(rs, 409, "that view exists\n");
                return;
            }
            snprintf(zkey, sizeof(zkey), "zone_table:%s", vz);
            if (there) {
                char head[700], new[2900];
                if (!vk_get(zkey, val, sizeof(val)) ||
                    !view_set_lists(val, lists & 1 ? allow : NULL, lists & 2 ? notify : NULL, head,
                                    sizeof(head), new, sizeof(new))) {
                    if (!api_valkey_down(rs))
                        api_send(rs, 409, "the view's zone_table entry is not usable\n");
                    return;
                }
                if (!vk_set(zkey, new, 0)) {
                    api_send(rs, 503, "not stored: Valkey did not take the change\n");
                    return;
                }
                dns_log(LOG_NOTICE, "[Zone] Changed the transfers of view %s of %s\n", view, zn);
                api_send(rs, 200, "ok: changed\n");
                return;
            }
            int nz = count_zones("zone_table:*");
            snprintf(zkey, sizeof(zkey), "zone_table:%s", primary);
            if (nz >= 0 && primary[0] && !vk_get(zkey, val, sizeof(val)))
                nz++; /* dnsd serves it without an entry */
            if (nz < 0 || nz >= MAX_ZONES_LIST) {
                /* dnsd would not serve it, and give its clients the public answers */
                api_send(rs, nz < 0 ? 503 : 409,
                         nz < 0 ? "Valkey cannot be read\n" : "no room: 64 zones and views\n");
                return;
            }
            snprintf(zkey, sizeof(zkey), "zone_table:%s", vz);
            char vval[2900];
            snprintf(vval, sizeof(vval), "%s|%s|1|3600|900|604800|300|%s|%s", zmn, zrn, allow,
                     notify); /* no list: nobody can transfer it, nobody is told */
            if (!vk_set(zkey, vval, 0)) {
                api_send(rs, 503, "not stored: Valkey did not take the change\n");
                return;
            }
            dns_log(LOG_NOTICE, "[Zone] Added view %s of %s\n", view, zn);
            char rb[400];
            snprintf(rb, sizeof(rb), "ok: view %s of %s added\n", view, zn);
            api_send(rs, 201, rb);
            return;
        }
        snprintf(zkey, sizeof(zkey), "zone_table:%s", zn);
        /* mname|rname|serial|refresh|retry|expire|minimum|axfr_allow|notify_targets */
        snprintf(zval, sizeof(zval), "%s|%s|1|3600|900|604800|300|127.0.0.1|", zmn, zrn);
        if (!vk_set(zkey, zval, 0)) {
            api_send(rs, 503, "not stored: Valkey did not take the change\n");
            return;
        }
        dns_log(LOG_NOTICE, "[Zone] Added %s (dnsd loads the zone table live)\n", zn);
        char rb[320];
        snprintf(rb, sizeof(rb), "ok: zone %s added\n", zn);
        api_send(rs, 201, rb);
        return;
    }
    if (is_mgmt && !strcasecmp(method, "POST") && !strcmp(path, "/zone/del")) {
        const char *bdy = (const char *) rq->body;
        if (!bdy) {
            api_send(rs, 400, "no body\n");
            return;
        }
        char zn[256] = {0};
        qs_get(bdy, "name", zn, sizeof(zn));
        strlower(zn);
        if (!zn[0]) {
            api_send(rs, 400, "name required\n");
            return;
        }
        char zkey[340], vz[256];
        if (view[0]) {
            if (view_lookup(rs, view, zn, vz, sizeof(vz)) < 0)
                return;
            safe_strcpy(zn, vz, sizeof(zn));
        } else if (!dns_view_base(zn)) {
            snprintf(zkey, sizeof(zkey), "zone_table:*" DNS_VIEW_LABEL "%s", zn);
            int nv = count_zones(zkey);
            if (nv != 0) {
                api_send(rs, nv < 0 ? 503 : 409,
                         nv < 0 ? "Valkey cannot be read\n"
                                : "the zone has views: delete them first\n");
                return;
            }
        }
        snprintf(zkey, sizeof(zkey), "zone_table:%s", zn);
        int nd = vk_del(zkey);
        if (nd < 0) {
            api_send(rs, 503, "not deleted: Valkey did not take the change\n");
            return;
        }
        if (nd == 0) {
            api_send(rs, 404, "zone not found\n");
            return;
        }
        dns_log(LOG_NOTICE, "[Zone] Deleted %s\n", zn);
        api_send(rs, 200, "ok\n");
        return;
    }

    /* RFC 2317 classless in-addr.arpa delegation provisioning (mgmt only).
     * Params: cidr (e.g. 192.0.2.0/27), delimiter (- or /, default -),
     *         cohost (1=co-host subzone default, 0=write NS for delegation),
     *         delegate_to (NS target FQDN, only when cohost=0). */
    if (is_mgmt && !strcasecmp(method, "POST") && !strcmp(path, "/reverse/classless")) {
        const char *bdy = (const char *) rq->body;
        if (!bdy) {
            api_send(rs, 400, "no body\n");
            return;
        }
        char cidr_s[64] = {0}, delim_s[4] = {0}, cohost_s[4] = {0}, delegate_s[256] = {0};
        qs_get(bdy, "cidr", cidr_s, sizeof(cidr_s));
        qs_get(bdy, "delimiter", delim_s, sizeof(delim_s));
        qs_get(bdy, "cohost", cohost_s, sizeof(cohost_s));
        qs_get(bdy, "delegate_to", delegate_s, sizeof(delegate_s));
        if (!cidr_s[0]) {
            api_send(rs, 400, "missing cidr\n");
            return;
        }
        /* Parse cidr: split on '/' */
        char ip_s[40] = {0};
        int prefixlen = -1;
        {
            char tmp[64];
            safe_strcpy(tmp, cidr_s, sizeof(tmp));
            char *slash = strchr(tmp, '/');
            if (!slash) {
                api_send(rs, 400, "cidr must include prefix length (e.g. 192.0.2.0/27)\n");
                return;
            }
            *slash = '\0';
            safe_strcpy(ip_s, tmp, sizeof(ip_s));
            prefixlen = atoi(slash + 1);
        }
        if (prefixlen < 25 || prefixlen > 31) {
            api_send(rs, 400, "cidr prefix length must be 25-31 (classless /24 sub-block)\n");
            return;
        }
        struct in_addr addr4;
        if (inet_pton(AF_INET, ip_s, &addr4) != 1) {
            api_send(rs, 400, "invalid IPv4 address in cidr\n");
            return;
        }
        uint32_t ip32 = ntohl(addr4.s_addr);
        uint32_t mask = (uint32_t) (0xFFFFFFFFu << (32 - prefixlen));
        if ((ip32 & ~mask) != 0) {
            api_send(rs, 400, "cidr host bits are not zero (use the network address)\n");
            return;
        }
        /* Octets */
        unsigned o1 = (ip32 >> 24) & 0xFF;
        unsigned o2 = (ip32 >> 16) & 0xFF;
        unsigned o3 = (ip32 >> 8) & 0xFF;
        unsigned o4_start = ip32 & 0xFF;
        unsigned blocksize = 1u << (32 - prefixlen);
        char delim = (delim_s[0] == '/') ? '/' : '-';
        int cohost = (cohost_s[0] == '0') ? 0 : 1;
        /* /24 reverse zone name: o3.o2.o1.in-addr.arpa */
        char rev24[128];
        snprintf(rev24, sizeof(rev24), "%u.%u.%u.in-addr.arpa", o3, o2, o1);
        /* classless subzone label and name */
        char subzone[256], sublabel[32];
        snprintf(sublabel, sizeof(sublabel), "%u%c%d", o4_start, delim, prefixlen);
        snprintf(subzone, sizeof(subzone), "%s.%s", sublabel, rev24);
        /* Verify /24 zone is configured */
        char rev24_zone[256];
        resolve_zone(rev24, rev24_zone, sizeof(rev24_zone));
        if (!rev24_zone[0]) {
            if (api_valkey_down(rs))
                return;
            char err[256];
            snprintf(err, sizeof(err),
                     "no authoritative zone for %s — create it first with /zone/add\n", rev24);
            api_send(rs, 400, err);
            return;
        }
        /* Write one CNAME per address in the block (in the /24 zone), plus the
         * NS-delegation record if delegating, plus the serial bump — ALL as
         * one atomic transaction (ADR-004). This also fixes a real bug: the
         * delegate branch used to bump the serial a SECOND time independently
         * of the CNAME-block bump, so a reader could observe the serial
         * advance twice for one logical request, or see the NS record before
         * the CNAMEs (or vice versa). Buffers sized for zone:<256>:CNAME:<256>
         * worst-case. */
        /* zone_serial_key() itself calls vk_get(), which takes g_vk_mutex —
         * must be computed BEFORE the lock below, not inside it (that would
         * self-deadlock on the non-recursive mutex). */
        char ikey[320];
        zone_serial_key(rev24_zone, ikey, sizeof(ikey));
        pthread_mutex_lock(&g_vk_mutex);
        if (vkc_ensure_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass) < 0) {
            pthread_mutex_unlock(&g_vk_mutex);
            api_send(rs, 502, "valkey unreachable\n");
            return;
        }
        vkc_txn_t t;
        vkc_txn_begin(&t, &vk);
        unsigned written = 0;
        for (unsigned off = 0; off < blocksize; off++) {
            unsigned host = o4_start + off;
            char owner[320], target[320], vkey[768], vval[640];
            snprintf(owner, sizeof(owner), "%u.%s", host, rev24);
            snprintf(target, sizeof(target), "%u.%s", host, subzone);
            snprintf(vkey, sizeof(vkey), "zone:%s:CNAME:%s", rev24_zone, owner);
            snprintf(vval, sizeof(vval), "3600|%s", target);
            vkc_txn_queue(&t, 3, "SET", vkey, vval);
            written++;
        }
        int delegated_ns = (!cohost && delegate_s[0]) ? 1 : 0;
        if (delegated_ns) {
            /* Delegated: write NS record in the /24 zone pointing at delegate_to */
            char nskey[768], nsval[640];
            snprintf(nskey, sizeof(nskey), "zone:%s:NS:%s", rev24_zone, subzone);
            snprintf(nsval, sizeof(nsval), "3600|%s", delegate_s);
            vkc_txn_queue(&t, 3, "SET", nskey, nsval);
        }
        vkc_txn_queue(&t, 2, "INCR", ikey);
        /* Co-host: register the subzone in zone_table so dnsd serves its PTRs. */
        if (cohost) {
            char subkey[320], subval[768];
            snprintf(subkey, sizeof(subkey), "zone_table:%s", subzone);
            /* mname|rname|serial|refresh|retry|expire|minimum|axfr_allow|notify */
            snprintf(subval, sizeof(subval), "ns1.%s|hostmaster.%s|1|3600|900|604800|300||",
                     rev24_zone, rev24_zone);
            vkc_txn_queue(&t, 3, "SET", subkey, subval);
        }
        int total_cmds = (int) written + delegated_ns + 1 + (cohost ? 1 : 0);
        vkc_reply_t *out = malloc((size_t) total_cmds * sizeof(vkc_reply_t));
        int ok = out && vkc_txn_commit(&t, out) == total_cmds;
        pthread_mutex_unlock(&g_vk_mutex);
        free(out);
        if (!ok) {
            api_send(rs, 502, "reverse/classless transaction failed\n");
            return;
        }
        char rb[768];
        snprintf(rb, sizeof(rb), "ok: %u CNAMEs written in %s → subzone %s (%s)\n", written,
                 rev24_zone, subzone, cohost ? "co-hosted" : "delegated");
        dns_log(LOG_NOTICE, "[2317] %s", rb);
        api_send(rs, 201, rb);
        return;
    }

    /* RFC 6116 ENUM provisioning (mgmt only). Turns an E.164 number + one
     * NAPTR rule into the reversed-digit zone:<zone>:NAPTR:<revname> key dnsd
     * already serves (CLAUDE-ENUM.md's "Provisioning" section) — one rule per
     * call, the same one-record-per-POST convention /zone already uses.
     * Params: number, service, regexp (required); order (100), pref (10),
     * flags ("u"), replacement ("."), ttl (3600) all optional. */
    if (is_mgmt && !strcasecmp(method, "POST") && !strcmp(path, "/enum/provision")) {
        const char *bdy = (const char *) rq->body;
        if (!bdy) {
            api_send(rs, 400, "no body\n");
            return;
        }
        char apex[256] = {0};
        vk_get("config:enum_apex", apex, sizeof(apex));
        if (!apex[0]) {
            if (api_valkey_down(rs))
                return;
            api_send(rs, 400, "config:enum_apex is not set\n");
            return;
        }
        char number[64] = {0}, order_s[16] = {0}, pref_s[16] = {0}, flags[16] = {0},
             service[64] = {0}, regexp[256] = {0}, repl[256] = {0}, ttl_s[16] = {0};
        qs_get(bdy, "number", number, sizeof(number));
        qs_get(bdy, "order", order_s, sizeof(order_s));
        qs_get(bdy, "pref", pref_s, sizeof(pref_s));
        qs_get(bdy, "flags", flags, sizeof(flags));
        qs_get(bdy, "service", service, sizeof(service));
        qs_get(bdy, "regexp", regexp, sizeof(regexp));
        qs_get(bdy, "replacement", repl, sizeof(repl));
        qs_get(bdy, "ttl", ttl_s, sizeof(ttl_s));
        if (!number[0] || !service[0] || !regexp[0]) {
            api_send(rs, 400, "missing number/service/regexp\n");
            return;
        }
        /* RFC 6116 §2.4: strip everything but digits before reversing. */
        char digits[32];
        int nd = 0;
        for (const char *p = number; *p && nd < (int) sizeof(digits) - 1; p++)
            if (isdigit((unsigned char) *p))
                digits[nd++] = *p;
        digits[nd] = 0;
        if (nd < 1 || nd > 15) {
            api_send(rs, 400, "number must have 1-15 digits (E.164)\n");
            return;
        }
        /* dnsd's NAPTR parser splits regexp|replacement at the LAST '|', so
         * regexp may contain '|' but replacement (a bare DNS name) must not. */
        if (repl[0] && strchr(repl, '|')) {
            api_send(rs, 400, "replacement must not contain '|'\n");
            return;
        }
        if (!flags[0])
            safe_strcpy(flags, "u", sizeof(flags));
        if (!repl[0])
            safe_strcpy(repl, ".", sizeof(repl));
        uint32_t ttl = ttl_s[0] ? (uint32_t) atoi(ttl_s) : 3600;
        int order = order_s[0] ? atoi(order_s) : 100;
        int pref = pref_s[0] ? atoi(pref_s) : 10;
        /* RFC 6116 §3: advisory only, same as dnsd's own check — still serve. */
        if (strncasecmp(service, "E2U+", 4) != 0)
            dns_log(LOG_WARNING,
                    "[ENUM] provisioning %s with service '%s' is not an Enumservice "
                    "(E2U+...) — verify RFC 6117 registration\n",
                    number, service);
        char revname[256];
        int rp = 0;
        for (int i = nd - 1; i >= 0 && rp < (int) sizeof(revname) - 2; i--) {
            revname[rp++] = digits[i];
            revname[rp++] = '.';
        }
        revname[rp] = 0;
        safe_strcpy(revname + rp, apex, sizeof(revname) - (size_t) rp);
        char zn[256];
        resolve_zone(revname, zn, sizeof(zn));
        if (!zn[0]) {
            if (api_valkey_down(rs))
                return;
            api_send(rs, 400,
                     "no authoritative zone for the ENUM apex — add it with /zone/add first\n");
            return;
        }
        char vkey[600], vval[768];
        snprintf(vkey, sizeof(vkey), "zone:%s:NAPTR:%s", zn, revname);
        snprintf(vval, sizeof(vval), "%u|%d|%d|%s|%s|%s|%s", ttl, order, pref, flags, service,
                 regexp, repl);
        if (!txn_set_and_bump(zn, vkey, vval, 0)) {
            api_send(rs, 503, "not stored: Valkey did not take the change\n");
            return;
        }
        dns_log(LOG_NOTICE, "[ENUM] provisioned %s -> %s = %s\n", number, vkey, vval);
        char rb[700];
        snprintf(rb, sizeof(rb), "ok: %s\n", vkey);
        api_send(rs, 201, rb);
        return;
    }

    api_send(rs, 404, "unknown endpoint\n");
}

/* ── HTTP/1.0 front end ──────────────────────────────────────────────────── */
static const char *http_reason(int code) {
    return code == 200   ? "OK"
           : code == 201 ? "Created"
           : code == 204 ? "No Content"
           : code == 400 ? "Bad Request"
           : code == 403 ? "Forbidden"
           : code == 404 ? "Not Found"
           : code == 405 ? "Method Not Allowed"
           : code == 413 ? "Content Too Large"
           : code == 414 ? "URI Too Long"
           : code == 415 ? "Unsupported Media Type"
           : code == 503 ? "Service Unavailable"
           : code == 502 ? "Bad Gateway"
           : code == 507 ? "Insufficient Storage"
                         : "Internal Server Error";
}

static void conn_write_all(int fd, SSL *ssl, const uint8_t *p, int len) {
    while (len > 0) {
        int n = ssl ? SSL_write(ssl, p, len) : (int) write(fd, p, (size_t) len);
        if (n <= 0)
            return; /* the peer is gone or too slow: nothing to report it to */
        p += n;
        len -= n;
    }
}

static void http1_write(int fd, SSL *ssl, const api_resp_t *rs) {
    char hdr[256];
    const char *cache = "";
    if (!strcmp(rs->ctype, "application/dns-message"))
        cache = pol_live_enabled() ? "Cache-Control: no-store\r\n"
                                   : "Cache-Control: max-age=0\r\n"; /* RFC 8484 §5.1 */
    int hl = snprintf(
        hdr, sizeof(hdr),
        "HTTP/1.0 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n%sConnection: close\r\n\r\n",
        rs->code, http_reason(rs->code), rs->ctype, rs->blen, cache);
    if (hl <= 0 || hl >= (int) sizeof(hdr))
        return;
    uint8_t *out = malloc((size_t) hl + (size_t) rs->blen);
    if (!out)
        return;
    memcpy(out, hdr, (size_t) hl);
    if (rs->blen > 0)
        memcpy(out + hl, rs->body, (size_t) rs->blen);
    conn_write_all(fd, ssl, out, hl + rs->blen);
    free(out);
}

/* Close without losing the reply just written: unread input (a request body,
 * frames behind a GOAWAY) would otherwise turn the close into a reset. A
 * client that keeps sending is given up on after DRAIN_SECS. */
#define DRAIN_SECS 2
static void drain_before_close(int fd) {
    char sink[4096];
    struct timeval tv = {.tv_sec = 1};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0)
        (void) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK); /* HTTP/2 left it set */
    shutdown(fd, SHUT_WR);
    time_t start = time(NULL);
    for (int i = 0; i < 32 && time(NULL) - start < DRAIN_SECS; i++)
        if (recv(fd, sink, sizeof(sink), 0) <= 0)
            break;
}

/* The value of header `name` within the header section, or "". */
static void http1_header(const char *head, const char *end, const char *name, char *out,
                         size_t outsz) {
    size_t nl = strlen(name);
    out[0] = 0;
    for (const char *p = strstr(head, "\r\n"); p && p < end; p = strstr(p + 2, "\r\n")) {
        const char *l = p + 2;
        if (strncasecmp(l, name, nl) != 0 || l[nl] != ':')
            continue;
        l += nl + 1;
        while (*l == ' ' || *l == '\t')
            l++;
        size_t n = strcspn(l, "\r\n");
        if (n >= outsz)
            n = outsz - 1;
        memcpy(out, l, n);
        out[n] = 0;
        return;
    }
}

/* One HTTP/1.0 request on an accepted connection. */
static void http1_serve(int fd, SSL *ssl, int is_mgmt) {
    char *buf = malloc(HTTP1_BUF);
    if (!buf)
        return;
    int n = http_read_request(fd, ssl, buf, HTTP1_BUF);
    if (n <= 0) {
        free(buf);
        return;
    }
    buf[n] = 0;
    api_req_t rq = {.is_mgmt = is_mgmt};
    api_resp_t rs = {0};
    char method[8] = "";
    char ctype[96] = "";
    int consumed = 0;
    char *target = NULL;
    char *bdy = strstr(buf, "\r\n\r\n");
    if (bdy)
        http1_header(buf, bdy + 2, "content-type", ctype, sizeof(ctype));
    if (sscanf(buf, "%7s %n", method, &consumed) == 1 && consumed > 0) {
        target = buf + consumed;
        size_t tl = strcspn(target, " \r\n");
        if (tl == 0)
            target = NULL;
        else if (tl > APID_MAX_TARGET || (!target[tl] && n >= HTTP1_BUF - 1))
            api_send(&rs, 414, "request target too long\n");
    }
    if (!rs.code && !target)
        api_send(&rs, 400, "bad request\n");
    if (!rs.code && target) {
        char *body = bdy ? bdy + 4 : NULL;
        target[strcspn(target, " \r\n")] = 0;
        char *qs = strchr(target, '?');
        if (qs)
            *qs++ = 0;
        rq.method = method;
        rq.path = target;
        rq.qs = qs ? qs : "";
        rq.ctype = ctype;
        if (body) {
            rq.body = (const uint8_t *) body;
            rq.blen = n - (int) (body - buf);
        }
        socklen_t pl = sizeof(rq.peer);
        rq.have_peer = getpeername(fd, (struct sockaddr *) &rq.peer, &pl) == 0;
        if (!api_doh_path(rq.path) && rq.blen > APID_MAX_MGMT_BODY)
            api_send(&rs, 413, "request body too large\n");
        else
            api_handle(&rq, &rs);
    }
    if (rs.code)
        http1_write(fd, ssl, &rs);
    if (rs.code == 413 || rs.code == 414)
        drain_before_close(fd);
    api_resp_free(&rs);
    free(buf);
}

/* ── Cleartext HTTP/2 (prior knowledge) ──────────────────────────────────── */
static const char H2_PREFACE[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/* Is this an HTTP/2 client? Peeks, so nghttp2 still reads the preface. Anything
 * else is told where HTTP/1.0 lives without its request being parsed. */
static int expect_h2_preface(int fd) {
    char got[sizeof(H2_PREFACE) - 1];
    time_t deadline = time(NULL) + 10;
    for (;;) {
        ssize_t n = recv(fd, got, sizeof(got), MSG_PEEK);
        if (n <= 0)
            return 0;
        if (memcmp(got, H2_PREFACE, (size_t) n) != 0)
            break;
        if (n == (ssize_t) sizeof(got))
            return 1;
        if (time(NULL) >= deadline)
            return 0;
        poll(NULL, 0, 10); /* the rest is on its way */
    }
    static const char body[] = "this port speaks HTTP/2 (prior knowledge) only; for HTTP/1.0 "
                               "unset config:http1_port and restart apid\n";
    char resp[320];
    int len = snprintf(resp, sizeof(resp),
                       "HTTP/1.0 505 HTTP Version Not Supported\r\nContent-Type: text/plain\r\n"
                       "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                       sizeof(body) - 1, body);
    conn_write_all(fd, NULL, (const uint8_t *) resp, len);
    drain_before_close(fd);
    return 0;
}

/* A DoH token (CLAUDE-policy.md Add 6): hashed here, looked up in the active
 * policy, and vouched for to the backend. Neither it nor its hash is logged.
 * An unknown one is a 404, so that a revoked device fails visibly. */
static int doh_identify(const char *token, proxy_identity_t *id, api_resp_t *rs) {
    int code = pol_live_identify(token, id);
    if (code == 200)
        return 0;
    if (code == 503)
        dns_log(LOG_ERR, "[apid] a token was used but config:policy_token_key is not set\n");
    api_send(rs, code,
             code == 404   ? "unknown endpoint\n"
             : code == 503 ? "tokens are not configured\n"
                           : "error\n");
    return -1;
}

static void h2_cfg(apid_h2_cfg_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->handle = api_handle;
    cfg->pool = g_relay_pool;
    cfg->dns_port = g_dns_port;
    cfg->relay_timeout_ms = DNS_RELAY_TIMEOUT_MS;
    cfg->max_dns = APID_MAX_DNS;
    cfg->identify = doh_identify;
    cfg->answers_private = pol_live_enabled;
}

/* The public port: its own backend, DoH and /health only. No fallback from one
 * backend to the other — they give different answers. */
static void h2_cfg_public(apid_h2_cfg_t *cfg) {
    h2_cfg(cfg);
    cfg->doh_only = 1;
    if (g_doh_resolver) {
        cfg->dns_port = g_doh_resolver_port;
        cfg->relay_timeout_ms = RESOLVER_TIMEOUT_MS;
        cfg->max_dns = RESOLVER_MAX_DNS;
    }
    cfg->alt_svc_port = g_doh_alt_svc_port;
    cfg->alt_svc_host = g_doh3_adn;
}

/* ── Listeners ───────────────────────────────────────────────────────────── */
/* A socket on the wildcard address of one family. */
static int listen_wildcard(int family, int port) {
    int fd = socket(family, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_storage ss;
    socklen_t len;
    memset(&ss, 0, sizeof(ss));
    ss.ss_family = (sa_family_t) family;
    if (family == AF_INET6) {
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt));
        ((struct sockaddr_in6 *) &ss)->sin6_port = htons((uint16_t) port);
        len = sizeof(struct sockaddr_in6);
    } else {
        ((struct sockaddr_in *) &ss)->sin_port = htons((uint16_t) port);
        len = sizeof(struct sockaddr_in);
    }
    if (bind(fd, (struct sockaddr *) &ss, len) < 0) {
        dns_log(LOG_ERR, "[apid] bind %s :%d failed: %s\n", family == AF_INET6 ? "[::]" : "0.0.0.0",
                port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* CSA-DOS-003: connections are served concurrently, one detached thread
 * each, bounded by config:apid_max_conns (default 128). The listener loops
 * used to accept → handle → close inline, so one idle client stalled every
 * other request (including /health) for the whole 10 s read timeout. */
static atomic_int g_apid_conns = 0;
static int g_apid_max_conns = 128;
/* counted apart, so public DoH cannot use up the slots an operator needs */
static atomic_int g_doh_conns = 0;
static int g_doh_max_conns = 1024;

typedef enum {
    LISTEN_H2C,   /* config:http_port */
    LISTEN_HTTP1, /* config:http1_port */
    LISTEN_HTTPS, /* config:https_port */
    LISTEN_DOH,   /* config:doh_tls_port */
    LISTEN_COUNT
} listener_t;

typedef struct {
    int fd;
    listener_t kind;
} apid_conn_t;

static void apid_serve_https(int cfd, int public_doh) {
    pthread_mutex_lock(&g_tls_mutex);
    SSL_CTX *ctx = public_doh ? g_doh_ctx : g_https_ctx;
    SSL *ssl = ctx ? SSL_new(ctx) : NULL;
    pthread_mutex_unlock(&g_tls_mutex);
    if (!ssl)
        return;
    if (SSL_set_fd(ssl, cfd) != 1 || SSL_accept(ssl) <= 0) {
        SSL_free(ssl);
        return;
    }
    /* Management status comes from mTLS: a verified client cert. When no
     * CA is configured the context does not request a cert and is_mgmt
     * stays 0 (DoH-only TLS). */
    X509 *peer = SSL_get_peer_certificate(ssl);
    int is_mgmt = 0;
    if (peer) {
        X509_free(peer);
        is_mgmt = !public_doh && SSL_get_verify_result(ssl) == X509_V_OK;
    }
    /* No ALPN at all: not an HTTP/2 client (RFC 9113 §3.2). */
    const unsigned char *alpn = NULL;
    unsigned int alen = 0;
    SSL_get0_alpn_selected(ssl, &alpn, &alen);
    if (alen == 2) {
        apid_h2_cfg_t cfg;
        if (public_doh)
            h2_cfg_public(&cfg);
        else
            h2_cfg(&cfg);
        apid_h2_serve(cfd, ssl, is_mgmt, &cfg);
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    if (alen == 2)
        drain_before_close(cfd);
}

static void *apid_conn_thread(void *arg) {
    apid_conn_t c = *(apid_conn_t *) arg;
    free(arg);
    if (c.kind == LISTEN_HTTPS || c.kind == LISTEN_DOH) {
        apid_serve_https(c.fd, c.kind == LISTEN_DOH);
    } else if (c.kind == LISTEN_HTTP1) {
        http1_serve(c.fd, NULL, 0);
    } else if (expect_h2_preface(c.fd)) {
        apid_h2_cfg_t cfg;
        h2_cfg(&cfg);
        apid_h2_serve(c.fd, NULL, 0, &cfg);
        drain_before_close(c.fd);
    }
    close(c.fd);
    atomic_fetch_sub(c.kind == LISTEN_DOH ? &g_doh_conns : &g_apid_conns, 1);
    return NULL;
}

static void apid_dispatch(int cfd, listener_t kind) {
    atomic_int *count = kind == LISTEN_DOH ? &g_doh_conns : &g_apid_conns;
    int max = kind == LISTEN_DOH ? g_doh_max_conns : g_apid_max_conns;
    if (atomic_fetch_add(count, 1) >= max) {
        atomic_fetch_sub(count, 1);
        close(cfd); /* over the cap: shed load rather than queue */
        return;
    }
    struct timeval tv = {.tv_sec = 10};
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    apid_conn_t *c = malloc(sizeof(*c));
    if (!c) {
        close(cfd);
        atomic_fetch_sub(count, 1);
        return;
    }
    c->fd = cfd;
    c->kind = kind;
    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&tid, &attr, apid_conn_thread, c) != 0) {
        free(c);
        close(cfd);
        atomic_fetch_sub(count, 1);
    }
    pthread_attr_destroy(&attr);
}

/* Listener sockets are bound in main() before sandbox_apply() (a port < 1024
 * needs root); the accept loops only serve them. */
/* One socket for each kind and address, at most. */
#define LISTENERS_MAX (LISTEN_COUNT * SVC_ADDR_MAX)
static apid_conn_t g_listeners[LISTENERS_MAX];
static int g_nlisteners = 0;

static void listener_add(int fd, listener_t kind) {
    if (g_nlisteners >= LISTENERS_MAX) { /* cannot happen: the lists are bounded */
        close(fd);
        return;
    }
    g_listeners[g_nlisteners].fd = fd;
    g_listeners[g_nlisteners].kind = kind;
    g_nlisteners++;
}

static void *accept_thread(void *arg) {
    const apid_conn_t *l = arg;
    for (;;) {
        int cfd = accept(l->fd, NULL, NULL);
        if (cfd >= 0)
            apid_dispatch(cfd, l->kind);
    }
    return NULL;
}

/* ── Listen address lists (CLAUDE-anycast.md Add 4) ─────────────────────────
 * config:apid_mgmt_listen takes the three management ports, and
 * config:apid_doh_listen the public DoH port, so that public DoH can sit on an
 * anycast address where nothing answers for management. Without a list: the
 * wildcard, IPv4 and IPv6. */
typedef struct {
    svc_addr_t a[SVC_ADDR_MAX];
    int n;
} listen_list_t;
static listen_list_t g_mgmt_listen;
static listen_list_t g_doh_listen;

static int load_listen_list(const char *var, const char *key, listen_list_t *l) {
    char list[2048] = "";
    const char *env = getenv(var);
    if (!env || !*env) {
        pthread_mutex_lock(&g_vk_mutex);
        int rc =
            vkc_get3(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, key, list, sizeof(list));
        pthread_mutex_unlock(&g_vk_mutex);
        if (rc < 0) {
            dns_log(LOG_ERR, "[apid] FATAL: %s cannot be read\n", key);
            return -1;
        }
    }
    l->n = svc_listen_load(var, key, list, l->a, SVC_ADDR_MAX, dns_log);
    return l->n < 0 ? -1 : 0;
}

/* The separation of management and public DoH is enforced, not left to care. */
static int load_listen_config(void) {
    if (load_listen_list("APID_MGMT_LISTEN", "config:apid_mgmt_listen", &g_mgmt_listen) != 0 ||
        load_listen_list("APID_DOH_LISTEN", "config:apid_doh_listen", &g_doh_listen) != 0)
        return -1;
    if (g_doh_listen.n && !g_mgmt_listen.n) {
        dns_log(LOG_ERR, "[apid] FATAL: config:apid_doh_listen is set and config:apid_mgmt_listen "
                         "is not: management would answer on the DoH address too\n");
        return -1;
    }
    for (int i = 0; i < g_mgmt_listen.n; i++)
        for (int j = 0; j < g_doh_listen.n; j++)
            if (svc_addr_equal(&g_mgmt_listen.a[i], &g_doh_listen.a[j])) {
                char text[INET6_ADDRSTRLEN];
                dns_log(LOG_ERR,
                        "[apid] FATAL: %s is in config:apid_mgmt_listen and in "
                        "config:apid_doh_listen\n",
                        svc_addr_text(&g_mgmt_listen.a[i], text));
                return -1;
            }
    return 0;
}

/* Open one kind of listener. -1: apid must not start. */
static int listeners_open(listener_t kind, int port, const char *what) {
    const listen_list_t *l = kind == LISTEN_DOH ? &g_doh_listen : &g_mgmt_listen;
    char text[INET6_ADDRSTRLEN];
    for (int i = 0; i < l->n; i++) {
        const char *step = "";
        int fd = svc_bind(&l->a[i], port, SOCK_STREAM, 16, 0, &step);
        if (fd < 0) {
            int e = errno;
            dns_log(LOG_ERR, "[apid] FATAL: %s: cannot listen on %s port %d (%s): %s\n", what,
                    svc_addr_text(&l->a[i], text), port, step, strerror(e));
            return -1;
        }
        listener_add(fd, kind);
        dns_log(LOG_NOTICE, "[apid] %s on %s port %d\n", what, svc_addr_text(&l->a[i], text), port);
    }
    if (l->n)
        return 0;
    int fd = listen_wildcard(AF_INET, port);
    if (fd >= 0) {
        listener_add(fd, kind);
        dns_log(LOG_NOTICE, "[apid] %s on :%d\n", what, port);
    } else if (kind == LISTEN_HTTP1 || kind == LISTEN_DOH) {
        /* a silently missing port is worse than a failed start */
        dns_log(LOG_ERR, "[apid] FATAL: %s :%d cannot be bound\n", what, port);
        return -1;
    }
    fd = listen_wildcard(AF_INET6, port); /* not needed to start: a host without IPv6 */
    if (fd >= 0)
        listener_add(fd, kind);
    return 0;
}

/* CSA-SBX-002: apid parses untrusted HTTP/TLS, so it confines itself like
 * dnsd/resolverd/eppd once its listeners are bound: privilege drop (when
 * started as root), optional chroot/mountns, seccomp. Config is apid-scoped —
 * config:apid_{chroot_dir,isolation_mode,privdrop_user,privdrop_group,
 * seccomp_mode}, env APID_{CHROOT,ISOLATION,USER,GROUP,SECCOMP} — and read
 * here, before confinement. seccomp defaults to audit until a syscall
 * harvest validates an enforce profile (the rollout resolverd/eppd followed);
 * GETADDRINFO covers a hostname DNS_VALKEY_HOST. A chroot must carry what a
 * hostname lookup needs (resolv.conf, nsswitch.conf) if one is used. */
static void apply_apid_sandbox(void) {
    sandbox_config_t sb;
    sandbox_config_load(&sb, "apid", "APID", vk_get);
    sb.seccomp_default = SANDBOX_SECCOMP_AUDIT;
    sb.extra_syscall_groups = SANDBOX_SYS_GETADDRINFO | SANDBOX_SYS_EVENTFD;
    sb.log = dns_log;
    sb.tag = "apid";
    sandbox_apply(&sb);
}

/* ── Config + main ──────────────────────────────────────────────────────── */
/* "0" or 1-65535, nothing else: atoi would turn a typo into 0 and silently
 * disable the port. An unset key keeps the default. */
static int load_port(const char *key, int *port) {
    char val[64];
    if (!vk_get(key, val, sizeof(val)) || !val[0])
        return 0;
    long v = 0;
    for (const char *p = val; *p; p++) {
        if (*p < '0' || *p > '9' || (v = v * 10 + (*p - '0')) > 65535) {
            dns_log(LOG_ERR, "[apid] FATAL: %s '%s' is not 0 or a port number\n", key, val);
            return -1;
        }
    }
    *port = (int) v;
    return 0;
}

/* Each port speaks one protocol, so no two may share a number, except that
 * http1_port == http_port means "HTTP/1.0 only there", and that public DoH and
 * a management port may, when both have their own addresses. */
static int check_ports(void) {
    const struct {
        const char *key;
        int port;
    } p[] = {{"config:http_port", g_http_port},
             {"config:http1_port", g_http1_port},
             {"config:https_port", g_https_port},
             {"config:doh_tls_port", g_doh_tls_port}};
    for (size_t i = 0; i < sizeof(p) / sizeof(p[0]); i++)
        for (size_t j = i + 1; j < sizeof(p) / sizeof(p[0]); j++) {
            if (!p[i].port || p[i].port != p[j].port)
                continue;
            if (!strcmp(p[i].key, "config:http_port") && !strcmp(p[j].key, "config:http1_port"))
                continue;
            /* config:doh_tls_port is the last one: the only one on other addresses */
            if (!strcmp(p[j].key, "config:doh_tls_port") && g_mgmt_listen.n && g_doh_listen.n)
                continue;
            dns_log(LOG_ERR, "[apid] FATAL: %s and %s are both %d\n", p[i].key, p[j].key,
                    p[i].port);
            return -1;
        }
    return 0;
}

/* The backend and what goes with it. A change needs a restart, like the ports. */
static int load_doh_config(void) {
    char val[64] = "";
    if (vk_get("config:doh_backend", val, sizeof(val)) && val[0]) {
        if (!strcmp(val, "resolverd")) {
            g_doh_resolver = 1;
        } else if (strcmp(val, "dnsd")) {
            dns_log(LOG_ERR, "[apid] FATAL: config:doh_backend '%s' is not dnsd or resolverd\n",
                    val);
            return -1;
        }
    }
    if (load_port("config:doh_resolver_port", &g_doh_resolver_port) != 0)
        return -1;
    if (vk_get("config:doh_max_conns", val, sizeof(val)) && val[0] && atoi(val) > 0)
        g_doh_max_conns = atoi(val);
    /* The same service over HTTP/3 (CLAUDE-DoH3.md D4): only with the same
     * backend, so only with resolverd. */
    int port = 8444;
    char enabled[8] = "";
    vk_get("config:doh3_enabled", enabled, sizeof(enabled));
    vk_get("config:doh3_adn", g_doh3_adn, sizeof(g_doh3_adn));
    if (load_port("config:doh3_port", &port) != 0)
        return -1;
    if (g_doh_resolver && !strcmp(enabled, "1") && g_doh3_adn[0])
        g_doh_alt_svc_port = port;
    return 0;
}

static int load_config(void) {
    vkc_log = dns_log;
    safe_strcpy(g_valkey_host, cfgenv("DNS_VALKEY_HOST", "127.0.0.1"), sizeof(g_valkey_host));
    g_valkey_port = atoi(cfgenv("DNS_VALKEY_PORT", "6379"));
    safe_strcpy(g_valkey_pass, cfgenv("DNS_VALKEY_PASSWORD", ""), sizeof(g_valkey_pass));
    char val[64];
    if (load_port("config:http_port", &g_http_port) != 0 ||
        load_port("config:http1_port", &g_http1_port) != 0 ||
        load_port("config:https_port", &g_https_port) != 0 ||
        load_port("config:doh_tls_port", &g_doh_tls_port) != 0)
        return -1;
    if (g_http1_port < 0)
        g_http1_port = g_http_port;
    if (load_listen_config() != 0 || check_ports() != 0 || load_doh_config() != 0)
        return -1;
    if (vk_get("config:dns_port", val, sizeof(val)) && val[0])
        g_dns_port = atoi(val);
    if (vk_get("config:apid_max_conns", val, sizeof(val)) && val[0] && atoi(val) > 0)
        g_apid_max_conns = atoi(val);
    vk_get("config:mtls_ca_pem", g_mtls_ca_pem, sizeof(g_mtls_ca_pem));
    tls_material_load();
    return 0;
}

/* ADR-003 schema-version gate. apid is part of the control plane but NOT the
 * schema seeder (dnsd writes schema:version); it only checks. Absent/Valkey-down
 * is "assume current" and never blocks; an incompatible major (or unparseable
 * value) refuses. Returns 0 to proceed, -1 to refuse. */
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

int main(int argc, char **argv) {
    (void) argc;
    (void) argv;
    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    signal(SIGPIPE, SIG_IGN);
    if (sec_startup("apid", dns_log) != 0 || load_config() != 0 || store_open() != 0 ||
        schema_gate() != 0)
        return 1;
    tls_reload();
    int ports[LISTEN_COUNT];
    ports[LISTEN_H2C] = g_http_port == g_http1_port ? 0 : g_http_port;
    ports[LISTEN_HTTP1] = g_http1_port;
    ports[LISTEN_HTTPS] = g_https_port;
    ports[LISTEN_DOH] = g_doh_tls_port;
    static const char *what[LISTEN_COUNT] = {
        "HTTP/2 cleartext (DoH + DDNS)", "HTTP/1.0 cleartext (DoH + DDNS)",
        "HTTP/2 over TLS (DoH + mgmt)", "HTTP/2 over TLS (public DoH)"};
    dns_log(LOG_NOTICE, "[apid] Starting: dnsd at 127.0.0.1:%d\n", g_dns_port);
    for (int i = 0; i < LISTEN_COUNT; i++) {
        if (!ports[i]) {
            dns_log(LOG_NOTICE, "[apid] %s: off\n", what[i]);
            continue;
        }
        if (listeners_open((listener_t) i, ports[i], what[i]) != 0)
            return 1;
    }
    if (!g_nlisteners) {
        dns_log(LOG_ERR, "[apid] FATAL: no listener could be bound\n");
        return 1;
    }
    if (g_doh_tls_port)
        dns_log(LOG_NOTICE, "[apid] public DoH answers from %s on 127.0.0.1:%d\n",
                g_doh_resolver ? "resolverd" : "dnsd",
                g_doh_resolver ? g_doh_resolver_port : g_dns_port);
    /* Every thread starts after this, so all of them run confined. */
    apply_apid_sandbox();
    /* The active policy, for the DoH tokens it names; apid judges no query. */
    static const char *const policy_daemon = "apid";
    pol_live_cfg_t pc = {policy_daemon, g_valkey_host, g_valkey_port,
                         g_valkey_pass, dns_log,       1 /* lookup_only */};
    pol_live_start(&pc);
    g_relay_pool = relay_pool_new(RELAY_WORKERS, RELAY_QUEUE);
    if (!g_relay_pool) {
        dns_log(LOG_ERR, "[apid] FATAL: cannot start the relay workers\n");
        return 1;
    }
    pthread_t t3;
    static keyspace_watch_config_t kcfg;
    memset(&kcfg, 0, sizeof(kcfg));
    kcfg.host = g_valkey_host;
    kcfg.port = g_valkey_port;
    kcfg.pass = g_valkey_pass;
    kcfg.db = KEYSPACE_DB;
    static const char *prefixes[] = {"cert:current", "config:tls_cert_pem", "config:tls_key_pem",
                                     "config:mtls_ca_pem", NULL};
    kcfg.prefixes = prefixes;
    kcfg.on_reconnect = apid_keyspace_catchup;
    kcfg.on_key = apid_keyspace_on_key;
    kcfg.log = dns_log;
    kcfg.tag = "apid";
    if (pthread_create(&t3, NULL, keyspace_watch_loop, &kcfg) == 0)
        pthread_detach(t3);
    for (int i = 0; i < g_nlisteners; i++) {
        pthread_t tid;
        if (pthread_create(&tid, NULL, accept_thread, &g_listeners[i]) != 0) {
            dns_log(LOG_ERR, "[apid] FATAL: cannot start a listener thread\n");
            return 1;
        }
        pthread_detach(tid);
    }
    for (;;)
        pause(); /* the accept and watcher threads do the work */
    return 0;
}
