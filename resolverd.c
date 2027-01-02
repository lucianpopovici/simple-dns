/*
 * resolverd.c — Caching/forwarding DNS resolver (the recursive role)
 *
 * The recursive/forwarding counterpart to the authoritative `dnsd`; kept a
 * distinct daemon because authoritative and recursive are different DNS roles
 * and must not share a process (CLAUDE.md). Owns upstream UDP/TCP/DoT/DoH, the
 * cache, and DNSSEC *validation*; reads/writes only its `cache:*` Valkey
 * namespace (never the authoritative zone). Formerly `dns_client.c`.
 *
 * A local caching resolver that:
 *   - Listens on a configurable local port (default 5354)
 *   - Forwards queries to the dns_server (UDP, TCP, or DoT)
 *   - Authenticates with TSIG (HMAC-SHA256) using the shared key
 *   - Sends EDNS(0) DNS Cookies (RFC 7873): stable per-upstream Client Cookie,
 *     learns + reuses the Server Cookie, retries once on BADCOOKIE (RCODE 23)
 *   - Caches all responses (positive + negative) with TTL accuracy
 *   - Stores cache in Valkey under  cache:<qname>:<qtype>  for persistence
 *   - In-memory fallback cache (LRU, configurable size) when Valkey is down
 *   - CNAME chain following (up to 8 hops)
 *   - Negative caching: NXDOMAIN + NODATA cached per SOA minimum TTL
 *   - RFC 8767 serve-stale: on upstream failure/SERVFAIL, serve a recently
 *     expired cache entry (bounded by SERVE_STALE_MAX) instead of failing
 *   - RFC 9520 failure caching: cache upstream SERVFAIL briefly
 *     (SERVFAIL_CACHE_TTL) to suppress repeated queries to a broken name
 *   - RFC 8198 aggressive NSEC/NSEC3 cache: a validated NXDOMAIN/NODATA's
 *     denial-of-existence span (AGGRESSIVE_NSEC) answers later queries that
 *     fall in the same gap without an upstream round trip
 *   - RFC 8914 Extended DNS Errors: an EDNS-speaking client that gets
 *     SERVFAIL learns why (DNSSEC Bogus / Network Error), reusing the
 *     libdnswire EDE emitter dnsd already uses
 *   - RFC 7858 DoT server (opt-in, DOT_SERVER_ENABLED) for resolverd's own
 *     stub clients, self-advertised via RFC 9462 DDR
 *     (_dns.resolver.arpa SVCB) — never advertised unless the listener
 *     itself is actually up
 *   - RFC 6147 DNS64 (opt-in, DNS64_ENABLED): synthesizes an AAAA from A on
 *     a genuine AAAA NODATA for IPv6-only clients behind a NAT64 gateway;
 *     never overwrites a real AAAA or a DNSSEC-SECURE-validated denial
 *   - Thread-safe: per-bucket rwlock on memory cache
 *   - Prefetch: re-queries records when TTL < 10% of original
 *   - CLI: dig-like output + cache stats + cache flush/inspect commands
 *
 * Configuration (environment or resolverd.conf):
 *   UPSTREAM_HOST     Upstream dns_server IP/hostname  (default: 127.0.0.1)
 *   UPSTREAM_PORT     Upstream port                    (default: 5353)
 *   UPSTREAM_PROTO    udp | tcp | dot                  (default: udp)
 *   LISTEN_PORT       Local listen port                (default: 5354)
 *   RESOLVERD_LISTEN  Addresses to listen on (CLAUDE-anycast.md). Not set: the
 *                     wildcard. Set: LISTEN_PORT is on 127.0.0.1 only, and the
 *                     listed addresses have RESOLVERD_SERVICE_PORT and DoT
 *   RESOLVERD_SERVICE_PORT  DNS port on the listed addresses (default: 53)
 *   TSIG_KEY_NAME     TSIG key name                    (default: "")
 *   TSIG_SECRET_B64   TSIG secret base64               (default: "")
 *   COOKIE_SECRET     16-byte hex cookie secret        (default: random)
 *   VALKEY_HOST       Valkey host for cache            (default: 127.0.0.1)
 *   VALKEY_PORT       Valkey port                      (default: 6379)
 *   VALKEY_PASS       Valkey password                  (default: "")
 *   CACHE_SIZE        Max in-memory cache entries      (default: 8192)
 *   CACHE_TTL_MAX     Max TTL to cache (seconds)       (default: 3600)
 *   CACHE_NEG_TTL     Max negative TTL (seconds)       (default: 300)
 *   SERVE_STALE_MAX   RFC 8767 stale-serve window (s)  (default: 3600, 0=off)
 *   SERVFAIL_CACHE_TTL RFC 9520 cached-SERVFAIL TTL (s) (default: 30, 0=off)
 *   AGGRESSIVE_NSEC   RFC 8198 aggressive NSEC/NSEC3   (default: 1)
 *   DOT_CA_PEM        Path to CA cert PEM for DoT      (default: system)
 *   DOT_SERVER_ENABLED RFC 7858 DoT server for stubs    (default: 0)
 *   DOT_SERVER_PORT   DoT server listen port           (default: 8854)
 *   DOT_SERVER_CERT_PEM / DOT_SERVER_KEY_PEM  Server cert/key PEM file paths
 *   DOT_SERVER_ADN    Authentication domain name (must match the cert;
 *                     also the RFC 9462 DDR TargetName)
 *   DNS64_ENABLED     RFC 6147 DNS64 AAAA synthesis    (default: 0)
 *   DNS64_PREFIX      NAT64 prefix, /96 only           (default: 64:ff9b::/96)
 *   DNS64_EXCLUDE     Comma-separated suffixes never synthesized for
 *   RESOLVERD_UDP_WORKERS  UDP worker-pool size, 1-64   (default: 8) —
 *                     queries resolve off the select() loop so one slow
 *                     upstream miss cannot stall other clients
 *   RESOLVERD_CACHE_BACKEND  Persistent cache tier (ADR-008 pilot):
 *                     valkey (default) | objectdb (embedded WAL-backed
 *                     store — no Valkey on the cache path) | none
 *   RESOLVERD_CACHE_DB  objectdb store path (default:
 *                     /var/lib/resolverd/cache.pog). Interpreted AFTER the
 *                     chroot in daemon mode; the directory must exist and
 *                     be writable by the privdrop user.
 *   RESOLVERD_CACHE_DB_MAX  objectdb max persisted entries (default: 32768)
 *
 * Sandbox (Valkey config:* keys, env override in parens; applied after the
 * listeners bind, before the proxy loop — no-op unless started as root):
 *   config:resolverd_chroot_dir      (RESOLVERD_CHROOT)    filesystem confinement
 *   config:resolverd_isolation_mode  (RESOLVERD_ISOLATION) chroot (default) | mountns
 *   config:resolverd_privdrop_user   (RESOLVERD_USER)      drop target (default nobody)
 *   config:resolverd_privdrop_group  (RESOLVERD_GROUP)     drop target group
 *   config:resolverd_seccomp_mode    (RESOLVERD_SECCOMP)   enforce (default) | audit | off
 *
 * Build (see the Makefile for the hardened production target):
 *   make resolverd        # optimised, hardened
 *   make resolverd_debug  # ASan/UBSan
 *
 * Usage (proxy mode — run as local resolver):
 *   ./resolverd
 *   # Then configure your system to use 127.0.0.1:5354
 *
 * Usage (CLI / one-shot query):
 *   ./resolverd <name> [type] [options]
 *   ./resolverd example.local A
 *   ./resolverd example.local MX --upstream 10.0.0.1:5353 --dot
 *   ./resolverd --stats          # show cache statistics
 *   ./resolverd --flush          # flush entire cache
 *   ./resolverd --flush example.local A   # flush specific entry
 *   ./resolverd --dump           # dump all cached records
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <errno.h>
#include <time.h>
#include <ctype.h>
#include <pthread.h>
#include <signal.h>
#include "dns_wire.h"
#include "secret_vk.h"
#include "policy_live.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include "sandbox.h"
#include "svc_listen.h"
#include <poll.h>
#include "object_graph.h"

/* =========================================================================
 * Constants
 * ======================================================================= */
#define DNS_BUF 8192
/* One resolved answer: see resolve_result_t. */
#define RESULT_MAX 1400            /* records: more than one message of RESULT_RDATA holds */
#define RESULT_NAMES 64            /* different owner names */
#define RESULT_RDATA (DNS_BUF * 2) /* as much as one message from upstream can hold */
/* Constants moved to dns_wire.h: DNS_TYPE_*, DNS_CLASS_IN, DNS_QR, DNS_RA,
 * DNS_RCODE_MASK, DNS_RCODE_BADCOOKIE, DNS_OPCODE_QUERY, TSIG_FUDGE,
 * EDNS_OPT_COOKIE (as EDNS_OPT_COOKIE), DNS_COOKIE_CLIENT_LEN. */
#define DNS_COOKIE_LEN DNS_COOKIE_CLIENT_LEN /* resolverd local alias */
#define DNS_COOKIE_SERVER_MAX 32
#define SOA_MINIMUM_OFF 16 /* offset to minimum within SOA rdata (past serials) */

#define CACHE_BUCKETS 4096 /* must be power of 2 */
#define CACHE_BUCKET_MASK (CACHE_BUCKETS - 1)
#define MAX_CNAME_HOPS 8
#define PREFETCH_RATIO 10 /* prefetch when TTL < original/10 */
#define RESP_BUF 65536
#define MAX_PEM_PATH 512

/* Valkey RESP types */
#define RESP_STR 0
#define RESP_ERR 1
#define RESP_BULK 2
#define RESP_INT 3
#define RESP_NIL 4
#define RESP_ARR 5

/* =========================================================================
 * Types
 * ======================================================================= */
typedef enum { PROTO_UDP = 0, PROTO_TCP, PROTO_DOT, PROTO_DOH } upstream_proto_t;

/* A single cached RR */
typedef struct cache_rr {
    uint16_t type;
    uint16_t rdlen;
    uint32_t ttl_original; /* TTL at insertion time */
    time_t inserted_at;    /* wall time of insertion */
    uint8_t *rdata;        /* heap-allocated, names in it not compressed */
    char *name;            /* owner, heap-allocated: not the name asked, in a chain */
} cache_rr_t;

/* Cache entry: one qname/qtype tuple → N RRs */
typedef struct cache_entry {
    char qname[256];
    uint16_t qtype;
    int nrr;
    cache_rr_t *rrs; /* heap array of nrr records */
    int negative;    /* 1 = NXDOMAIN/NODATA, 0 = positive */
    uint8_t rcode;
    uint32_t neg_ttl; /* for negative entries */
    time_t inserted_at;
    uint32_t prefetch_ttl; /* re-query when remaining TTL drops below this */
    int served_stale;      /* 1 = this entry has already expired, served stale */
    int dnssec_status;     /* dnssec_status_t */
    /* LRU chain */
    struct cache_entry *lru_prev, *lru_next;
    /* Hash chain */
    struct cache_entry *hash_next;
} cache_entry_t;

/* Hash bucket — guarded by g_cache_mutex (no per-bucket lock; see below) */
typedef struct {
    cache_entry_t *head;
    int count;
} cache_bucket_t;

/* Valkey: libdnswire's shared vkc_* client (CLAUDE-perf.md P2). */

/* Configuration */
typedef struct {
#define MAX_UPSTREAMS 4
    /* Primary upstream (index 0) + fallbacks */
    char upstream_host[MAX_UPSTREAMS][256];
    int upstream_port[MAX_UPSTREAMS];
    upstream_proto_t upstream_proto[MAX_UPSTREAMS];
    int upstream_count;     /* number of configured upstreams */
    upstream_proto_t proto; /* kept for compat — mirrors upstream_proto[0] */
    int listen_port;
    char tsig_key_name[256];
    uint8_t tsig_secret[64];
    int tsig_secret_len;
    uint8_t cookie_secret[16];
    char valkey_host[256];
    int valkey_port;
    char valkey_pass[256];
    int cache_size;
    uint32_t cache_ttl_max;
    uint32_t cache_neg_ttl;
    char dot_ca_pem[MAX_PEM_PATH];
    char doh_path[256]; /* URL path for DoH, default /dns-query */
    int doh_port;       /* DoH server port, default 443 */
    int listen_tcp;     /* 1 = also listen on TCP for the proxy */
    int valkey_enabled;
#define MAX_SEARCH_DOMAINS 6
    char search_domains[MAX_SEARCH_DOMAINS][256];
    int search_domain_count;
    uint32_t cache_neg_ttl_min; /* floor for negative cache TTL */
    /* RFC 8767: max seconds past expiry a cache entry may be served on
     * upstream failure/SERVFAIL (0 = serve-stale disabled). */
    uint32_t serve_stale_max;
    /* RFC 9520: TTL for a cached SERVFAIL, to suppress repeated queries to a
     * persistently failing name (0 = failure caching disabled). */
    uint32_t servfail_cache_ttl;
    /* RFC 5452 §2.2 0x20 case randomization (defense-in-depth alongside the
     * CSPRNG transaction ID + source port already in upstream_query_one). */
    int dns0x20_enabled;
    char dns0x20_disable[512]; /* comma-separated upstream hostnames to exempt */
    /* RFC 8198: synthesize NXDOMAIN/NODATA from a cached SECURE NSEC/NSEC3
     * denial span on a cache miss, instead of going upstream. */
    int aggressive_nsec_enabled;
    /* RFC 7858 DoT server for resolverd's own stub clients + RFC 9462 DDR
     * self-advertisement. Off by default — requires an operator-provisioned
     * cert; resolverd must never advertise an encrypted endpoint it doesn't
     * actually serve. */
    int dot_server_enabled;
    int dot_server_port;
    char dot_server_cert_pem[MAX_PEM_PATH];
    char dot_server_key_pem[MAX_PEM_PATH];
    char dot_server_adn[256]; /* authentication domain name — must match the cert */
    /* RFC 6147 DNS64: synthesize an AAAA from a name's A record(s) on a
     * genuine AAAA NODATA, for IPv6-only clients behind a NAT64 gateway.
     * Off by default — it's a synthesis of non-authentic data. */
    int dns64_enabled;
    uint8_t dns64_prefix[16]; /* well-known 64:ff9b::/96 by default */
    int dns64_prefix_len;     /* only /96 is supported (see dns64_init) */
    char dns64_exclude[512];  /* comma-separated suffixes never synthesized for */
    /* Size of the UDP worker pool (RESOLVERD_UDP_WORKERS); resolves queries
     * off the select() loop so one slow miss cannot stall other clients. */
    int udp_workers;
    /* CSA-AUTH-007: who may query (RESOLVERD_ALLOW / --allow); default
     * loopback + RFC 1918 + RFC 4193 — never an open resolver by default. */
    char client_allow[512];
    int dnssec_enabled; /* --no-dnssec clears it: no validation at all */
    int mdns_enabled;   /* --no-mdns clears it: .local goes to the upstream */
    /* Persistent cache tier backend (ADR-008 pilot). `valkey` keeps the
     * network cache tier; `objectdb` embeds a WAL-backed object store
     * (removes resolverd's Valkey dependency from the cache path);
     * `none` disables cache persistence entirely. */
    int cache_backend; /* CACHE_BACKEND_* */
    char cache_db_path[512];
    int cache_db_max; /* objectdb: max persisted entries before purge/refuse */
} config_t;

enum {
    CACHE_BACKEND_VALKEY = 0,
    CACHE_BACKEND_OBJECTDB = 1,
    CACHE_BACKEND_NONE = 2,
};

/* =========================================================================
 * Per-domain upstream routing table
 *
 * Maps a DNS name suffix to a specific upstream index.
 * Lookup uses longest-suffix match, identical to dnsmasq semantics:
 *   route for "corp.local"     matches "host.corp.local", "corp.local"
 *   route for "."              matches everything (catch-all / default)
 *
 * Valkey key: domain_route:<suffix>  →  <upstream_idx>
 *
 * CLI:  --server /corp.local/10.0.0.1:5353[:proto]
 *       --server /./8.8.8.8:53             (catch-all)
 * Env:  DOMAIN_ROUTES=corp.local=10.0.0.1:5353:udp,./8.8.8.8:53
 * ======================================================================= */
#define MAX_ROUTES 32

typedef struct {
    char suffix[256]; /* DNS name suffix, e.g. "corp.local" or "." */
    int upstream_idx; /* index into g_cfg.upstream_host[] */
} route_entry_t;

static route_entry_t g_routes[MAX_ROUTES];
static int g_route_count = 0;
static pthread_mutex_t g_route_mutex = PTHREAD_MUTEX_INITIALIZER;

/* =========================================================================
 * Globals
 * ======================================================================= */
static config_t g_cfg;
static cache_bucket_t g_cache[CACHE_BUCKETS];
/* CSA-CONC-001: ONE mutex guards the hash chains, the LRU list and
 * g_cache_total together. The old scheme (per-bucket rwlock + g_lru_mutex +
 * a count mutex) touched entries after dropping the lock that kept them
 * alive — insert linked into the LRU after releasing the bucket, lookup
 * touched the LRU after releasing it, eviction unlinked from the LRU before
 * taking the bucket — and freed memory was reused under concurrent queries.
 * Every critical section is a short chain walk, pointer updates or one deep
 * copy; never hold it across Valkey/objectdb/upstream I/O. */
static pthread_mutex_t g_cache_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_cache_total = 0; /* entries in the in-memory index */
/* LRU list — head = most recently used, tail = eviction candidate */
static cache_entry_t *g_lru_head = NULL, *g_lru_tail = NULL;
/* Statistics */
/* Counters are relaxed atomics: they are monotonic tallies with no
 * cross-counter invariant to protect, so a mutex around each ++ bought
 * nothing but contention on the query path. */
static _Atomic uint64_t g_stat_queries = 0;
static _Atomic uint64_t g_stat_hits = 0;
static _Atomic uint64_t g_stat_misses = 0;
static _Atomic uint64_t g_stat_expired = 0;
static _Atomic uint64_t g_stat_negcache = 0;
static _Atomic uint64_t g_stat_stale = 0;       /* stale-while-revalidate serves */
static _Atomic uint64_t g_stat_udp_dropped = 0; /* UDP jobs dropped: queue full */
static _Atomic uint64_t g_stat_vkw_dropped = 0; /* Valkey writes dropped: queue full */
#define STAT_INC(c) atomic_fetch_add_explicit(&(c), 1, memory_order_relaxed)
/* Valkey client (for persistent cache) */
static vkc_conn_t g_vk = {.fd = -1};
static pthread_mutex_t g_vk_mutex = PTHREAD_MUTEX_INITIALIZER;
/* SSL context for DoT (client role — connecting to an upstream) */
static SSL_CTX *g_dot_ctx = NULL;
/* SSL context for DoT (server role — resolverd's own stub-facing listener,
 * RFC 7858 / RFC 9462 DDR). NULL unless DOT_SERVER_ENABLED and a valid
 * cert/key/ADN are configured. */
static SSL_CTX *g_dot_server_ctx = NULL;
/* Per-upstream EMA RTT in microseconds (exponential moving average, α=0.2) */
static long g_upstream_rtt_ema[MAX_UPSTREAMS] = {0};
static pthread_mutex_t g_upstream_mutex = PTHREAD_MUTEX_INITIALIZER;
/* Prefetch queue */

/* =========================================================================
 * Utility: lowercase, hex, base64
 * ======================================================================= */

/* =========================================================================
 * SipHash-2-4 for DNS Cookies
 * ======================================================================= */
#define ROTL64(x, b) (((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND(v0, v1, v2, v3)                                                                   \
    v0 += v1;                                                                                      \
    v1 = ROTL64(v1, 13);                                                                           \
    v1 ^= v0;                                                                                      \
    v0 = ROTL64(v0, 32);                                                                           \
    v2 += v3;                                                                                      \
    v3 = ROTL64(v3, 16);                                                                           \
    v3 ^= v2;                                                                                      \
    v0 += v3;                                                                                      \
    v3 = ROTL64(v3, 21);                                                                           \
    v3 ^= v0;                                                                                      \
    v2 += v1;                                                                                      \
    v1 = ROTL64(v1, 17);                                                                           \
    v1 ^= v2;                                                                                      \
    v2 = ROTL64(v2, 32);

static uint64_t siphash24(const uint8_t *in, int n, const uint8_t key[16]) {
    uint64_t k0 = 0, k1 = 0;
    for (int i = 0; i < 8; i++)
        k0 |= ((uint64_t) key[i]) << (i * 8);
    for (int i = 0; i < 8; i++)
        k1 |= ((uint64_t) key[8 + i]) << (i * 8);
    uint64_t v0 = k0 ^ 0x736f6d6570736575ULL, v1 = k1 ^ 0x646f72616e646f6dULL,
             v2 = k0 ^ 0x6c7967656e657261ULL, v3 = k1 ^ 0x7465646279746573ULL;
    int i = 0;
    for (; i + 7 < n; i += 8) {
        uint64_t m = 0;
        for (int j = 0; j < 8; j++)
            m |= ((uint64_t) in[i + j]) << (j * 8);
        v3 ^= m;
        SIPROUND(v0, v1, v2, v3);
        SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
    }
    uint64_t last = (uint64_t) (n & 0xFF) << 56;
    int rem = n - i;
    switch (rem) { /* fall-through intentional */
        case 7:
            last |= ((uint64_t) in[i + 6] << 48);
        case 6:
            last |= ((uint64_t) in[i + 5] << 40);
        case 5:
            last |= ((uint64_t) in[i + 4] << 32);
        case 4:
            last |= ((uint64_t) in[i + 3] << 24);
        case 3:
            last |= ((uint64_t) in[i + 2] << 16);
        case 2:
            last |= ((uint64_t) in[i + 1] << 8);
        case 1:
            last |= ((uint64_t) in[i]);
        default:
            break;
    }
    v3 ^= last;
    SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3);
    v0 ^= last;
    v2 ^= 0xFF;
    SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

/* =========================================================================
 * Valkey (libdnswire vkc_*). No PING per command; a stale connection is
 * detected by vkc_ensure_to's zero-RTT liveness check or by the command
 * failing, and vkc_call_to then reconnects and retries once. vkc_connect_to
 * backs off for 1 s after a failed connect, so a black-holed Valkey no
 * longer costs a blocking connect on every cache operation.
 * ======================================================================= */
#define VK_HOST g_cfg.valkey_host, g_cfg.valkey_port, g_cfg.valkey_pass

static int vk_set(const char *key, const char *val, uint32_t ttl) {
    if (!g_cfg.valkey_enabled)
        return 0;
    pthread_mutex_lock(&g_vk_mutex);
    vkc_reply_t r;
    int rc;
    if (ttl > 0) {
        char ts[16];
        snprintf(ts, sizeof(ts), "%u", ttl);
        rc = vkc_call_to(&g_vk, VK_HOST, 1, &r, 5, "SET", key, val, "EX", ts);
    } else {
        rc = vkc_call_to(&g_vk, VK_HOST, 1, &r, 3, "SET", key, val);
    }
    pthread_mutex_unlock(&g_vk_mutex);
    return rc == 0 && r.type == RESP_STR;
}
static int vk_get(const char *key, char *out, int olen) {
    if (!g_cfg.valkey_enabled)
        return 0;
    pthread_mutex_lock(&g_vk_mutex);
    vkc_reply_t r;
    int rc = vkc_call_to(&g_vk, VK_HOST, 1, &r, 2, "GET", key);
    int hit = rc == 0 && r.type == RESP_BULK;
    if (hit)
        safe_strcpy(out, r.str, olen);
    pthread_mutex_unlock(&g_vk_mutex);
    return hit;
}
static int vk_del(const char *key) {
    if (!g_cfg.valkey_enabled)
        return 0;
    pthread_mutex_lock(&g_vk_mutex);
    vkc_reply_t r;
    int rc = vkc_call_to(&g_vk, VK_HOST, 1, &r, 2, "DEL", key);
    pthread_mutex_unlock(&g_vk_mutex);
    return rc == 0 && r.type == RESP_INT ? (int) r.integer : 0;
}
/* Delete every key that matches. Returns how many. */
static int vk_del_all(const char *pattern) {
    if (!g_cfg.valkey_enabled)
        return 0;
    char **keys = NULL;
    int n = 0, cap = 0, deleted = 0;
    pthread_mutex_lock(&g_vk_mutex);
    vkc_reply_t r;
    if (vkc_call_to(&g_vk, VK_HOST, 1, &r, 2, "KEYS", pattern) == 0 && r.type == RESP_ARR) {
        int count = r.count;
        for (int i = 0; i < count; i++) {
            if (vkc_parse(&g_vk, &r) < 0) {
                vkc_drop(&g_vk);
                break;
            }
            if (r.type != RESP_BULK)
                continue;
            if (n == cap) {
                char **more = realloc(keys, (size_t) (cap + 1024) * sizeof(*keys));
                if (!more)
                    continue; /* but read the rest of the reply */
                keys = more;
                cap += 1024;
            }
            keys[n] = strdup(r.str);
            n += keys[n] != NULL;
        }
    }
    pthread_mutex_unlock(&g_vk_mutex);
    for (int i = 0; i < n; i++) {
        deleted += vk_del(keys[i]);
        free(keys[i]);
    }
    free(keys);
    return deleted;
}

/* =========================================================================
 * Embedded objectdb persistent cache tier (ADR-008 pilot, option C)
 *
 * `cache:*` is the one Valkey namespace with a single writer AND a single
 * reader — resolverd itself — so it is the contract-preserving place to
 * swap the network cache tier for an embedded store. Selected with
 * RESOLVERD_CACHE_BACKEND=objectdb; the entry VALUE format is byte-for-byte
 * the same pipe serialization the Valkey tier uses, so the parse/TTL/
 * stale-window logic is shared and backends stay interchangeable.
 *
 * Data model: root OBJ_LIST "entries" (GC anchor) of class-"centry"
 * composites {k: cache key, v: serialized entry ("" = tombstone),
 * exp: absolute expiry incl. the RFC 8767 stale window}; hash index on
 * (centry, k) for O(1) lookup. Opened with POG_OPEN_NO_VLOG — a cache
 * needs no IXFR-style change history and the .vlog is never pruned.
 *
 * Concurrency: every objectdb call sits under g_pog_mutex. Reads are ~0.4µs
 * so a single mutex is not a bottleneck, and it sidesteps the engine's
 * pointer-return/read-back races entirely. Writes arrive only via the
 * persist-writer thread, batched into ONE transaction per queue drain:
 * objectdb fsyncs the WAL per commit (~1.4ms), so per-entry autocommit on
 * the miss path would be ~75x slower than Valkey — measured in the ADR-008
 * feasibility study. Batching amortizes that to ~0.04ms/entry off-path.
 * ======================================================================= */
#define POG_CHECKPOINT_EVERY 512 /* writer batches between WAL checkpoints */

/* One persist-writer job (shared by both backends; defined here because the
 * objectdb batch-apply consumes a drained array of them). */
typedef struct {
    char key[600];
    char *val; /* malloc'd serialized entry; NULL = DEL the key */
    uint32_t ttl;
} vkw_job_t;

static Store *g_pog = NULL;
static Object *g_pog_entries = NULL; /* root list — keeps entries GC-reachable */
static pthread_mutex_t g_pog_mutex = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_pog_batches = 0;
static _Atomic uint64_t g_stat_pog_full = 0; /* inserts refused: store at cap */

/* Open (idempotent) the embedded store. Daemon mode calls this AFTER
 * apply_sandbox() so the path is interpreted post-chroot and files are
 * created as the privdrop user; CLI one-shot modes call it from main().
 * Failure (lock held, unwritable dir) disables the tier with a log line —
 * resolverd still serves, matching Valkey-down semantics. */
static void pog_cache_open(void) {
    if (g_cfg.cache_backend != CACHE_BACKEND_OBJECTDB)
        return;
    pthread_mutex_lock(&g_pog_mutex);
    if (g_pog) {
        pthread_mutex_unlock(&g_pog_mutex);
        return;
    }
    Store *s = store_open_flags(g_cfg.cache_db_path, POG_OPEN_NO_VLOG);
    if (!s) {
        fprintf(stderr, "[pog] cannot open cache db %s (%s) — persistent cache tier disabled\n",
                g_cfg.cache_db_path, strerror(errno));
        pthread_mutex_unlock(&g_pog_mutex);
        return;
    }
    if (!index_create(s, "centry", "k")) {
        fprintf(stderr, "[pog] index_create failed — persistent cache tier disabled\n");
        store_close(s);
        pthread_mutex_unlock(&g_pog_mutex);
        return;
    }
    Object *l = pog_get(s, "entries");
    if (!l || l->kind != OBJ_LIST) {
        l = new_list(s);
        if (!l || !pog_bind(s, "entries", l)) {
            fprintf(stderr, "[pog] root init failed — persistent cache tier disabled\n");
            store_close(s);
            pthread_mutex_unlock(&g_pog_mutex);
            return;
        }
    }
    g_pog = s;
    g_pog_entries = l;
    printf("[pog] persistent cache tier: %s (%zu entries, cap %d)\n", g_cfg.cache_db_path,
           class_size(s, "centry"), g_cfg.cache_db_max);
    pthread_mutex_unlock(&g_pog_mutex);
}

/* Point lookup by cache key; copies the serialized value out. Expiry is NOT
 * checked here — the shared parse path applies the same TTL/stale-window
 * rules as the Valkey tier. Tombstones ("" value) are misses. */
static int pog_cache_get(const char *key, char *out, int olen) {
    int ok = 0;
    pthread_mutex_lock(&g_pog_mutex);
    if (g_pog) {
        Object *o = index_lookup_one(g_pog, "centry", "k", key);
        if (o) {
            Object *v = get_field(o, "v");
            if (v && v->kind == OBJ_STRING && v->str_value && v->str_value[0]) {
                safe_strcpy(out, v->str_value, olen);
                ok = 1;
            }
        }
    }
    pthread_mutex_unlock(&g_pog_mutex);
    return ok;
}

/* query_class collector for purge/flush: pointers only (the callback must
 * not mutate the store); fields are read afterwards under g_pog_mutex. */
typedef struct {
    Object **objs;
    size_t count;
    size_t cap;
} pog_collect_t;

static bool pog_collect_cb(Object *o, void *ud) {
    pog_collect_t *c = (pog_collect_t *) ud;
    if (c->count < c->cap)
        c->objs[c->count++] = o;
    return c->count < c->cap;
}

/* Drop expired entries and tombstones: rebuild the root list with the
 * survivors, untag the dead (the old list becomes unreachable and GC
 * reclaims it and them). Caller holds g_pog_mutex; no txn active. */
static void pog_purge_unlocked(void) {
    size_t n = class_size(g_pog, "centry");
    if (n == 0)
        return;
    pog_collect_t c = {.objs = calloc(n, sizeof(Object *)), .count = 0, .cap = n};
    if (!c.objs)
        return;
    query_class(g_pog, "centry", pog_collect_cb, &c);
    time_t now = time(NULL);
    if (!txn_begin(g_pog)) {
        free(c.objs);
        return;
    }
    Object *nl = new_list(g_pog);
    if (!nl) {
        txn_abort(g_pog);
        free(c.objs);
        return;
    }
    size_t kept = 0;
    for (size_t i = 0; i < c.count; i++) {
        Object *o = c.objs[i];
        Object *v = get_field(o, "v");
        Object *exp = get_field(o, "exp");
        int live = v && v->kind == OBJ_STRING && v->str_value && v->str_value[0] && exp &&
                   exp->kind == OBJ_INT && exp->int_value > (int64_t) now;
        if (live) {
            list_append(nl, o);
            kept++;
        } else {
            unset_class(o);
        }
    }
    pog_bind(g_pog, "entries", nl);
    g_pog_entries = nl;
    if (!txn_commit(g_pog)) {
        txn_abort(g_pog);
        free(c.objs);
        return;
    }
    gc(g_pog);
    printf("[pog] purge: kept %zu of %zu entries\n", kept, c.count);
    free(c.objs);
}

/* Apply a drained batch of persist-writer jobs in one WAL-fsync'd
 * transaction. val==NULL jobs are DELs (tombstoned in place — physical
 * removal happens at purge). New entries are refused at cap AFTER a purge
 * attempt fails to make room (counted, resolver unaffected). */
static void pog_cache_apply_batch(vkw_job_t *jobs, int n) {
    pthread_mutex_lock(&g_pog_mutex);
    if (!g_pog) {
        pthread_mutex_unlock(&g_pog_mutex);
        return;
    }
    if (!txn_begin(g_pog)) {
        pthread_mutex_unlock(&g_pog_mutex);
        return;
    }
    time_t now = time(NULL);
    int want_purge = 0;
    for (int i = 0; i < n; i++) {
        Object *o = index_lookup_one(g_pog, "centry", "k", jobs[i].key);
        if (!jobs[i].val) { /* DEL -> tombstone */
            if (o) {
                set_str(get_field(o, "v"), "");
                set_int(get_field(o, "exp"), 0);
            }
            continue;
        }
        int64_t exp = (int64_t) now + jobs[i].ttl + g_cfg.serve_stale_max;
        if (o) {
            set_str(get_field(o, "v"), jobs[i].val);
            set_int(get_field(o, "exp"), exp);
            continue;
        }
        if (class_size(g_pog, "centry") >= (size_t) g_cfg.cache_db_max) {
            STAT_INC(g_stat_pog_full);
            want_purge = 1;
            continue;
        }
        o = new_object(g_pog);
        if (!o)
            continue;
        set_field(o, "k", new_string(g_pog, jobs[i].key));
        set_field(o, "v", new_string(g_pog, jobs[i].val));
        set_field(o, "exp", new_int(g_pog, exp));
        set_class(o, "centry");
        list_append(g_pog_entries, o);
    }
    if (!txn_commit(g_pog))
        txn_abort(g_pog);
    if (want_purge)
        pog_purge_unlocked();
    g_pog_batches++;
    if (g_pog_batches % POG_CHECKPOINT_EVERY == 0) {
        if (!store_checkpoint(g_pog))
            fprintf(stderr, "[pog] checkpoint failed (WAL keeps growing until one succeeds)\n");
    }
    pthread_mutex_unlock(&g_pog_mutex);
}

/* Flush support. qname==NULL clears everything; else tombstones one key.
 * Returns entries physically removed (full flush) or tombstoned (per-key). */
static int pog_cache_flush(const char *key) {
    int count = 0;
    pthread_mutex_lock(&g_pog_mutex);
    if (!g_pog) {
        pthread_mutex_unlock(&g_pog_mutex);
        return 0;
    }
    if (key) {
        Object *o = index_lookup_one(g_pog, "centry", "k", key);
        if (o) {
            if (txn_begin(g_pog)) {
                set_str(get_field(o, "v"), "");
                set_int(get_field(o, "exp"), 0);
                if (!txn_commit(g_pog))
                    txn_abort(g_pog);
                else
                    count = 1;
            }
        }
        pthread_mutex_unlock(&g_pog_mutex);
        return count;
    }
    size_t n = class_size(g_pog, "centry");
    pog_collect_t c = {.objs = n ? calloc(n, sizeof(Object *)) : NULL, .count = 0, .cap = n};
    if (n && !c.objs) {
        pthread_mutex_unlock(&g_pog_mutex);
        return 0;
    }
    query_class(g_pog, "centry", pog_collect_cb, &c);
    if (txn_begin(g_pog)) {
        Object *nl = new_list(g_pog);
        if (nl) {
            for (size_t i = 0; i < c.count; i++)
                unset_class(c.objs[i]);
            pog_bind(g_pog, "entries", nl);
            g_pog_entries = nl;
            if (txn_commit(g_pog)) {
                count = (int) c.count;
                gc(g_pog);
            } else
                txn_abort(g_pog);
        } else
            txn_abort(g_pog);
    }
    free(c.objs);
    pthread_mutex_unlock(&g_pog_mutex);
    return count;
}

/* =========================================================================
 * Async persistent-cache writer
 *
 * cache stores used to run synchronously inside dns_resolve, adding the
 * persistence round-trip(s) to every miss's answer latency. The store is a
 * persistence side effect the client answer never depends on, so it goes
 * through this bounded queue to a dedicated writer thread: per-job SET/DEL
 * for the Valkey backend, one batched transaction per queue drain for the
 * objectdb backend (see pog_cache_apply_batch). Queue-full drops the write
 * (best effort — it's a cache) and counts it.
 * ======================================================================= */
#define VKW_QUEUE_LEN 256
#define VKW_BATCH_MAX 64             /* objectdb: jobs folded into one transaction */
#define POG_BATCH_ACCUMULATE_US 3000 /* objectdb: nap to gather a fuller batch */
static vkw_job_t g_vkw_queue[VKW_QUEUE_LEN];
static int g_vkw_head = 0;
static int g_vkw_count = 0;
static int g_vkw_inflight = 0; /* job popped but its SET/DEL not finished */
static pthread_mutex_t g_vkw_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_vkw_cond = PTHREAD_COND_INITIALIZER;

static void *vkw_worker(void *arg) {
    (void) arg;
    vkw_job_t batch[VKW_BATCH_MAX];
    for (;;) {
        pthread_mutex_lock(&g_vkw_mutex);
        while (g_vkw_count == 0)
            pthread_cond_wait(&g_vkw_cond, &g_vkw_mutex);
        /* objectdb amortizes its per-commit WAL fsync across the whole
         * drain; for Valkey a batch of 1 keeps the old per-job behavior.
         * The short accumulation nap matters under a sequential miss
         * stream: without it every miss becomes a batch of 1 = one fsync,
         * and the NEXT miss's store read queues behind that commit. A few
         * ms of extra write latency is free (it's a cache), and it turns
         * ~1 fsync/entry into ~1 fsync/VKW_BATCH_MAX entries under load. */
        int max_take = 1;
        if (g_cfg.cache_backend == CACHE_BACKEND_OBJECTDB) {
            max_take = VKW_BATCH_MAX;
            pthread_mutex_unlock(&g_vkw_mutex);
            usleep(POG_BATCH_ACCUMULATE_US);
            pthread_mutex_lock(&g_vkw_mutex);
        }
        int taken = 0;
        while (taken < max_take && g_vkw_count > 0) {
            batch[taken] = g_vkw_queue[g_vkw_head];
            g_vkw_queue[g_vkw_head].val = NULL;
            g_vkw_head = (g_vkw_head + 1) % VKW_QUEUE_LEN;
            g_vkw_count--;
            taken++;
        }
        g_vkw_inflight = 1;
        pthread_mutex_unlock(&g_vkw_mutex);
        if (g_cfg.cache_backend == CACHE_BACKEND_OBJECTDB) {
            pog_cache_apply_batch(batch, taken);
            for (int i = 0; i < taken; i++)
                free(batch[i].val);
        } else {
            for (int i = 0; i < taken; i++) {
                if (batch[i].val) {
                    vk_set(batch[i].key, batch[i].val, batch[i].ttl);
                    free(batch[i].val);
                } else {
                    vk_del(batch[i].key);
                }
            }
        }
        pthread_mutex_lock(&g_vkw_mutex);
        g_vkw_inflight = 0;
        pthread_mutex_unlock(&g_vkw_mutex);
    }
    return NULL;
}

/* Wait (bounded) for queued cache writes to land. Only the one-shot CLI
 * modes need this — the daemon never exits; without it a one-shot resolve
 * could exit before its cache entry reached Valkey. */
static void vkw_drain(int max_ms) {
    for (int waited = 0; waited < max_ms; waited += 5) {
        pthread_mutex_lock(&g_vkw_mutex);
        int busy = g_vkw_count > 0 || g_vkw_inflight;
        pthread_mutex_unlock(&g_vkw_mutex);
        if (!busy)
            return;
        usleep(5000);
    }
}

/* Enqueue a SET (val != NULL, copied) or DEL (val == NULL). Drops on a full
 * queue or alloc failure rather than blocking the resolve path. */
static void vkw_enqueue(const char *key, const char *val, uint32_t ttl) {
    char *dup = NULL;
    if (val) {
        dup = strdup(val);
        if (!dup) {
            STAT_INC(g_stat_vkw_dropped);
            return;
        }
    }
    pthread_mutex_lock(&g_vkw_mutex);
    if (g_vkw_count == VKW_QUEUE_LEN) {
        pthread_mutex_unlock(&g_vkw_mutex);
        free(dup);
        STAT_INC(g_stat_vkw_dropped);
        return;
    }
    int slot = (g_vkw_head + g_vkw_count) % VKW_QUEUE_LEN;
    safe_strcpy(g_vkw_queue[slot].key, key, sizeof(g_vkw_queue[slot].key));
    g_vkw_queue[slot].val = dup;
    g_vkw_queue[slot].ttl = ttl;
    g_vkw_count++;
    pthread_cond_signal(&g_vkw_cond);
    pthread_mutex_unlock(&g_vkw_mutex);
}

static void vkw_start(void) {
    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&tid, &attr, vkw_worker, NULL);
    pthread_attr_destroy(&attr);
}

/* Copy the name at `off` without compression, as it is. Returns its length, and the offset
 * after it in *next; or -1. */
static int plain_name(const uint8_t *pkt, int plen, int off, uint8_t *out, int cap, int *next) {
    int o = 0, jumps = 0;
    *next = -1;
    while (off >= 0 && off < plen) {
        int l = pkt[off];
        if ((l & 0xC0) == 0xC0) {
            if (off + 1 >= plen || ++jumps > 64)
                return -1;
            if (*next < 0)
                *next = off + 2;
            off = (l & 0x3F) << 8 | pkt[off + 1];
            continue;
        }
        if (l > 63 || off + 1 + l > plen || o + 1 + l > cap || o + 1 + l > 255)
            return -1;
        memcpy(out + o, pkt + off, (size_t) l + 1);
        o += l + 1;
        off += l + 1;
        if (l == 0) {
            if (*next < 0)
                *next = off;
            return o;
        }
    }
    return -1;
}

/* Copy rdata so that it can be read without the message: names in it can be compressed in
 * the types of RFC 1035 and, from old servers, in those of RFC 3597 section 4. Every other
 * type is copied as it is. Returns the length, or -1 if it is malformed or too long. */
static int plain_rdata(const uint8_t *pkt, int plen, int rdoff, int rdlen, uint16_t type,
                       uint8_t *out, int cap) {
    static const struct {
        uint16_t type;
        uint8_t before, names, after; /* octets, names, octets */
    } with_names[] = {
        {DNS_TYPE_NS, 0, 1, 0},    {3 /*MD*/, 0, 1, 0},      {4 /*MF*/, 0, 1, 0},
        {DNS_TYPE_CNAME, 0, 1, 0}, {DNS_TYPE_SOA, 0, 2, 20}, {7 /*MB*/, 0, 1, 0},
        {8 /*MG*/, 0, 1, 0},       {9 /*MR*/, 0, 1, 0},      {DNS_TYPE_PTR, 0, 1, 0},
        {14 /*MINFO*/, 0, 2, 0},   {DNS_TYPE_MX, 2, 1, 0},   {17 /*RP*/, 0, 2, 0},
        {18 /*AFSDB*/, 2, 1, 0},   {21 /*RT*/, 2, 1, 0},     {26 /*PX*/, 2, 2, 0},
        {DNS_TYPE_SRV, 6, 1, 0},   {36 /*KX*/, 2, 1, 0},     {DNS_TYPE_DNAME, 0, 1, 0},
        {DNS_TYPE_NAPTR, 4, 1, 0},
    };
    if (rdoff < 0 || rdlen < 0 || rdoff + rdlen > plen)
        return -1;
    int end = rdoff + rdlen;
    for (size_t t = 0; t < sizeof(with_names) / sizeof(with_names[0]); t++) {
        if (with_names[t].type != type)
            continue;
        int at = rdoff + with_names[t].before;
        for (int i = 0; type == DNS_TYPE_NAPTR && i < 3; i++) /* flags, services, regexp */
            at = at < end ? at + 1 + pkt[at] : end;
        int o = at - rdoff;
        if (at >= end || o > cap)
            return -1;
        memcpy(out, pkt + rdoff, (size_t) o);
        for (int i = 0; i < with_names[t].names; i++) {
            int n = at < end ? plain_name(pkt, plen, at, out + o, cap - o, &at) : -1;
            if (n < 0)
                return -1;
            o += n;
        }
        if (end - at != with_names[t].after || o + with_names[t].after > cap)
            return -1;
        memcpy(out + o, pkt + at, with_names[t].after);
        return o + with_names[t].after;
    }
    if (rdlen > cap)
        return -1;
    memcpy(out, pkt + rdoff, (size_t) rdlen);
    return rdlen;
}

/* Format one rdata value as a human-readable string */
static void rdata_to_str(const uint8_t *pkt, int plen, int rdoff, uint16_t rdlen, uint16_t type,
                         char *out, int olen) {
    out[0] = 0;
    switch (type) {
        case DNS_TYPE_A:
            if (rdlen == 4)
                snprintf(out, olen, "%d.%d.%d.%d", pkt[rdoff], pkt[rdoff + 1], pkt[rdoff + 2],
                         pkt[rdoff + 3]);
            break;
        case DNS_TYPE_AAAA:
            if (rdlen == 16) {
                struct in6_addr a;
                memcpy(&a, pkt + rdoff, 16);
                inet_ntop(AF_INET6, &a, out, olen);
            }
            break;
        case DNS_TYPE_CNAME:
        case DNS_TYPE_DNAME:
        case DNS_TYPE_NS:
        case DNS_TYPE_PTR:
            name_from_wire(pkt, plen, rdoff, out, olen);
            break;
        case DNS_TYPE_MX: {
            char mx[256] = "";
            name_from_wire(pkt, plen, rdoff + 2, mx, sizeof(mx));
            snprintf(out, olen, "%u %s", get16(pkt, rdoff), mx);
        } break;
        case DNS_TYPE_TXT: {
            int i = rdoff, end = rdoff + rdlen, o = 0;
            while (i < end) {
                int l = pkt[i++];
                if (i + l > end)
                    l = end - i;
                if (o + l + 3 < olen) {
                    out[o++] = '"';
                    memcpy(out + o, pkt + i, l);
                    o += l;
                    out[o++] = '"';
                    out[o++] = ' ';
                }
                i += l;
            }
            if (o > 0)
                out[o - 1] = 0;
            else
                out[0] = 0;
        } break;
        case DNS_TYPE_SOA: {
            char mname[256] = "", rname[256] = "";
            int p = name_from_wire(pkt, plen, rdoff, mname, sizeof(mname));
            if (p > 0)
                p = name_from_wire(pkt, plen, p, rname, sizeof(rname));
            if (p > 0 && p + 20 <= plen)
                snprintf(out, olen, "%s %s %u %u %u %u %u", mname, rname, get32(pkt, p),
                         get32(pkt, p + 4), get32(pkt, p + 8), get32(pkt, p + 12),
                         get32(pkt, p + 16));
        } break;
        case DNS_TYPE_SRV: {
            char tgt[256] = "";
            name_from_wire(pkt, plen, rdoff + 6, tgt, sizeof(tgt));
            snprintf(out, olen, "%u %u %u %s", get16(pkt, rdoff), get16(pkt, rdoff + 2),
                     get16(pkt, rdoff + 4), tgt);
        } break;
        default: { /* hex dump */
            int i = rdoff, o = 0;
            while (i < rdoff + (int) rdlen && o + 3 < olen) {
                snprintf(out + o, olen - o, "%02x", pkt[i++]);
                o += 2;
                if (i < rdoff + (int) rdlen && o + 1 < olen) {
                    out[o++] = ' ';
                }
            }
            out[o] = 0;
        }
    }
}

/* Forward declaration needed by DNSSEC validation */
static int upstream_query(const char *qname, uint16_t qtype, uint8_t *resp, int resp_sz,
                          long *rtt_us_out);

/* =========================================================================
 * DNSSEC validation — RFC 4035
 *
 * We verify that:
 *   1. Every RRset in the answer with a RRSIG is correctly signed.
 *   2. The signing DNSKEY is trusted (either explicitly configured, or
 *      fetched and verified against a DS record in the parent zone).
 *
 * Trust anchor: DNSSEC_TRUST_ANCHORS env var — [<zone>=]<hex SHA-256 of the
 *   trusted DNSKEY RDATA>, comma-separated. There is no built-in one.
 *
 * Implementation notes:
 *   - We use OpenSSL EVP to verify ECDSA P-256 (alg 13) and Ed25519 (alg 15).
 *   - RSA (alg 5, 7, 8) is recognised but returns "unsupported" — our server
 *     only generates ECDSA/Ed25519 keys so this is acceptable.
 *   - Validation result is stored in the cache entry so repeated hits don't
 *     re-verify.
 * ======================================================================= */

typedef enum {
    DNSSEC_UNCHECKED = 0, /* not yet verified */
    DNSSEC_SECURE = 1,    /* signatures verified against trusted key */
    DNSSEC_INSECURE = 2,  /* zone not signed or no DO bit */
    DNSSEC_BOGUS = 3,     /* signature present but invalid */
} dnssec_status_t;

/* Configured trust anchors: SHA-256 of DNSKEY rdata, and the zone of the key if it is given.
 * With a zone, everything in it has to be signed (see zone_status). */
#define MAX_TRUST_ANCHORS 64
static struct {
    uint8_t hash[32];
    int has_zone;
    char zone[256];
} g_trust_anchors[MAX_TRUST_ANCHORS];
static int g_trust_anchor_count = 0;
static int g_zone_anchor_count = 0; /* those with a zone */

/* Add "<hex>" or "<zone>=<hex>". Called only before any other thread runs. */
static void dnssec_add_trust_anchor(const char *text) {
    while (*text == ' ')
        text++;
    const char *eq = strchr(text, '='), *hex = eq ? eq + 1 : text;
    size_t zl = eq ? (size_t) (eq - text) : 0;
    uint8_t wire[256];
    char zone[256] = "";
    if (zl < sizeof(zone))
        memcpy(zone, text, zl);
    zone[zl < sizeof(zone) ? zl : 0] = 0;
    if (zl > 0 && zl < sizeof(zone) && zone[zl - 1] == '.')
        zone[zl - 1] = 0;
    if (strlen(hex) < 64 || strspn(hex, "0123456789abcdefABCDEF") != 64 ||
        hex[64 + strspn(hex + 64, " ")] || (eq && (zl == 0 || zl >= sizeof(zone))) ||
        name_to_wire(zone, wire, sizeof(wire)) < 0 || g_trust_anchor_count >= MAX_TRUST_ANCHORS) {
        fprintf(stderr, "[dnssec] trust anchor NOT used (%s): %s\n",
                g_trust_anchor_count >= MAX_TRUST_ANCHORS ? "too many"
                                                          : "want [zone=]64 hex digits",
                text);
        return;
    }
    int n = g_trust_anchor_count;
    char digits[65];
    safe_strcpy(digits, hex, sizeof(digits));
    hex_dec(digits, g_trust_anchors[n].hash, 32);
    for (char *c = zone; *c; c++)
        *c = (char) tolower((unsigned char) *c);
    safe_strcpy(g_trust_anchors[n].zone, zone, sizeof(g_trust_anchors[n].zone));
    g_trust_anchors[n].has_zone = eq != NULL;
    g_zone_anchor_count += eq != NULL;
    g_trust_anchor_count++;
}

/* SHA-256 wrapper */
static void sha256_buf(const uint8_t *in, int n, uint8_t out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int dl = 32;
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, in, n);
    EVP_DigestFinal_ex(ctx, out, &dl);
    EVP_MD_CTX_free(ctx);
}

/* Is this a key of `zone` that data may be signed with? See "Zones that have to be signed". */
static int dnskey_is_trusted(const char *zone, const uint8_t *dkrd, int dklen);

/* verify_ecdsa_p256 / verify_ed25519 (RRSIG signature verification, algs 13
 * and 15) live in libdnswire (dns_wire.c) — shared with dnsd's RFC 2931
 * SIG(0) transaction-signature verification, which needs the identical
 * raw-signature verify primitives over different "data" (a DNS message
 * instead of a canonical RRset). */

/* =========================================================================
 * DNSSEC signing-input construction (RFC 4034 §3.1.8.1)
 *
 * The data a validator must verify is:
 *     RRSIG_RDATA (type covered .. signer name, i.e. without the signature)
 *  || canonical RRset (each RR: owner | type | class | original TTL |
 *                      rdlength | canonical rdata), sorted per §6.3.
 * ======================================================================= */

typedef struct {
    const uint8_t *rd;
    int len;
} canon_rd_t;

/* RFC 4034 6.3: by rdata alone, not by its length. */
static int canon_rd_cmp(const void *va, const void *vb) {
    const canon_rd_t *a = va, *b = vb;
    int c = memcmp(a->rd, b->rd, (size_t) (a->len < b->len ? a->len : b->len));
    return c ? c : a->len - b->len;
}

/* Number of labels in a dotted name ("" = root = 0). The leftmost "*" of an
 * already-wildcard owner does not count (RFC 4034 §3.1.3). */
static int name_label_count(const char *name) {
    if (name[0] == 0)
        return 0;
    int n = 1;
    for (const char *p = name; *p; p++) {
        if (*p == '.')
            n++;
    }
    if (name[0] == '*' && name[1] == '.')
        n--;
    return n;
}

/*
 * dnssec_verify_rrset — verify one RRset against its RRSIG.
 *
 * pkt, plen:   full response packet (for name decompression)
 * rr_offs:     packet offsets of each RR in the set (start of owner name)
 * rr_count:    number of RRs in the set (same owner+type+class)
 * rrsig_rdata: the RRSIG rdata bytes
 * rrsig_rdlen: length of rrsig_rdata
 * dnskey_rdata: the DNSKEY rdata of the signing key
 * dklen:       length of dnskey_rdata
 *
 * Returns 1 if valid, 0 if invalid, -1 if unsupported algorithm.
 */
static int dnssec_verify_rrset(const uint8_t *pkt, int plen, const int *rr_offs, int rr_count,
                               const uint8_t *rrsig_rdata, int rrsig_rdlen,
                               const uint8_t *dnskey_rdata, int dklen) {
    if (rrsig_rdlen < 18)
        return 0;
    if (rr_count < 1)
        return 0;
    /* RRSIG RDATA layout (RFC 4034 §3.1): covered(2) alg(1) labels(1) ... */
    uint8_t alg = rrsig_rdata[2];
    if (alg != 13 && alg != 15)
        return -1; /* unsupported */
    uint16_t covered = get16(rrsig_rdata, 0);
    uint8_t sig_labels = rrsig_rdata[3];
    uint32_t orig_ttl = get32(rrsig_rdata, 4);
    /* Locate the end of the signer name inside the RRSIG rdata. */
    int snoff = 18; /* type(2)+alg(1)+labels(1)+orig_ttl(4)+sig_exp(4)+sig_inc(4)+key_tag(2) */
    if (snoff >= rrsig_rdlen)
        return 0;
    const uint8_t *sn = rrsig_rdata + snoff;
    int sn_end = 0;
    while (snoff + sn_end < rrsig_rdlen) {
        uint8_t l = sn[sn_end];
        if (l == 0) {
            sn_end++;
            break;
        }
        if ((l & 0xC0) == 0xC0)
            return 0; /* signer name must not be compressed (RFC 4034 §3.1.7) */
        sn_end += l + 1;
    }
    int hdr_len = snoff + sn_end;
    /* Signature bytes follow the header */
    if (hdr_len >= rrsig_rdlen)
        return 0;
    const uint8_t *sig = rrsig_rdata + hdr_len;
    int siglen = rrsig_rdlen - hdr_len;
    /* Public key is in DNSKEY rdata: flags(2)+proto(1)+alg(1)+pubkey */
    if (dklen < 4)
        return 0;
    const uint8_t *pubkey = dnskey_rdata + 4;
    int pklen = dklen - 4;
    if (alg == 13 && (siglen != 64 || pklen != 64))
        return 0;
    if (alg == 15 && (siglen != 64 || pklen != 32))
        return 0;
    /* All records of the set have the same owner, which comes first in each. */
    char oname[256], wname[260];
    if (name_from_wire(pkt, plen, rr_offs[0], oname, sizeof(oname)) < 0)
        return 0;
    /* Wildcard expansion (RFC 4035 §5.3.2): if the owner has more labels
     * than the RRSIG labels field, the signed name was the wildcard —
     * reconstruct "*." + the rightmost <labels> labels. */
    const char *owner = oname;
    int olabels = name_label_count(oname);
    if (olabels < sig_labels)
        return 0;
    if (olabels > sig_labels) {
        const char *p = oname;
        for (int skip = olabels - (int) sig_labels; skip > 0; skip--) {
            p = strchr(p, '.');
            if (!p) { /* down to the root: "*." itself */
                p = "";
                break;
            }
            p++;
        }
        snprintf(wname, sizeof(wname), "*%s%s", *p ? "." : "", p);
        owner = wname;
    }
    uint8_t head[265]; /* owner | type | class | original TTL */
    int hl = name_to_wire(owner, head, 255);
    if (hl < 0)
        return 0;
    put16(head, hl, covered);
    put16(head, hl + 2, DNS_CLASS_IN);
    put32(head, hl + 4, orig_ttl);
    hl += 8;
    /* The canonical rdata of every record, then sorted into canonical order. */
    size_t room = (size_t) hdr_len;
    for (int i = 0; i < rr_count; i++) {
        int a = name_from_wire(pkt, plen, rr_offs[i], oname, sizeof(oname));
        if (a < 0 || a + 10 > plen || get16(pkt, a) != covered ||
            get16(pkt, a + 2) != DNS_CLASS_IN || a + 10 + (int) get16(pkt, a + 8) > plen)
            return 0;
        room += (size_t) hl + 2 + get16(pkt, a + 8) + 2 * 256; /* two names at most expand */
    }
    int ok = 0;
    canon_rd_t *rds = calloc((size_t) rr_count, sizeof(*rds));
    uint8_t *store = malloc(room), *data = malloc(room);
    if (!rds || !store || !data)
        goto out;
    size_t used = 0;
    for (int i = 0; i < rr_count; i++) {
        int a = name_from_wire(pkt, plen, rr_offs[i], oname, sizeof(oname));
        rds[i].rd = store + used;
        rds[i].len = canon_rdata(pkt, plen, a + 10, get16(pkt, a + 8), covered, store + used,
                                 (int) (room - used));
        if (rds[i].len < 0)
            goto out;
        used += (size_t) rds[i].len;
    }
    qsort(rds, (size_t) rr_count, sizeof(*rds), canon_rd_cmp);
    /* RRSIG header || canonical RRset */
    memcpy(data, rrsig_rdata, (size_t) hdr_len);
    size_t off = (size_t) hdr_len;
    for (int i = 0; i < rr_count; i++) {
        memcpy(data + off, head, (size_t) hl);
        put16(data, (int) off + hl, (uint16_t) rds[i].len);
        memcpy(data + off + hl + 2, rds[i].rd, (size_t) rds[i].len);
        off += (size_t) (hl + 2 + rds[i].len);
    }
    ok = alg == 13 ? verify_ecdsa_p256(sig, data, (int) off, pubkey)
                   : verify_ed25519(sig, data, (int) off, pubkey);
out:
    free(data);
    free(store);
    free(rds);
    return ok;
}

/* Query <name> for DNSKEY and copy the first DNSKEY rdata found into
 * dnskey_rd (capacity cap). Returns the rdata length, or 0 if none
 * found/unreachable. Shared by the positive- and negative-response
 * validators so the DNSKEY-fetch parse exists in exactly one place. */
/* DNSKEY cache: validating a response used to refetch the zone's DNSKEY
 * upstream on every miss (responses rarely carry it), doubling the upstream
 * RTT of each validated resolution. Cache the fetched rdata for its response
 * TTL (clamped). Trust is unchanged: the cached rdata goes through exactly
 * the same dnskey_is_trusted / RRSIG verification as a fresh fetch — this
 * caches bytes, not a verification verdict. */
#define DNSKEY_CACHE_SLOTS 64
#define DNSKEY_CACHE_TTL_CAP 3600
#define DNSKEY_CACHE_TTL_MIN 30
#define DNSKEY_RD_MAX 512
typedef struct {
    char name[256];
    uint8_t rd[DNSKEY_RD_MAX];
    int rdlen; /* 0 = slot unused */
    time_t expires;
} dnskey_cache_slot_t;
static dnskey_cache_slot_t g_dnskey_cache[DNSKEY_CACHE_SLOTS];
static int g_dnskey_cache_next = 0; /* round-robin replacement cursor */
static pthread_mutex_t g_dnskey_cache_mutex = PTHREAD_MUTEX_INITIALIZER;

static int dnskey_cache_get(const char *name, uint8_t *out, int cap) {
    int n = 0;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_dnskey_cache_mutex);
    for (int i = 0; i < DNSKEY_CACHE_SLOTS; i++) {
        dnskey_cache_slot_t *s = &g_dnskey_cache[i];
        if (s->rdlen > 0 && s->expires > now && s->rdlen <= cap && strcasecmp(s->name, name) == 0) {
            memcpy(out, s->rd, (size_t) s->rdlen);
            n = s->rdlen;
            break;
        }
    }
    pthread_mutex_unlock(&g_dnskey_cache_mutex);
    return n;
}

static void dnskey_cache_put(const char *name, const uint8_t *rd, int rdlen, uint32_t ttl) {
    if (rdlen <= 0 || rdlen > DNSKEY_RD_MAX || ttl == 0)
        return;
    if (ttl < DNSKEY_CACHE_TTL_MIN)
        ttl = DNSKEY_CACHE_TTL_MIN;
    if (ttl > DNSKEY_CACHE_TTL_CAP)
        ttl = DNSKEY_CACHE_TTL_CAP;
    pthread_mutex_lock(&g_dnskey_cache_mutex);
    int slot = -1;
    for (int i = 0; i < DNSKEY_CACHE_SLOTS; i++) {
        if (g_dnskey_cache[i].rdlen > 0 && strcasecmp(g_dnskey_cache[i].name, name) == 0) {
            slot = i; /* refresh in place */
            break;
        }
    }
    if (slot < 0) {
        slot = g_dnskey_cache_next;
        g_dnskey_cache_next = (g_dnskey_cache_next + 1) % DNSKEY_CACHE_SLOTS;
    }
    safe_strcpy(g_dnskey_cache[slot].name, name, sizeof(g_dnskey_cache[slot].name));
    memcpy(g_dnskey_cache[slot].rd, rd, (size_t) rdlen);
    g_dnskey_cache[slot].rdlen = rdlen;
    g_dnskey_cache[slot].expires = time(NULL) + (time_t) ttl;
    pthread_mutex_unlock(&g_dnskey_cache_mutex);
}

static int name_in_zone(const char *name, const char *zone);

/* Does this DNSKEY rdata have algorithm `alg` and key tag `tag`? */
static int dnskey_matches(const uint8_t *rd, int rdlen, uint8_t alg, uint16_t tag) {
    return rdlen >= 4 && rd[3] == alg && dnskey_keytag(rd, rdlen) == tag;
}

/* Find the DNSKEY an RRSIG names — owner `signer`, algorithm `alg`, key tag
 * `tag` (RFC 4035 §5.3.1). Looks first at DNSKEY RRs carried in the
 * response itself (any section), then fetches the signer's DNSKEY RRset
 * upstream; fetched keys are cached per (signer, alg, tag). Returns the
 * rdata length (copied to out) or 0. Previously the FIRST DNSKEY at the
 * QNAME was used for every RRSIG, so any zone with two keys or two
 * algorithms validated as BOGUS. */
static int dnssec_find_key(const uint8_t *resp, int rlen, const char *signer, uint8_t alg,
                           uint16_t tag, uint8_t *out, int cap) {
    if (resp && rlen >= 12) {
        const dns_hdr_t *h = (const dns_hdr_t *) resp;
        int off = 12;
        for (int i = 0; i < ntohs(h->qdcount) && off >= 0 && off < rlen; i++) {
            char qn[256];
            off = name_from_wire(resp, rlen, off, qn, sizeof(qn));
            if (off < 0)
                break;
            off += 4;
        }
        int total = ntohs(h->ancount) + ntohs(h->nscount) + ntohs(h->arcount);
        for (int i = 0; off >= 0 && i < total && off < rlen; i++) {
            char rn[256];
            int a = name_from_wire(resp, rlen, off, rn, sizeof(rn));
            if (a < 0 || a + 10 > rlen)
                break;
            uint16_t rt = get16(resp, a);
            uint16_t rdl = get16(resp, a + 8);
            if (a + 10 + (int) rdl > rlen)
                break;
            if (rt == DNS_TYPE_DNSKEY && strcasecmp(rn, signer) == 0 && rdl <= cap &&
                dnskey_matches(resp + a + 10, rdl, alg, tag)) {
                memcpy(out, resp + a + 10, rdl);
                return (int) rdl;
            }
            off = a + 10 + (int) rdl;
        }
    }
    char ck[300];
    snprintf(ck, sizeof(ck), "%u/%u/%s", (unsigned) alg, (unsigned) tag, signer);
    int cached = dnskey_cache_get(ck, out, cap);
    if (cached > 0 && dnskey_matches(out, cached, alg, tag))
        return cached;
    uint8_t dkresp[DNS_BUF * 2];
    long rtt = 0;
    int dkrlen = upstream_query(signer, DNS_TYPE_DNSKEY, dkresp, sizeof(dkresp), &rtt);
    if (dkrlen < 12)
        return 0;
    const dns_hdr_t *dkh = (const dns_hdr_t *) dkresp;
    int dkoff = 12;
    for (int i = 0; i < ntohs(dkh->qdcount) && dkoff < dkrlen; i++) {
        char tmp[256];
        dkoff = name_from_wire(dkresp, dkrlen, dkoff, tmp, sizeof(tmp));
        if (dkoff < 0)
            return 0;
        dkoff += 4;
    }
    for (int i = 0; i < ntohs(dkh->ancount) && dkoff < dkrlen; i++) {
        char rn[256];
        int a = name_from_wire(dkresp, dkrlen, dkoff, rn, sizeof(rn));
        if (a < 0 || a + 10 > dkrlen)
            break;
        uint16_t rt = get16(dkresp, a);
        uint32_t rttl = get32(dkresp, a + 4);
        uint16_t rdl = get16(dkresp, a + 8);
        if (a + 10 + (int) rdl > dkrlen)
            break; /* rdlength runs past the packet — fail closed */
        if (rt == DNS_TYPE_DNSKEY && strcasecmp(rn, signer) == 0 && rdl > 0 &&
            rdl <= (uint16_t) cap && dnskey_matches(dkresp + a + 10, rdl, alg, tag)) {
            memcpy(out, dkresp + a + 10, rdl);
            dnskey_cache_put(ck, out, (int) rdl, rttl);
            return (int) rdl;
        }
        dkoff = a + 10 + (int) rdl;
    }
    return 0;
}

/* Outcome of checking one RRset against all RRSIGs that cover it. */
typedef enum { RRSET_UNSIGNED = 0, RRSET_SECURE, RRSET_INSECURE, RRSET_BOGUS } rrset_verdict_t;

/* Why the last response of this thread was bogus, as an RFC 8914 code; 0 if not known. */
static __thread int t_bogus_ede;

#define SIG_SKEW 300 /* seconds that the clock of the signer and ours may differ */

/* RFC 4035 5.3.1: the time in an RRSIG, compared as RFC 1982 says. 0 if it is valid now, or the
 * RFC 8914 code of what is wrong. */
static int sig_time_bad(const uint8_t *sig_rd, uint32_t now) {
    if ((int32_t) (now - get32(sig_rd, 8)) > SIG_SKEW)
        return EDE_SIG_EXPIRED;
    if ((int32_t) (get32(sig_rd, 12) - now) > SIG_SKEW)
        return EDE_SIG_NOT_YET_VALID;
    return 0;
}

/* Verify the RRset at rr_offs[0..rr_n) against every RRSIG in `sigs` (their
 * rdata copies). SECURE if some RRSIG verifies with a trusted key and is valid
 * now; INSECURE if one verifies but the key is not trusted (or no key/alg is
 * usable); BOGUS only if every usable RRSIG failed. An RRSIG whose signer is
 * not the owner or an ancestor of it is ignored (RFC 4035 §5.3.1). If SECURE,
 * *ttl_cap is lowered to how long the set may be kept (RFC 4035 §5.3.3): its
 * original TTL, and not after the signature expires; and *by, if not NULL, says
 * whose signature it is. */
typedef struct {
    char signer[256];
    int labels; /* fewer than the owner has: made from a wildcard */
} signed_by_t;

static rrset_verdict_t dnssec_check_rrset(const uint8_t *resp, int rlen, const char *owner,
                                          const int *rr_offs, int rr_n, uint8_t sigs[][512],
                                          const int *siglens, int nsigs, uint32_t *ttl_cap,
                                          signed_by_t *by) {
    int any_valid_untrusted = 0;
    int any_failed = 0;
    uint32_t now = (uint32_t) time(NULL);
    for (int i = 0; i < nsigs; i++) {
        const uint8_t *sd = sigs[i];
        int sl = siglens[i];
        if (sl < 19)
            continue;
        char signer[256];
        if (name_from_wire(sd, sl, 18, signer, sizeof(signer)) < 0)
            continue;
        if (!name_in_zone(owner, signer))
            continue;
        uint8_t key[512];
        int kl = dnssec_find_key(resp, rlen, signer, sd[2], get16(sd, 16), key, sizeof(key));
        if (kl <= 0)
            continue;
        int r = dnssec_verify_rrset(resp, rlen, rr_offs, rr_n, sd, sl, key, kl);
        if (r == 1 && !dnskey_is_trusted(signer, key, kl)) {
            any_valid_untrusted = 1;
        } else if (r == 1) {
            int bad = sig_time_bad(sd, now);
            if (!bad) {
                int32_t left = (int32_t) (get32(sd, 8) - now);
                uint32_t keep = left > 0 ? (uint32_t) left : 0;
                keep = get32(sd, 4) < keep ? get32(sd, 4) : keep;
                *ttl_cap = keep < *ttl_cap ? keep : *ttl_cap;
                if (by) {
                    safe_strcpy(by->signer, signer, sizeof(by->signer));
                    by->labels = sd[3];
                }
                return RRSET_SECURE;
            }
            t_bogus_ede = bad;
            any_failed = 1;
        } else if (r == 0) {
            any_failed = 1;
        }
    }
    if (any_valid_untrusted)
        return RRSET_INSECURE;
    if (any_failed)
        return RRSET_BOGUS;
    return RRSET_INSECURE;
}

/* RFC 6672 2.2: does the DNAME at `owner` to `target` make `name` into `to`? -1 if `name` is
 * not below `owner`. */
static int dname_makes(const char *owner, const char *target, const char *name, const char *to) {
    size_t nl = strlen(name), ol = strlen(owner);
    if (nl <= ol || !name_in_zone(name, owner))
        return -1;
    char want[512];
    size_t keep = ol ? nl - ol : nl + 1; /* with the last dot; a name from the wire has none */
    if (!target[0])
        keep--;
    snprintf(want, sizeof(want), "%.*s%s%s", (int) keep, name,
             ol          ? ""
             : target[0] ? "."
                         : "",
             target);
    return strcasecmp(want, to) == 0;
}

/* =========================================================================
 * RFC 8198 — aggressive use of the DNSSEC-validated negative cache
 *
 * A validated NXDOMAIN/NODATA response carries an NSEC or NSEC3 record that
 * proves a whole *range* of names doesn't exist (or that one name exists but
 * lacks a whole set of types). Once that proof is SECURE, later queries that
 * land in the same range can be answered from it without going upstream —
 * see aggressive_nsec_answer(), in the cache section below.
 * ======================================================================= */

/* One validated denial-of-existence span, extracted from a SECURE negative
 * response's authority section. */
typedef struct {
    int is_nsec3;
    char zone[256]; /* SOA owner name — a candidate qname must be inside this
                       zone before this span is even considered, so a proof
                       from one forwarded domain never leaks into another. */
    /* NSEC */
    char owner[256]; /* lowercased dotted */
    char next[256];  /* lowercased dotted; wraps to the zone apex at the end
                        of the chain (canon_name_cmp(next, owner) <= 0). */
    /* NSEC3 (RFC 5155) */
    uint8_t owner_hash[20];
    uint8_t next_hash[20];
    uint8_t nsec3_alg;
    uint16_t nsec3_iters;
    uint8_t nsec3_salt[64];
    int nsec3_saltlen;
    int optout; /* RFC 5155 §7.2.1 opt-out: never use this span to prove
                   non-existence — an unsigned delegation may live in the gap. */
    /* Type bitmap at the owner (NSEC or NSEC3), raw window-encoded bytes —
     * proves NODATA for the owner name itself when a queried type's bit is
     * clear. */
    uint8_t bitmap[128];
    int bitmap_len;
    /* RFC 9824 compact denial: the record proves something about its owner
     * only — never a range. exact_only: the NSEC next name cannot be held
     * faithfully in the dotted form (a label containing \000 or '.', e.g. the
     * compact-denial successor "\000.<owner>" which name_from_wire turns into
     * "", i.e. an apparent wrap to the end of the zone). nxname: the bitmap
     * carries NXNAME, so the owner does not exist and must not be answered
     * NODATA from this span either. */
    int exact_only;
    int nxname;
} nsec_proof_t;

#define MAX_NEG_PROOFS 12 /* 3 for a name, and some for the steps of a chain */

/* RFC 4034 §4.1.2 windowed type bitmap: window(1) len(1) bits[len]. Returns
 * 1 if `type`'s bit is set, 0 if clear or the bitmap doesn't cover it. */
static int nsec_bitmap_has_type(const uint8_t *bm, int bmlen, uint16_t type) {
    int win = type / 256;
    int bit = type % 256;
    int off = 0;
    while (off + 2 <= bmlen) {
        int w = bm[off];
        int wl = bm[off + 1];
        if (off + 2 + wl > bmlen)
            break;
        if (w == win && bit / 8 < wl)
            return (bm[off + 2 + bit / 8] & (0x80 >> (bit % 8))) != 0;
        off += 2 + wl;
    }
    return 0;
}

/* Parse an NSEC or NSEC3 RR's rdata (at pkt+rdoff, length rdlen, owner name
 * already decoded) into *proof. Returns 1 on success, 0 on a malformed
 * record (fail closed — the caller must not use a partially-filled proof). */
static int nsec_parse_rdata(const uint8_t *pkt, int plen, const char *owner, uint16_t rtype,
                            int rdoff, int rdlen, nsec_proof_t *proof) {
    int rdend = rdoff + rdlen;
    if (rdend > plen || rdlen < 0)
        return 0;
    memset(proof, 0, sizeof(*proof));
    if (rtype == DNS_TYPE_NSEC) {
        char next[256];
        int after = name_from_wire(pkt, plen, rdoff, next, sizeof(next));
        if (after < 0 || after > rdend)
            return 0;
        /* Walk the uncompressed next-name labels: a 0x00 or '.' octet inside a
         * label is lost in the dotted string, so this span may not be used to
         * cover a range of names (it would cover the wrong one). */
        for (int lp = rdoff; lp < after && pkt[lp] != 0 && (pkt[lp] & 0xC0) == 0;) {
            int ll = pkt[lp];
            if (lp + 1 + ll > after)
                break;
            for (int k = 1; k <= ll; k++)
                if (pkt[lp + k] == 0 || pkt[lp + k] == '.')
                    proof->exact_only = 1;
            lp += 1 + ll;
        }
        proof->is_nsec3 = 0;
        safe_strcpy(proof->owner, owner, sizeof(proof->owner));
        safe_strcpy(proof->next, next, sizeof(proof->next));
        int bmlen = rdend - after;
        if (bmlen < 0)
            return 0;
        if (bmlen > (int) sizeof(proof->bitmap))
            bmlen = (int) sizeof(proof->bitmap);
        memcpy(proof->bitmap, pkt + after, bmlen);
        proof->bitmap_len = bmlen;
        if (nsec_bitmap_has_type(proof->bitmap, proof->bitmap_len, DNS_TYPE_NXNAME))
            proof->nxname = proof->exact_only = 1;
        return 1;
    }
    if (rtype == DNS_TYPE_NSEC3) {
        if (rdlen < 5)
            return 0;
        uint8_t alg = pkt[rdoff];
        uint8_t flags = pkt[rdoff + 1];
        uint16_t iters = get16(pkt, rdoff + 2);
        uint8_t saltlen = pkt[rdoff + 4];
        int p = rdoff + 5;
        if (saltlen > (int) sizeof(proof->nsec3_salt) || p + saltlen > rdend)
            return 0;
        uint8_t salt[64];
        memcpy(salt, pkt + p, saltlen);
        p += saltlen;
        if (p + 1 > rdend)
            return 0;
        uint8_t hashlen = pkt[p];
        p += 1;
        if (hashlen != 20 /* SHA-1 (alg 1) digest length */ || p + hashlen > rdend)
            return 0;
        if (alg != NSEC3_ALG_SHA1)
            return 0;
        proof->is_nsec3 = 1;
        proof->nsec3_alg = alg;
        proof->nsec3_iters = iters;
        proof->nsec3_saltlen = saltlen;
        memcpy(proof->nsec3_salt, salt, (size_t) saltlen);
        proof->optout = (flags & 0x01) != 0;
        memcpy(proof->next_hash, pkt + p, 20);
        p += 20;
        /* Owner hash is base32hex in the owner name's first label. */
        char label[64];
        const char *dot = strchr(owner, '.');
        size_t llen = dot ? (size_t) (dot - owner) : strlen(owner);
        if (llen == 0 || llen >= sizeof(label))
            return 0;
        memcpy(label, owner, llen);
        label[llen] = 0;
        if (base32hex_dec(label, proof->owner_hash, sizeof(proof->owner_hash)) != 20)
            return 0;
        int bmlen = rdend - p;
        if (bmlen < 0)
            return 0;
        if (bmlen > (int) sizeof(proof->bitmap))
            bmlen = (int) sizeof(proof->bitmap);
        memcpy(proof->bitmap, pkt + p, bmlen);
        proof->bitmap_len = bmlen;
        if (nsec_bitmap_has_type(proof->bitmap, proof->bitmap_len, DNS_TYPE_NXNAME))
            proof->nxname = proof->exact_only = 1;
        return 1;
    }
    return 0;
}

/* Is the proof's own name above `qname`, with a DNAME or a delegation there? Then it says
 * nothing about `qname` (RFC 6672 5.3.2, RFC 6840 4.1). */
static int nsec_proof_redirects(const nsec_proof_t *p, const char *qname) {
    if (!nsec_bitmap_has_type(p->bitmap, p->bitmap_len, DNS_TYPE_DNAME) &&
        (!nsec_bitmap_has_type(p->bitmap, p->bitmap_len, DNS_TYPE_NS) ||
         nsec_bitmap_has_type(p->bitmap, p->bitmap_len, DNS_TYPE_SOA)))
        return 0;
    for (const char *dot = strchr(qname, '.'); dot && name_in_zone(dot + 1, p->zone);
         dot = strchr(dot + 1, '.')) {
        uint8_t h[20];
        if (!p->is_nsec3) {
            if (strcasecmp(dot + 1, p->owner) == 0)
                return 1;
            continue;
        }
        nsec3_hash_raw(dot + 1, p->nsec3_salt, p->nsec3_saltlen, p->nsec3_iters, h);
        if (memcmp(h, p->owner_hash, 20) == 0)
            return 1;
    }
    return 0;
}

/* A validated NSEC or NSEC3 of one response, with the names of an NSEC as they are on the
 * wire, in lower case: as text, a \000 or a dot in a label is lost. */
typedef struct {
    const nsec_proof_t *p;
    uint8_t owner[256], next[256];
} denial_t;

/* Length of a name in a message that was read before, so it is well formed. */
static int wire_skip_name(const uint8_t *w) {
    int n = 0;
    while (w[n] && (w[n] & 0xC0) == 0)
        n += w[n] + 1;
    return n + (w[n] ? 2 : 1);
}

static int wire_len(const uint8_t *w) {
    int n = 0;
    while (w[n])
        n += w[n] + 1;
    return n + 1;
}

/* Is `w` at or below `anc`? */
static int wire_in(const uint8_t *w, const uint8_t *anc) {
    int al = wire_len(anc), l = wire_len(w);
    while (l > al) {
        l -= w[0] + 1;
        w += w[0] + 1;
    }
    return l == al && memcmp(w, anc, (size_t) al) == 0;
}

/* RFC 4034 6.1, for names in lower case. */
static int wire_cmp(const uint8_t *a, const uint8_t *b) {
    const uint8_t *la[128], *lb[128];
    int na = 0, nb = 0;
    for (; *a && na < 128; a += *a + 1)
        la[na++] = a;
    for (; *b && nb < 128; b += *b + 1)
        lb[nb++] = b;
    while (na > 0 && nb > 0) {
        const uint8_t *x = la[--na], *y = lb[--nb];
        int c = memcmp(x + 1, y + 1, *x < *y ? *x : *y);
        if (c || *x != *y)
            return c ? c : *x - *y;
    }
    return na - nb;
}

static void wire_lower(uint8_t *w, int len) {
    for (int i = 0; i < len; i++) /* a length is at most 63, and no letter */
        w[i] = (uint8_t) tolower(w[i]);
}

/* What is below the name of this record is elsewhere: a DNAME, or a delegation. */
static int nsec_redirects_below(const nsec_proof_t *p) {
    return nsec_bitmap_has_type(p->bitmap, p->bitmap_len, DNS_TYPE_DNAME) ||
           (nsec_bitmap_has_type(p->bitmap, p->bitmap_len, DNS_TYPE_NS) &&
            !nsec_bitmap_has_type(p->bitmap, p->bitmap_len, DNS_TYPE_SOA));
}

enum { DENIAL_NONE = 0, DENIAL_PROVEN, DENIAL_UNSURE };

/* The record is at the name itself: does it deny the type (RFC 4035 5.4, RFC 6840 4.1, 4.3)? */
static int denies_type(const nsec_proof_t *p, uint16_t qtype) {
    const uint8_t *bm = p->bitmap;
    int n = p->bitmap_len, soa = nsec_bitmap_has_type(bm, n, DNS_TYPE_SOA);
    if (qtype == DNS_TYPE_RRSIG || qtype == DNS_TYPE_NSEC)
        return DENIAL_UNSURE; /* they are there, but servers need not show them alone */
    if (qtype == DNS_TYPE_DS && soa)
        return DENIAL_UNSURE; /* the child does not know what the parent has */
    if (nsec_bitmap_has_type(bm, n, qtype) || nsec_bitmap_has_type(bm, n, DNS_TYPE_CNAME) ||
        (qtype != DNS_TYPE_DS && !soa && nsec_bitmap_has_type(bm, n, DNS_TYPE_NS)))
        return DENIAL_NONE;
    return DENIAL_PROVEN;
}

static int nsec_covers(const denial_t *d, const uint8_t *w) {
    int after = wire_cmp(w, d->owner) > 0, before = wire_cmp(w, d->next) < 0;
    return !d->p->nxname && wire_cmp(w, d->owner) != 0 &&
           (wire_cmp(d->owner, d->next) >= 0 ? after || before : after && before) &&
           !(wire_in(w, d->owner) && nsec_redirects_below(d->p));
}

/* RFC 4035 5.4 with NSEC. */
static int denial_by_nsec(const denial_t *d, int n, const char *name, uint16_t qtype, int nx) {
    uint8_t w[256], star[260] = {1, '*'};
    int wl = name_to_wire(name, w, sizeof(w));
    if (wl < 0)
        return DENIAL_NONE;
    wire_lower(w, wl);
    for (int i = 0; i < n; i++)
        if (!d[i].p->is_nsec3 && wire_cmp(w, d[i].owner) == 0)
            /* RFC 9824: NXNAME says itself that the name does not exist */
            return d[i].p->nxname ? DENIAL_PROVEN : nx ? DENIAL_NONE : denies_type(d[i].p, qtype);
    for (int i = 0; i < n; i++) {
        if (d[i].p->is_nsec3 || !nsec_covers(&d[i], w))
            continue;
        if (wire_in(d[i].next, w)) /* an empty non-terminal */
            return nx ? DENIAL_NONE : DENIAL_PROVEN;
        const uint8_t *ce = w; /* the closest encloser */
        while (!wire_in(d[i].owner, ce) && !wire_in(d[i].next, ce))
            ce += *ce + 1;
        memcpy(star + 2, ce, (size_t) wire_len(ce));
        for (int j = 0; j < n; j++) {
            if (d[j].p->is_nsec3)
                continue;
            if (wire_cmp(star, d[j].owner) == 0)
                return nx ? DENIAL_NONE : denies_type(d[j].p, qtype);
            if (nsec_covers(&d[j], star))
                return wire_in(d[j].next, star) != nx ? DENIAL_PROVEN : DENIAL_NONE;
        }
    }
    return DENIAL_NONE;
}

static int nsec3_gap_has(const nsec_proof_t *p, const uint8_t h[20]);

/* The NSEC3 at the hash of `name`, or else (covers) the one with the hash in its gap. */
static const nsec_proof_t *nsec3_for(const denial_t *d, int n, const char *name, int covers) {
    for (int i = 0; i < n; i++) {
        const nsec_proof_t *p = d[i].p;
        uint8_t h[20];
        if (!p->is_nsec3)
            continue;
        nsec3_hash_raw(name, p->nsec3_salt, p->nsec3_saltlen, p->nsec3_iters, h);
        if (covers ? nsec3_gap_has(p, h) : memcmp(h, p->owner_hash, 20) == 0)
            return p;
    }
    return NULL;
}

/* RFC 5155 8.4 to 8.7. */
static int denial_by_nsec3(const denial_t *d, int n, const char *name, const char *zone,
                           uint16_t qtype, int nx) {
    const nsec_proof_t *p = nsec3_for(d, n, name, 0);
    if (p)
        return p->nxname ? DENIAL_PROVEN : nx ? DENIAL_NONE : denies_type(p, qtype);
    const char *next_closer = name;
    while (strcasecmp(next_closer, zone) != 0) {
        const char *dot = strchr(next_closer, '.'), *ce = dot ? dot + 1 : "";
        p = nsec3_for(d, n, ce, 0);
        if (!p) {
            if (!*ce)
                return DENIAL_NONE;
            next_closer = ce;
            continue;
        }
        const nsec_proof_t *gap = nsec3_for(d, n, next_closer, 1);
        if (p->nxname || nsec_redirects_below(p) || !gap)
            return DENIAL_NONE;
        char star[260];
        snprintf(star, sizeof(star), "*%s%s", *ce ? "." : "", ce);
        const nsec_proof_t *w = nsec3_for(d, n, star, nx);
        int v = !w ? DENIAL_NONE : nx ? DENIAL_PROVEN : denies_type(w, qtype);
        /* Opt-out: there can be an unsigned delegation in the gap (RFC 5155 6, 8.6) */
        if (gap->optout && (v || !nx))
            return DENIAL_UNSURE;
        return v && nx && w->optout ? DENIAL_UNSURE : v;
    }
    return DENIAL_NONE;
}

/* The name that a negative response is about: `qname`, or the end of the chain in the answer. */
static void denied_name(const uint8_t *resp, int rlen, const char *qname, char out[256]) {
    safe_strcpy(out, qname, 256);
    if (rlen < 12)
        return;
    int ancount = get16(resp, 6), an_off = 12;
    for (int i = 0; i < get16(resp, 4); i++) {
        char tmp[256];
        an_off = name_from_wire(resp, rlen, an_off, tmp, sizeof(tmp));
        if (an_off < 0)
            return;
        an_off += 4;
    }
    size_t l = strlen(out);
    if (l > 0 && out[l - 1] == '.')
        out[l - 1] = 0;
    for (int hop = 0, moved = 1; moved && hop < 32; hop++) {
        moved = 0;
        for (int i = 0, off = an_off; i < ancount && !moved; i++) {
            char owner[256], to[256];
            int a = name_from_wire(resp, rlen, off, owner, sizeof(owner));
            if (a < 0 || a + 10 > rlen)
                return;
            if (get16(resp, a) == DNS_TYPE_CNAME && strcasecmp(owner, out) == 0 &&
                name_from_wire(resp, rlen, a + 10, to, sizeof(to)) > 0) {
                safe_strcpy(out, to, 256);
                moved = 1;
            }
            off = a + 10 + (int) get16(resp, a + 8);
        }
    }
}

#define MAX_RRSETS 64 /* different RRsets in one section */
#define MAX_RRSET_SIGS 8

/* One RRset of a message section, with its signatures. */
typedef struct {
    char name[256];
    uint16_t type;
    int n;     /* records */
    int first; /* offset of the owner of the first record */
    int rdoff; /* and of its rdata */
    uint16_t rdlen;
    int nsigs;
    uint8_t sigs[MAX_RRSET_SIGS][512];
    int siglens[MAX_RRSET_SIGS];
} rrset_t;

typedef struct {
    int n;
    int too_many; /* of them for us: some are missing here */
    int *offs;    /* of all records, those of sets[0] first */
    rrset_t sets[MAX_RRSETS];
} section_t;

static rrset_t *section_set(section_t *s, const char *name, uint16_t type) {
    for (int i = 0; i < s->n; i++)
        if (s->sets[i].type == type && strcmp(s->sets[i].name, name) == 0)
            return &s->sets[i];
    if (s->n == MAX_RRSETS) {
        s->too_many = 1;
        return NULL;
    }
    rrset_t *g = &s->sets[s->n++];
    memset(g, 0, offsetof(rrset_t, sigs));
    safe_strcpy(g->name, name, sizeof(g->name));
    g->type = type;
    return g;
}

static void section_free(section_t *s) {
    if (s)
        free(s->offs);
    free(s);
}

/* The RRsets of the answer (1) or authority (2) section, in order. A set without records has
 * only signatures. NULL if the message is malformed. Free it with section_free. */
static section_t *section_read(const uint8_t *resp, int rlen, int which) {
    if (rlen < 12)
        return NULL;
    const dns_hdr_t *h = (const dns_hdr_t *) resp;
    int off = 12;
    char name[256];
    for (int i = 0; i < ntohs(h->qdcount); i++) {
        off = name_from_wire(resp, rlen, off, name, sizeof(name));
        if (off < 0 || off + 4 > rlen)
            return NULL;
        off += 4;
    }
    int skip = which == 2 ? ntohs(h->ancount) : 0;
    int count = which == 2 ? ntohs(h->nscount) : ntohs(h->ancount);
    section_t *s = malloc(sizeof(*s));
    int *set_of = calloc((size_t) count + 1, sizeof(int)); /* set + 1, or 0 */
    int *at = calloc((size_t) count + 1, sizeof(int));
    int ok = s && set_of && at;
    if (s) {
        s->n = s->too_many = 0;
        s->offs = ok ? calloc((size_t) count + 1, sizeof(int)) : NULL;
        ok = s->offs != NULL;
    }
    for (int i = 0; ok && i < skip + count; i++) {
        int a = name_from_wire(resp, rlen, off, name, sizeof(name));
        if (a < 0 || a + 10 > rlen || a + 10 + (int) get16(resp, a + 8) > rlen) {
            ok = 0;
            break;
        }
        uint16_t type = get16(resp, a), rdlen = get16(resp, a + 8);
        int rd = a + 10, start = off;
        off = rd + rdlen;
        if (i < skip || get16(resp, a + 2) != DNS_CLASS_IN || type == DNS_TYPE_OPT)
            continue;
        if (type == DNS_TYPE_RRSIG) {
            rrset_t *g = rdlen >= 18 ? section_set(s, name, get16(resp, rd)) : NULL;
            if (g && rdlen <= 512 && g->nsigs < MAX_RRSET_SIGS) {
                memcpy(g->sigs[g->nsigs], resp + rd, rdlen);
                g->siglens[g->nsigs++] = rdlen;
            }
            continue;
        }
        rrset_t *g = section_set(s, name, type);
        if (!g)
            continue;
        if (g->n++ == 0) {
            g->first = start;
            g->rdoff = rd;
            g->rdlen = rdlen;
        }
        set_of[i - skip] = (int) (g - s->sets) + 1;
        at[i - skip] = start;
    }
    for (int g = 0, k = 0; ok && g < s->n; g++)
        for (int i = 0; i < count; i++)
            if (set_of[i] == g + 1)
                s->offs[k++] = at[i];
    free(set_of);
    free(at);
    if (ok)
        return s;
    section_free(s);
    return NULL;
}

/* The validated NSEC and NSEC3 records of the authority section. */
typedef struct {
    int n;
    int soa_secure, bogus;
    int has_zone;
    char zone[256];
    nsec_proof_t proofs[MAX_NEG_PROOFS];
    denial_t d[MAX_NEG_PROOFS];
} denials_t;

/* Each record has to be signed by `zone`, or if that is NULL, by the zone of the SOA there: a
 * parent or a child knows nothing of the names. */
static void denials_read(const uint8_t *resp, int rlen, const char *zone, denials_t *out,
                         uint32_t *ttl_cap) {
    out->n = out->soa_secure = out->bogus = 0;
    out->has_zone = zone != NULL;
    safe_strcpy(out->zone, zone ? zone : "", sizeof(out->zone));
    section_t *s = section_read(resp, rlen, 2);
    if (!s)
        return;
    for (int i = 0; i < s->n && !out->has_zone; i++)
        if (s->sets[i].type == DNS_TYPE_SOA && s->sets[i].n > 0) {
            safe_strcpy(out->zone, s->sets[i].name, sizeof(out->zone));
            out->has_zone = 1;
        }
    const int *offs = s->offs;
    for (int i = 0; out->has_zone && i < s->n; offs += s->sets[i].n, i++) {
        rrset_t *g = &s->sets[i];
        if (g->n == 0 || g->nsigs == 0 ||
            (g->type != DNS_TYPE_SOA && g->type != DNS_TYPE_NSEC && g->type != DNS_TYPE_NSEC3))
            continue;
        int keep = 0;
        for (int j = 0; j < g->nsigs; j++) {
            char signer[256];
            if (name_from_wire(g->sigs[j], g->siglens[j], 18, signer, sizeof(signer)) < 0 ||
                strcasecmp(signer, out->zone) != 0)
                continue;
            if (keep != j)
                memcpy(g->sigs[keep], g->sigs[j], (size_t) g->siglens[j]);
            g->siglens[keep++] = g->siglens[j];
        }
        if (keep == 0)
            continue;
        rrset_verdict_t v = dnssec_check_rrset(resp, rlen, g->name, offs, g->n, g->sigs, g->siglens,
                                               keep, ttl_cap, NULL);
        out->bogus |= v == RRSET_BOGUS;
        if (v != RRSET_SECURE)
            continue;
        if (g->type == DNS_TYPE_SOA) {
            out->soa_secure = 1;
            continue;
        }
        if (out->n >= MAX_NEG_PROOFS)
            continue;
        nsec_proof_t *pr = &out->proofs[out->n];
        denial_t *d = &out->d[out->n];
        const char *dot = strchr(g->name, '.');
        int end, ok = nsec_parse_rdata(resp, rlen, g->name, g->type, g->rdoff, g->rdlen, pr);
        d->p = pr;
        if (ok && g->type == DNS_TYPE_NSEC3)
            ok = strcasecmp(dot ? dot + 1 : "", out->zone) == 0;
        else if (ok)
            ok = plain_name(resp, rlen, g->first, d->owner, 256, &end) > 0 &&
                 plain_name(resp, rlen, g->rdoff, d->next, 256, &end) > 0;
        if (ok && g->type == DNS_TYPE_NSEC) {
            wire_lower(d->owner, wire_len(d->owner));
            wire_lower(d->next, wire_len(d->next));
        }
        if (ok) {
            safe_strcpy(pr->zone, out->zone, sizeof(pr->zone));
            out->n++;
        }
    }
    section_free(s);
}

/* RFC 4035 5.3.4, RFC 5155 8.8: a record made from the wildcard with `labels` labels below the
 * "*". It counts for `name` only if no name is closer than the wildcard. */
static int denial_of_closer(const denials_t *ds, const char *name, int labels) {
    const char *next_closer = name;
    for (int skip = name_label_count(name) - labels - 1; skip > 0; skip--) {
        next_closer = strchr(next_closer, '.');
        if (!next_closer)
            return DENIAL_NONE;
        next_closer++;
    }
    const char *dot = strchr(next_closer, '.');
    uint8_t w[256], ce[256];
    int wl = name_to_wire(next_closer, w, sizeof(w));
    if (wl < 0 || name_to_wire(dot ? dot + 1 : "", ce, sizeof(ce)) < 0)
        return DENIAL_NONE;
    wire_lower(w, wl);
    /* The gap has to hold the next closer name, and no name below it. */
    for (int i = 0; i < ds->n; i++)
        if (!ds->d[i].p->is_nsec3 && nsec_covers(&ds->d[i], w) && !wire_in(ds->d[i].next, w))
            return DENIAL_PROVEN;
    const nsec_proof_t *p = nsec3_for(ds->d, ds->n, next_closer, 1);
    return !p ? DENIAL_NONE : p->optout ? DENIAL_UNSURE : DENIAL_PROVEN;
}

static int must_be_signed(const char *name, uint16_t type);

/*
 * dnssec_validate_response — validate the RRsets in the answer section.
 *
 * Fetches DNSKEY records if not present in the response.
 * Returns DNSSEC_SECURE, DNSSEC_INSECURE, or DNSSEC_BOGUS, and lowers *ttl_cap to how long
 * the answer may be kept. What is not secure is BOGUS in a zone that has to be signed.
 */
static dnssec_status_t dnssec_validate_response(const uint8_t *resp, int rlen, uint32_t *ttl_cap) {
    section_t *s = section_read(resp, rlen, 1);
    if (!s || s->n == 0 || s->too_many) {
        /* too much to judge: never call it SECURE, nor let it pass where a zone must be signed */
        int bad = (!s || s->too_many) && g_zone_anchor_count > 0;
        section_free(s);
        return bad ? DNSSEC_BOGUS : DNSSEC_INSECURE;
    }
    int saw_sig = 0, all_secure = 1, bogus = 0;
    int wrong_cname = 0; /* not what the DNAME above it gives */
    denials_t *ds = NULL;
    const int *offs = s->offs;
    /* Judge every RRset in the answer (RFC 4035 §5). */
    for (int i = 0; i < s->n && !bogus; offs += s->sets[i].n, i++) {
        rrset_t *g = &s->sets[i];
        if (g->n == 0) {
            bogus = 1; /* an RRSIG that covers nothing present is malformed — fail closed */
            break;
        }
        if (g->nsigs == 0 && g->type == DNS_TYPE_CNAME && g->n == 1) {
            /* RFC 6672 5.3.1: the CNAME that a server makes from a DNAME is never signed. It
             * is as good as the DNAME, which is judged by itself, if it is what that gives. */
            char to[256], target[256];
            int made = -1;
            for (int j = 0; j < s->n && made < 1; j++)
                if (s->sets[j].type == DNS_TYPE_DNAME && s->sets[j].n > 0 &&
                    name_from_wire(resp, rlen, s->sets[j].rdoff, target, sizeof(target)) > 0 &&
                    name_from_wire(resp, rlen, g->rdoff, to, sizeof(to)) > 0) {
                    int m = dname_makes(s->sets[j].name, target, g->name, to);
                    made = m > made ? m : made;
                }
            if (made == 1)
                continue;
            wrong_cname |= made == 0;
        }
        if (g->nsigs == 0) {
            /* An unsigned RRset can never be SECURE — except a DNSKEY RRset
             * carried alongside the answer as key material (its own RRSIG,
             * when present, is judged like any other RRset). */
            if (g->type != DNS_TYPE_DNSKEY)
                all_secure = 0;
            bogus = must_be_signed(g->name, g->type);
            continue;
        }
        saw_sig = 1;
        signed_by_t by;
        rrset_verdict_t v = dnssec_check_rrset(resp, rlen, g->name, offs, g->n, g->sigs, g->siglens,
                                               g->nsigs, ttl_cap, &by);
        if (v == RRSET_SECURE && by.labels < name_label_count(g->name)) {
            if (!ds)
                ds = malloc(sizeof(*ds));
            int closer = DENIAL_NONE;
            if (ds) {
                denials_read(resp, rlen, by.signer, ds, ttl_cap);
                closer = denial_of_closer(ds, g->name, by.labels);
            }
            if (closer == DENIAL_NONE) {
                t_bogus_ede = EDE_NSEC_MISSING;
                bogus = 1;
            }
            all_secure &= closer == DENIAL_PROVEN;
        } else if (v != RRSET_SECURE) {
            all_secure = 0;
            bogus = v == RRSET_BOGUS || must_be_signed(g->name, g->type);
        }
    }
    free(ds);
    section_free(s);
    if (bogus)
        return DNSSEC_BOGUS;
    if (!saw_sig)
        return DNSSEC_INSECURE; /* no signature — zone not signed */
    if (wrong_cname)
        return DNSSEC_BOGUS;
    return all_secure ? DNSSEC_SECURE : DNSSEC_INSECURE;
}

/*
 * dnssec_validate_negative — validate the denial-of-existence proof in a
 * NXDOMAIN/NODATA response's authority section (RFC 4035 §3.1.3, §5.4): the
 * SOA RRset and every NSEC/NSEC3 RRset present must each carry a signature
 * that verifies against a trusted key. On SECURE, every validated NSEC/NSEC3
 * span found is written to proofs[] (a real NXDOMAIN response can carry up to
 * three: closest-encloser, next-closer/covering, and wildcard denial — RFC
 * 5155 §7.2 — and aggressive lookup needs to try each independently, since
 * classifying which one is "the" covering span up front isn't reliable).
 * Signatures alone are not enough, as anyone can replay another denial of the
 * zone: together the proofs have to deny what was asked, or it is BOGUS.
 * INSECURE is allowed in a zone that has to be signed only if the proofs are
 * good and say so themselves (opt-out).
 */
static dnssec_status_t dnssec_validate_negative(const uint8_t *resp, int rlen, const char *qname,
                                                uint16_t qtype, nsec_proof_t *proofs,
                                                int max_proofs, int *proof_count,
                                                uint32_t *ttl_cap) {
    *proof_count = 0;
    char name[256];
    denied_name(resp, rlen, qname, name);
    denials_t *ds = rlen >= 12 ? malloc(sizeof(*ds)) : NULL;
    if (!ds)
        return DNSSEC_BOGUS;
    denials_read(resp, rlen, NULL, ds, ttl_cap);
    dnssec_status_t st;
    if (ds->bogus) {
        st = DNSSEC_BOGUS;
    } else if (!ds->soa_secure || ds->n == 0) {
        st = must_be_signed(name, qtype) ? DNSSEC_BOGUS : DNSSEC_INSECURE;
    } else {
        int nx = (get16(resp, 2) & DNS_RCODE_MASK) == 3, v = DENIAL_NONE;
        if (name_in_zone(name, ds->zone)) {
            v = denial_by_nsec(ds->d, ds->n, name, qtype, nx);
            if (v == DENIAL_NONE)
                v = denial_by_nsec3(ds->d, ds->n, name, ds->zone, qtype, nx);
        }
        if (v == DENIAL_NONE)
            t_bogus_ede = EDE_NSEC_MISSING;
        st = v == DENIAL_PROVEN ? DNSSEC_SECURE : v ? DNSSEC_INSECURE : DNSSEC_BOGUS;
        *proof_count = ds->n < max_proofs ? ds->n : max_proofs;
        memcpy(proofs, ds->proofs, (size_t) *proof_count * sizeof(*proofs));
    }
    free(ds);
    return st;
}

/* =========================================================================
 * Zones that have to be signed (RFC 4035 §5.2)
 *
 * An anchor "<zone>=<hash>" says that the zone is signed. So an answer from it
 * without a good signature is BOGUS, unless the zone itself proves, with a
 * signed denial of the DS, that the name is in an unsigned child zone. Where
 * there is a DS, the child has to be signed too, by keys that fit it.
 *
 * Names below an anchor are asked for a DS from the top down, one label at a
 * time, and only when an answer is not secure already. What was found is kept
 * for the TTL.
 * ======================================================================= */
typedef enum {
    ZS_UNKNOWN = 0, /* no anchor says anything */
    ZS_SIGNED,
    ZS_UNSIGNED,
    ZS_BOGUS,   /* cannot be told: no answer, or a false one */
    ZS_NO_ZONE, /* no zone starts at this name; only in the steps below */
    ZS_NO_NAME, /* and there is nothing below it either */
} zone_state_t;

#define ZONE_KEYS_MAX 16
#define ZONE_KEEP_MAX 3600
#define ZONE_KEEP_FAILED 5 /* seconds without keys, before asking again */
#define ZONE_SLOTS 256

typedef struct {
    char name[256];
    zone_state_t state;
    int nkeys;
    uint8_t keys[ZONE_KEYS_MAX][32]; /* SHA-256 of each good DNSKEY */
    time_t expires;
} zone_info_t;

static zone_info_t g_zones[ZONE_SLOTS];
static int g_zones_next;
static pthread_mutex_t g_zones_mutex = PTHREAD_MUTEX_INITIALIZER;
/* The zone that this thread asks for a DS now: only its keys count, and nothing else is looked
 * up, or the steps would go in circles. */
static __thread const zone_info_t *t_parent;

static int zone_info_get(const char *name, zone_info_t *out) {
    int hit = 0;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < ZONE_SLOTS && !hit; i++)
        if (g_zones[i].expires > now && strcasecmp(g_zones[i].name, name) == 0) {
            *out = g_zones[i];
            hit = 1;
        }
    pthread_mutex_unlock(&g_zones_mutex);
    return hit;
}

static void zone_info_put(zone_info_t *z, uint32_t ttl) {
    z->expires = time(NULL) + (time_t) (ttl < ZONE_KEEP_MAX ? ttl : ZONE_KEEP_MAX);
    pthread_mutex_lock(&g_zones_mutex);
    int slot = -1;
    for (int i = 0; i < ZONE_SLOTS && slot < 0; i++)
        if (strcasecmp(g_zones[i].name, z->name) == 0 && g_zones[i].expires)
            slot = i;
    if (slot < 0) {
        slot = g_zones_next;
        g_zones_next = (g_zones_next + 1) % ZONE_SLOTS;
    }
    g_zones[slot] = *z;
    pthread_mutex_unlock(&g_zones_mutex);
}

/* =========================================================================
 * Anchors that follow the KSKs of their zone (RFC 5011)
 *
 * With DNSSEC_ANCHOR_FILE set, each anchor that names its zone is the first of
 * a set. A new KSK that the zone publishes, signed by one that is trusted, is
 * trusted too after it has been there for 30 days without a break. A KSK that
 * is published with the REVOKE bit, signed by itself, is never trusted again.
 * The file holds what was learned; what is configured is not in it.
 * ======================================================================= */
#define LEARN_HOLD (30 * 86400) /* RFC 5011 2.4.1 */
#define LEARN_MAX 256
#define LEARN_MAX_ZONE 16 /* of them per zone, or one zone could fill the table */

typedef enum { LK_PENDING = 0, LK_VALID, LK_REVOKED } learned_state_t;
static const char *const k_learned_state[] = {"pending", "valid", "revoked"};

typedef struct {
    char zone[256];
    uint8_t hash[32]; /* SHA-256 of the DNSKEY rdata, without the REVOKE bit */
    learned_state_t state;
    time_t since; /* when it was first seen, or came into this state */
} learned_key_t;

static char g_anchor_file[512];
static learned_key_t g_learned[LEARN_MAX];
static int g_nlearned;
static int g_learn; /* the daemon, with a file that can be used: learn, and write it */
static pthread_mutex_t g_learn_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Under g_learn_mutex. */
static learned_key_t *learned_find(const char *zone, const uint8_t hash[32]) {
    for (int i = 0; i < g_nlearned; i++)
        if (memcmp(g_learned[i].hash, hash, 32) == 0 && strcasecmp(g_learned[i].zone, zone) == 0)
            return &g_learned[i];
    return NULL;
}

static int anchored(const char *zone, const uint8_t hash[32]) {
    pthread_mutex_lock(&g_learn_mutex);
    const learned_key_t *k = learned_find(zone, hash);
    int learned = k ? (int) k->state : -1;
    pthread_mutex_unlock(&g_learn_mutex);
    if (learned == LK_VALID || learned == LK_REVOKED)
        return learned == LK_VALID;
    for (int i = 0; i < g_trust_anchor_count; i++)
        if (memcmp(hash, g_trust_anchors[i].hash, 32) == 0 &&
            (!g_trust_anchors[i].has_zone || strcasecmp(g_trust_anchors[i].zone, zone) == 0))
            return 1;
    return 0;
}

static int zone_has_anchor(const char *zone) {
    for (int i = 0; i < g_trust_anchor_count; i++)
        if (g_trust_anchors[i].has_zone && strcasecmp(g_trust_anchors[i].zone, zone) == 0)
            return 1;
    return 0;
}

static void anchor_log(const char *zone, const uint8_t hash[32], const char *what) {
    char hex[65];
    for (int i = 0; i < 32; i++)
        snprintf(hex + 2 * i, 3, "%02x", hash[i]);
    fprintf(stderr, "[dnssec] %s: %s=%s\n", what, *zone ? zone : ".", hex);
}

/* Read DNSSEC_ANCHOR_FILE. 0, or -1 if it is there and cannot be used. */
static int learned_load(void) {
    errno = 0;
    FILE *f = fopen(g_anchor_file, "re");
    if (!f)
        return errno == ENOENT ? 0 : -1;
    char line[512];
    int n = 0, ok = 1;
    while (ok && fgets(line, sizeof(line), f)) {
        char zone[256], hex[65], state[16];
        long long since = 0;
        int end = 0, st = 0;
        if (line[0] == '#' || line[0] == '\n')
            continue;
        ok = sscanf(line, "%255s %64[0-9a-f] %15s %lld %n", zone, hex, state, &since, &end) == 4 &&
             strlen(hex) == 64 && !line[end] && since > 0 && n < LEARN_MAX;
        while (ok && st < 3 && strcmp(state, k_learned_state[st]) != 0)
            st++;
        ok = ok && st < 3;
        if (!ok)
            break;
        learned_key_t *k = &g_learned[n];
        safe_strcpy(k->zone, strcmp(zone, ".") == 0 ? "" : zone, sizeof(k->zone));
        if (!zone_has_anchor(k->zone))
            continue; /* not configured any more */
        hex_dec(hex, k->hash, 32);
        k->state = (learned_state_t) st;
        k->since = (time_t) since;
        n++;
    }
    errno = ferror(f) ? EIO : 0;
    ok = ok && !errno;
    fclose(f);
    g_nlearned = ok ? n : 0;
    return ok ? 0 : -1;
}

/* Under g_learn_mutex. All of the file or nothing: a new one is put in its place. */
static int learned_save(void) {
    char tmp[sizeof(g_anchor_file) + 8];
    snprintf(tmp, sizeof(tmp), "%s.new", g_anchor_file);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    FILE *f = fd >= 0 ? fdopen(fd, "w") : NULL;
    if (!f) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    fputs("# KSKs that resolverd has learned (RFC 5011). Change it only while resolverd is\n"
          "# stopped. zone, SHA-256 of the DNSKEY, state, since (Unix time)\n",
          f);
    for (int i = 0; i < g_nlearned; i++) {
        const learned_key_t *k = &g_learned[i];
        fprintf(f, "%s ", *k->zone ? k->zone : ".");
        for (int j = 0; j < 32; j++)
            fprintf(f, "%02x", k->hash[j]);
        fprintf(f, " %s %lld\n", k_learned_state[k->state], (long long) k->since);
    }
    int ok = fflush(f) == 0 && !ferror(f) && fsync(fd) == 0;
    ok = fclose(f) == 0 && ok;
    return ok && rename(tmp, g_anchor_file) == 0 ? 0 : -1;
}

typedef struct {
    uint8_t hash[32]; /* without the REVOKE bit */
    int revoked;      /* has it, and has signed the set itself */
    int good;         /* a KSK that can be learned */
} seen_ksk_t;

/* One DNSKEY set of `zone` with a good signature (RFC 5011 4). `set_ok`: by a trusted key. If
 * not, only revocations count, which the key signs itself. */
static void learn_from(const char *zone, const seen_ksk_t *seen, int nseen, int set_ok,
                       uint32_t ttl, time_t now) {
    int changed = 0, in_zone = 0;
    /* whether a key was trusted is asked before the lock is taken */
    int trusted[ZONE_KEYS_MAX] = {0};
    nseen = nseen < ZONE_KEYS_MAX ? nseen : ZONE_KEYS_MAX;
    for (int i = 0; i < nseen; i++)
        trusted[i] = anchored(zone, seen[i].hash);
    pthread_mutex_lock(&g_learn_mutex);
    for (int i = 0; i < g_nlearned; i++)
        in_zone += strcasecmp(g_learned[i].zone, zone) == 0;
    /* a key that waits has to be there all the time */
    for (int i = 0; set_ok && i < g_nlearned; i++) {
        learned_key_t *k = &g_learned[i];
        int there = 0;
        if (k->state != LK_PENDING || strcasecmp(k->zone, zone) != 0)
            continue;
        for (int j = 0; j < nseen && !there; j++)
            there = seen[j].good && memcmp(seen[j].hash, k->hash, 32) == 0;
        if (there)
            continue;
        anchor_log(zone, k->hash, "a new KSK is gone again, before it was trusted");
        *k = g_learned[--g_nlearned];
        in_zone--;
        i--;
        changed = 1;
    }
    for (int i = 0; i < nseen; i++) {
        learned_key_t *k = learned_find(zone, seen[i].hash);
        int revoke = seen[i].revoked && (trusted[i] || k) && !(k && k->state == LK_REVOKED);
        if (!revoke && (!set_ok || !seen[i].good || trusted[i] || (k && k->state != LK_PENDING)))
            continue;
        if (!k) {
            if (g_nlearned >= LEARN_MAX || (!revoke && in_zone >= LEARN_MAX_ZONE))
                continue;
            k = &g_learned[g_nlearned++];
            memset(k, 0, sizeof(*k));
            safe_strcpy(k->zone, zone, sizeof(k->zone));
            memcpy(k->hash, seen[i].hash, 32);
            k->state = LK_PENDING;
            k->since = now;
            in_zone++;
            changed = 1;
            if (!revoke)
                anchor_log(zone, k->hash, "a new KSK, trusted in 30 days if it stays");
        }
        if (revoke) {
            k->state = LK_REVOKED;
            k->since = now;
            changed = 1;
            anchor_log(zone, k->hash, "a KSK is REVOKED by its owner, and not trusted any more");
        } else if (now - k->since >= (time_t) (ttl > LEARN_HOLD ? ttl : LEARN_HOLD)) {
            k->state = LK_VALID;
            k->since = now;
            changed = 1;
            anchor_log(zone, k->hash, "the new KSK is trusted now. Add it to DNSSEC_TRUST_ANCHORS");
        }
    }
    if (changed && learned_save() < 0)
        fprintf(stderr, "[dnssec] cannot write %s: %s\n", g_anchor_file, strerror(errno));
    pthread_mutex_unlock(&g_learn_mutex);
}

/* Does the DS fit the key (RFC 4034 5.1.4)? */
static int ds_fits(const uint8_t *ds, int dslen, const char *zone, const uint8_t *key, int kl) {
    const EVP_MD *md = dslen == 36 && ds[3] == 2   ? EVP_sha256()
                       : dslen == 52 && ds[3] == 4 ? EVP_sha384()
                                                   : NULL;
    uint8_t buf[256 + 512], digest[EVP_MAX_MD_SIZE];
    int n = name_to_wire(zone, buf, 256);
    if (!md || n < 0 || kl > 512 || get16(ds, 0) != dnskey_keytag(key, kl) || ds[2] != key[3])
        return 0;
    wire_lower(buf, n);
    memcpy(buf + n, key, (size_t) kl);
    return EVP_Digest(buf, (size_t) (n + kl), digest, NULL, md, NULL) == 1 &&
           memcmp(digest, ds + 4, (size_t) dslen - 4) == 0;
}

static int alg_known(int alg) {
    return alg == 13 || alg == 15;
}

/* Is signature j over the DNSKEY set `g` of `zone` made by `key`? 0 if it is and is valid now, the
 * RFC 8914 code if only its time is wrong, -1 if not. */
static int sig_of_keys(const char *zone, const uint8_t *resp, int rlen, const int *offs,
                       const rrset_t *g, int j, const uint8_t *key, int kl, uint32_t now) {
    const uint8_t *sig = g->sigs[j];
    char signer[256];
    if (sig[2] != key[3] || get16(sig, 16) != dnskey_keytag(key, kl) ||
        name_from_wire(sig, g->siglens[j], 18, signer, sizeof(signer)) < 0 ||
        strcasecmp(signer, zone) != 0 ||
        dnssec_verify_rrset(resp, rlen, offs, g->n, sig, g->siglens[j], key, kl) != 1)
        return -1;
    return sig_time_bad(sig, now);
}

/* Fetch the DNSKEYs of z->name. They are good if one that an anchor or a DS (in `dsresp`, the
 * records at ds_offs) vouches for has signed them all. Sets z->state and z->keys. */
static void zone_fetch_keys(zone_info_t *z, const uint8_t *dsresp, const rrset_t *dss,
                            const int *ds_offs, uint32_t *ttl_cap) {
    z->nkeys = 0;
    z->state = ZS_BOGUS;
    uint8_t resp[DNS_BUF * 2];
    long rtt;
    int rlen = upstream_query(z->name, DNS_TYPE_DNSKEY, resp, sizeof(resp), &rtt);
    section_t *s = rlen >= 12 ? section_read(resp, rlen, 1) : NULL;
    const rrset_t *g = NULL;
    const int *offs = s ? s->offs : NULL;
    for (int i = 0; s && i < s->n && !g; i++) {
        if (s->sets[i].type == DNS_TYPE_DNSKEY && strcasecmp(s->sets[i].name, z->name) == 0)
            g = &s->sets[i];
        else
            offs += s->sets[i].n;
    }
    int good = 0, only_unknown = 0;
    uint32_t now = (uint32_t) time(NULL);
    seen_ksk_t seen[ZONE_KEYS_MAX];
    int nseen = 0, learn = !dss && g_learn;
    uint32_t good_ttl = 0;
    for (int i = 0; learn && g && i < g->n && nseen < ZONE_KEYS_MAX; i++) {
        char nm[256];
        int a = name_from_wire(resp, rlen, offs[i], nm, sizeof(nm));
        uint8_t key[512];
        int kl = get16(resp, a + 8);
        if (kl < 5 || kl > (int) sizeof(key) || !(resp[a + 10] & 1) || !(resp[a + 11] & 1))
            continue; /* not a KSK */
        memcpy(key, resp + a + 10, (size_t) kl);
        seen_ksk_t *k = &seen[nseen++];
        k->good = !(key[1] & 0x80) && alg_known(key[3]);
        k->revoked = 0;
        for (int j = 0; (key[1] & 0x80) && j < g->nsigs && !k->revoked; j++)
            k->revoked = sig_of_keys(z->name, resp, rlen, offs, g, j, key, kl, now) == 0;
        key[1] &= 0x7F;
        sha256_buf(key, kl, k->hash);
    }
    if (nseen > 0) /* first of all, so that a revoked key does not vouch for this set */
        learn_from(z->name, seen, nseen, 0, 0, (time_t) now);
    for (int i = 0; g && i < g->n; i++) {
        char nm[256];
        int a = name_from_wire(resp, rlen, offs[i], nm, sizeof(nm));
        const uint8_t *key = resp + a + 10;
        int kl = get16(resp, a + 8);
        if (kl < 5 || !(key[0] & 1) || (key[1] & 0x80)) /* a zone key, and not revoked */
            continue;
        uint8_t hash[32];
        sha256_buf(key, kl, hash);
        int vouched = !dss && anchored(z->name, hash);
        for (int j = 0; dss && j < dss->n && !vouched; j++) {
            int d = ds_offs[j] + wire_skip_name(dsresp + ds_offs[j]);
            vouched = ds_fits(dsresp + d + 10, get16(dsresp, d + 8), z->name, key, kl);
        }
        if (vouched && !alg_known(key[3]))
            only_unknown = 1;
        for (int j = 0; vouched && j < g->nsigs && !good; j++) {
            const uint8_t *sig = g->sigs[j];
            int bad = sig_of_keys(z->name, resp, rlen, offs, g, j, key, kl, now);
            if (bad > 0)
                t_bogus_ede = bad;
            if (bad)
                continue;
            int32_t left = (int32_t) (get32(sig, 8) - now);
            uint32_t keep = left > 0 ? (uint32_t) left : 0;
            keep = get32(sig, 4) < keep ? get32(sig, 4) : keep;
            *ttl_cap = keep < *ttl_cap ? keep : *ttl_cap;
            good_ttl = get32(sig, 4);
            good = 1;
        }
    }
    if (good && learn)
        learn_from(z->name, seen, nseen, 1, good_ttl, (time_t) now);
    for (int i = 0; good && i < g->n && z->nkeys < ZONE_KEYS_MAX; i++) {
        char nm[256];
        int a = name_from_wire(resp, rlen, offs[i], nm, sizeof(nm));
        int kl = get16(resp, a + 8);
        if (kl >= 5 && (resp[a + 10] & 1) && !(resp[a + 11] & 0x80))
            sha256_buf(resp + a + 10, kl, z->keys[z->nkeys++]);
    }
    if (good)
        z->state = ZS_SIGNED;
    else if (only_unknown && !dss)
        z->state = ZS_UNSIGNED; /* an anchor of an algorithm that we do not have (4035 5.2) */
    section_free(s);
}

/* Ask `parent` whether a zone starts at `name`. */
static void zone_step(const zone_info_t *parent, const char *name, zone_info_t *z) {
    if (zone_info_get(name, z))
        return;
    memset(z, 0, sizeof(*z));
    safe_strcpy(z->name, name, sizeof(z->name));
    z->state = ZS_BOGUS;
    uint8_t resp[DNS_BUF * 2];
    long rtt;
    int rlen = upstream_query(name, DNS_TYPE_DS, resp, sizeof(resp), &rtt);
    int rcode = rlen >= 12 ? get16(resp, 2) & DNS_RCODE_MASK : 2;
    if (rcode != 0 && rcode != 3)
        return;
    uint32_t cap = UINT32_MAX;
    t_parent = parent;
    if (get16(resp, 6) > 0) { /* a DS, or a CNAME: then no zone starts here */
        section_t *s = NULL;
        if (dnssec_validate_response(resp, rlen, &cap) == DNSSEC_SECURE)
            s = section_read(resp, rlen, 1);
        const int *offs = s ? s->offs : NULL;
        const rrset_t *ds = NULL;
        int here = 0; /* something in the answer is about the name */
        for (int i = 0; s && i < s->n && !ds; i++) {
            here |= strcasecmp(s->sets[i].name, name) == 0;
            if (s->sets[i].type == DNS_TYPE_DS && strcasecmp(s->sets[i].name, name) == 0)
                ds = &s->sets[i];
            else
                offs += s->sets[i].n;
        }
        if (ds) {
            int known = 0;
            for (int i = 0; i < ds->n; i++) {
                int d = offs[i] + wire_skip_name(resp + offs[i]);
                int len = get16(resp, d + 8);
                known |= alg_known(len >= 4 ? resp[d + 12] : 0) &&
                         ((len == 36 && resp[d + 13] == 2) || (len == 52 && resp[d + 13] == 4));
            }
            if (known)
                zone_fetch_keys(z, resp, ds, offs, &cap);
            else
                z->state = ZS_UNSIGNED; /* nothing that we can check (RFC 4035 5.2) */
        } else if (here) {
            z->state = ZS_NO_ZONE;
        }
        section_free(s);
    } else {
        nsec_proof_t *proofs = malloc(MAX_NEG_PROOFS * sizeof(*proofs));
        int n = 0;
        dnssec_status_t st = DNSSEC_BOGUS;
        if (proofs)
            st = dnssec_validate_negative(resp, rlen, name, DNS_TYPE_DS, proofs, MAX_NEG_PROOFS, &n,
                                          &cap);
        if (st == DNSSEC_INSECURE && n > 0)
            z->state = ZS_UNSIGNED; /* good proofs, with opt-out */
        else if (st == DNSSEC_SECURE)
            z->state = rcode == 3 ? ZS_NO_NAME : ZS_NO_ZONE;
        for (int i = 0; proofs && st == DNSSEC_SECURE && rcode == 0 && i < n; i++) {
            uint8_t h[20];
            if (proofs[i].is_nsec3)
                nsec3_hash_raw(name, proofs[i].nsec3_salt, proofs[i].nsec3_saltlen,
                               proofs[i].nsec3_iters, h);
            int at = proofs[i].is_nsec3 ? memcmp(h, proofs[i].owner_hash, 20) == 0
                                        : strcasecmp(proofs[i].owner, name) == 0;
            if (at && proofs[i].nxname)
                z->state = ZS_NO_NAME;
            else if (at &&
                     nsec_bitmap_has_type(proofs[i].bitmap, proofs[i].bitmap_len, DNS_TYPE_NS))
                z->state = ZS_UNSIGNED; /* a delegation without a DS */
        }
        free(proofs);
    }
    t_parent = NULL;
    if (z->state != ZS_BOGUS)
        zone_info_put(z, cap);
}

/* Does `name` have to be signed, as far as the anchors tell? If so, *z is its zone. */
static zone_state_t zone_status(const char *name, zone_info_t *z) {
    int best = -1;
    for (int i = 0; i < g_trust_anchor_count; i++)
        if (g_trust_anchors[i].has_zone && name_in_zone(name, g_trust_anchors[i].zone) &&
            (best < 0 || strlen(g_trust_anchors[i].zone) > strlen(g_trust_anchors[best].zone)))
            best = i;
    if (best < 0)
        return ZS_UNKNOWN;
    const char *apex = g_trust_anchors[best].zone;
    if (!zone_info_get(apex, z)) {
        memset(z, 0, sizeof(*z));
        safe_strcpy(z->name, apex, sizeof(z->name));
        uint32_t cap = UINT32_MAX;
        zone_fetch_keys(z, NULL, NULL, NULL, &cap);
        if (z->state == ZS_BOGUS) {
            /* The anchor can still be the key that signs the data itself, not the DNSKEYs. */
            z->state = ZS_SIGNED;
            cap = ZONE_KEEP_FAILED;
        }
        zone_info_put(z, cap);
    }
    size_t nl = strlen(name);
    while (nl > 0 && name[nl - 1] == '.')
        nl--;
    const char *at = name + nl - strlen(apex); /* where the last zone or step starts */
    while (z->state == ZS_SIGNED && at > name) {
        const char *b = at - (*apex || at != name + nl ? 2 : 1); /* the last octet of the label */
        while (b > name && b[-1] != '.')
            b--;
        at = b;
        char step[256];
        snprintf(step, sizeof(step), "%.*s", (int) (name + nl - at), at);
        zone_info_t next;
        zone_step(z, step, &next);
        if (next.state == ZS_NO_NAME)
            break;
        if (next.state != ZS_NO_ZONE)
            *z = next;
    }
    return z->state;
}

/* RFC 5011 2.3: how long until the keys of a zone are asked for again, from the TTL and the
 * rest of the signature's life, whichever is shorter; or after a failure. */
static long learn_interval(int ok, uint32_t cap) {
    long t = ok ? (long) cap / 2 : (long) cap / 10, max = ok ? 15 * 86400 : 86400;
    return t < 3600 ? 3600 : t > max ? max : t;
}

static void *learn_worker(void *arg) {
    (void) arg;
    static time_t next[MAX_TRUST_ANCHORS];
    static uint32_t cap[MAX_TRUST_ANCHORS];
    for (;;) {
        for (int i = 0; i < g_trust_anchor_count; i++) {
            int first = g_trust_anchors[i].has_zone && time(NULL) >= next[i];
            for (int j = 0; j < i && first; j++) /* a zone with several anchors: once */
                first = !g_trust_anchors[j].has_zone ||
                        strcasecmp(g_trust_anchors[j].zone, g_trust_anchors[i].zone) != 0;
            if (!first)
                continue;
            zone_info_t z;
            memset(&z, 0, sizeof(z));
            safe_strcpy(z.name, g_trust_anchors[i].zone, sizeof(z.name));
            uint32_t c = UINT32_MAX;
            zone_fetch_keys(&z, NULL, NULL, NULL, &c);
            int ok = z.state == ZS_SIGNED;
            if (ok) {
                cap[i] = c;
                zone_info_put(&z, c); /* without a key that is revoked now */
            } else {
                fprintf(stderr, "[dnssec] no good DNSKEYs for the anchor of %s\n",
                        *z.name ? z.name : ".");
            }
            next[i] = time(NULL) + learn_interval(ok, cap[i]);
        }
        sleep(60);
    }
    return NULL;
}

/* Read what was learned. `daemon`: also go on learning. */
static void learn_start(int daemon) {
    if (!g_anchor_file[0] || g_zone_anchor_count == 0)
        return;
    if (learned_load() < 0) {
        fprintf(stderr,
                "[dnssec] %s cannot be read (%s): only the configured anchors count, and no "
                "new KSK is learned\n",
                g_anchor_file, errno ? strerror(errno) : "a line is not as it should be");
        return;
    }
    if (!daemon)
        return;
    pthread_mutex_lock(&g_learn_mutex);
    int ok = learned_save() == 0; /* find out now, and not in 30 days */
    pthread_mutex_unlock(&g_learn_mutex);
    if (!ok) {
        fprintf(stderr, "[dnssec] cannot write %s (%s): no new KSK is learned\n", g_anchor_file,
                strerror(errno));
        return;
    }
    g_learn = 1;
    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&tid, &attr, learn_worker, NULL);
    pthread_attr_destroy(&attr);
}

static int dnskey_is_trusted(const char *zone, const uint8_t *dkrd, int dklen) {
    uint8_t hash[32];
    sha256_buf(dkrd, dklen, hash);
    if (anchored(zone, hash))
        return 1;
    zone_info_t found;
    const zone_info_t *z = t_parent;
    if (!z && g_zone_anchor_count > 0 && zone_status(zone, &found) == ZS_SIGNED)
        z = &found;
    for (int i = 0; z && strcasecmp(z->name, zone) == 0 && i < z->nkeys; i++)
        if (memcmp(hash, z->keys[i], 32) == 0)
            return 1;
    return 0;
}

/* 1 if records of this name and type without a good signature are false. A DS is in the zone
 * above its name. */
static int must_be_signed(const char *name, uint16_t type) {
    if (g_zone_anchor_count == 0 || t_parent)
        return 0;
    if (type == DNS_TYPE_DS && *name) {
        const char *dot = strchr(name, '.');
        name = dot ? dot + 1 : "";
    }
    zone_info_t z;
    zone_state_t st = zone_status(name, &z);
    if ((st == ZS_SIGNED || st == ZS_BOGUS) && !t_bogus_ede)
        t_bogus_ede = EDE_RRSIGS_MISSING;
    return st == ZS_SIGNED || st == ZS_BOGUS;
}

/* =========================================================================
 * mDNS client — RFC 6762
 * For .local names: send multicast query to 224.0.0.251:5353 and collect
 * responses for 500 ms before returning.  Results are cached normally.
 * ======================================================================= */
#define MDNS_MCAST4_ADDR "224.0.0.251"
#define MDNS_MCAST6_ADDR "ff02::fb"
#define MDNS_CLIENT_PORT 5353
#define MDNS_COLLECT_MS 500 /* collect window in milliseconds */

/*
 * mdns_query — send a multicast DNS query and collect responses.
 * Returns the length of the last (or best) response in resp, or -1 on error.
 */
static int mdns_query(const char *qname, uint16_t qtype, uint8_t *resp, int resp_sz) {
    /* Build a plain mDNS query (no TSIG, no cookies, id=0) */
    uint8_t query[512];
    memset(query, 0, 12);
    dns_hdr_t *qh = (dns_hdr_t *) query;
    qh->id = 0;
    qh->flags = 0;
    qh->qdcount = htons(1);
    int off = 12;
    int n = name_to_wire(qname, query + off, sizeof(query) - off);
    if (n < 0)
        return -1;
    off += n;
    if (off + 4 > (int) sizeof(query))
        return -1;
    put16(query, off, qtype);
    off += 2;
    put16(query, off, DNS_CLASS_IN);
    off += 2;
    int qlen = off;

    /* Create IPv4 UDP socket */
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0)
        return -1;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif
    /* Bind to mDNS port */
    struct sockaddr_in bind_addr = {0};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(MDNS_CLIENT_PORT);
    bind_addr.sin_addr.s_addr = INADDR_ANY;
    if (bind(fd, (struct sockaddr *) &bind_addr, sizeof(bind_addr)) < 0) {
        close(fd);
        return -1;
    }
    /* Set multicast TTL=255 */
    uint8_t ttl255 = 255;
    setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl255, sizeof(ttl255));
    /* Join mDNS multicast group on all multicast-capable interfaces */
    struct ifaddrs *ifa = NULL;
    getifaddrs(&ifa);
    for (struct ifaddrs *i = ifa; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET)
            continue;
        if (!(i->ifa_flags & IFF_MULTICAST) || !(i->ifa_flags & IFF_UP))
            continue;
        struct ip_mreq mr = {0};
        inet_pton(AF_INET, MDNS_MCAST4_ADDR, &mr.imr_multiaddr);
        mr.imr_interface = ((struct sockaddr_in *) i->ifa_addr)->sin_addr;
        setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof(mr));
    }
    if (ifa)
        freeifaddrs(ifa);
    /* Receive timeout: MDNS_COLLECT_MS */
    struct timeval tv;
    tv.tv_sec = MDNS_COLLECT_MS / 1000;
    tv.tv_usec = (MDNS_COLLECT_MS % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    /* Send to multicast group */
    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(MDNS_CLIENT_PORT);
    inet_pton(AF_INET, MDNS_MCAST4_ADDR, &dst.sin_addr);
    if (sendto(fd, query, qlen, 0, (struct sockaddr *) &dst, sizeof(dst)) < 0) {
        close(fd);
        return -1;
    }
    /* Collect responses until timeout */
    int best_rlen = -1;
    for (;;) {
        struct sockaddr_in src = {0};
        socklen_t srclen = sizeof(src);
        int rlen = (int) recvfrom(fd, resp, resp_sz, 0, (struct sockaddr *) &src, &srclen);
        if (rlen < 12)
            break;
        /* Accept if it's a response (QR=1) with at least one answer */
        uint16_t flags = get16(resp, 2);
        int ancount = get16(resp, 6);
        if ((flags & 0x8000) && ancount > 0) {
            best_rlen = rlen;
            break;
        }
    }
    close(fd);
    return best_rlen;
}

/* is_local_name — returns 1 if name ends with .local */
static int is_local_name(const char *name) {
    int n = (int) strlen(name);
    return n > 6 && strcasecmp(name + n - 6, ".local") == 0;
}

/* =========================================================================
 * TSIG: append a signed TSIG RR to a query
 * ======================================================================= */
static int tsig_sign_query(uint8_t *buf, int off, int blen, uint16_t orig_id) {
    if (g_cfg.tsig_secret_len == 0)
        return off;
    time_t now = time(NULL);
    /* TSIG variables */
    uint8_t vars[512];
    int vp = 0;
    /* key name in wire format */
    {
        char *sp2 = NULL;
        char tmp[256];
        safe_strcpy(tmp, g_cfg.tsig_key_name, sizeof(tmp));
        char *lbl = strtok_r(tmp, ".", &sp2);
        while (lbl) {
            int ll = (int) strlen(lbl);
            vars[vp++] = (uint8_t) ll;
            memcpy(vars + vp, lbl, ll);
            vp += ll;
            lbl = strtok_r(NULL, ".", &sp2);
        }
        vars[vp++] = 0;
    }
    vars[vp++] = 0;
    vars[vp++] = 255; /* class ANY */
    vars[vp++] = 0;
    vars[vp++] = 0;
    vars[vp++] = 0;
    vars[vp++] = 0; /* ttl=0 */
    const char *alg_wire = "\x0bhmac-sha256\x00";
    memcpy(vars + vp, alg_wire, 13);
    vp += 13;
    vars[vp++] = 0;
    vars[vp++] = 0; /* time high */
    vars[vp++] = (uint8_t) ((now >> 24) & 0xFF);
    vars[vp++] = (uint8_t) ((now >> 16) & 0xFF);
    vars[vp++] = (uint8_t) ((now >> 8) & 0xFF);
    vars[vp++] = (uint8_t) (now & 0xFF);
    vars[vp++] = TSIG_FUDGE >> 8;
    vars[vp++] = TSIG_FUDGE & 0xFF;
    vars[vp++] = 0;
    vars[vp++] = 0; /* error=0 */
    vars[vp++] = 0;
    vars[vp++] = 0; /* other len=0 */
    /* HMAC-SHA256 */
    uint8_t mac[32];
    size_t mlen = 32;
    EVP_MAC *evp_mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_MAC_CTX *mctx = EVP_MAC_CTX_new(evp_mac);
    OSSL_PARAM params[2] = {OSSL_PARAM_construct_utf8_string("digest", "SHA256", 0),
                            OSSL_PARAM_construct_end()};
    EVP_MAC_init(mctx, g_cfg.tsig_secret, g_cfg.tsig_secret_len, params);
    EVP_MAC_update(mctx, buf, off);
    EVP_MAC_update(mctx, vars, vp);
    EVP_MAC_final(mctx, mac, &mlen, 32);
    EVP_MAC_CTX_free(mctx);
    EVP_MAC_free(evp_mac);
    if (off + 200 > blen)
        return off;
    /* key name */
    {
        char *sp3 = NULL;
        char tmp[256];
        safe_strcpy(tmp, g_cfg.tsig_key_name, sizeof(tmp));
        char *lbl = strtok_r(tmp, ".", &sp3);
        while (lbl) {
            int ll = (int) strlen(lbl);
            buf[off++] = (uint8_t) ll;
            memcpy(buf + off, lbl, ll);
            off += ll;
            lbl = strtok_r(NULL, ".", &sp3);
        }
        buf[off++] = 0;
    }
    buf[off++] = 0;
    buf[off++] = 250; /* TSIG */
    buf[off++] = 0;
    buf[off++] = 255; /* class ANY */
    buf[off++] = 0;
    buf[off++] = 0;
    buf[off++] = 0;
    buf[off++] = 0; /* ttl=0 */
    /* rdata */
    uint8_t rd[200];
    int rp = 0;
    memcpy(rd + rp, alg_wire, 13);
    rp += 13;
    rd[rp++] = 0;
    rd[rp++] = 0; /* time high */
    rd[rp++] = (uint8_t) ((now >> 24) & 0xFF);
    rd[rp++] = (uint8_t) ((now >> 16) & 0xFF);
    rd[rp++] = (uint8_t) ((now >> 8) & 0xFF);
    rd[rp++] = (uint8_t) (now & 0xFF);
    rd[rp++] = TSIG_FUDGE >> 8;
    rd[rp++] = TSIG_FUDGE & 0xFF;
    rd[rp++] = 0;
    rd[rp++] = (uint8_t) mlen;
    memcpy(rd + rp, mac, mlen);
    rp += mlen;
    rd[rp++] = orig_id >> 8;
    rd[rp++] = orig_id & 0xFF;
    rd[rp++] = 0;
    rd[rp++] = 0; /* error=0 */
    rd[rp++] = 0;
    rd[rp++] = 0; /* other=0 */
    buf[off++] = 0;
    buf[off++] = (uint8_t) rp;
    memcpy(buf + off, rd, rp);
    off += rp;
    dns_hdr_t *h = (dns_hdr_t *) buf;
    h->arcount = htons(ntohs(h->arcount) + 1);
    return off;
}

/* =========================================================================
 * DNS Cookies — client side (RFC 7873)
 *
 * Per upstream we keep a stable Client Cookie (so a cookie-enforcing server can
 * recognise us across queries) and the most recent Server Cookie it handed back.
 * On the first query to a server we have no Server Cookie, so it answers
 * BADCOOKIE (RCODE 23) and includes a fresh Server Cookie; we learn it and retry.
 * Subsequent queries carry the learned Server Cookie and are answered directly.
 * ======================================================================= */
static uint8_t g_client_cookie[MAX_UPSTREAMS][DNS_COOKIE_LEN];
static int g_client_cookie_set[MAX_UPSTREAMS];
static uint8_t g_server_cookie[MAX_UPSTREAMS][DNS_COOKIE_SERVER_MAX];
static int g_server_cookie_len[MAX_UPSTREAMS]; /* 0 = none learned yet */
static pthread_mutex_t g_cookie_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Stable Client Cookie for an upstream: SipHash(host, secret). RFC 7873 §4
 * recommends a Client Cookie that is constant per server but differs between
 * servers (avoids cross-server linkability). */
static void cookie_get_client(int idx, uint8_t out[DNS_COOKIE_LEN]) {
    pthread_mutex_lock(&g_cookie_mutex);
    if (!g_client_cookie_set[idx]) {
        const char *host = g_cfg.upstream_host[idx];
        uint64_t h = siphash24((const uint8_t *) host, strlen(host), g_cfg.cookie_secret);
        memcpy(g_client_cookie[idx], &h, DNS_COOKIE_LEN);
        g_client_cookie_set[idx] = 1;
    }
    memcpy(out, g_client_cookie[idx], DNS_COOKIE_LEN);
    pthread_mutex_unlock(&g_cookie_mutex);
}

/* Copy the learned Server Cookie for an upstream into out (max
 * DNS_COOKIE_SERVER_MAX). Returns its length, or 0 if none learned. */
static int cookie_get_server(int idx, uint8_t *out) {
    pthread_mutex_lock(&g_cookie_mutex);
    int len = g_server_cookie_len[idx];
    if (len > 0)
        memcpy(out, g_server_cookie[idx], (size_t) len);
    pthread_mutex_unlock(&g_cookie_mutex);
    return len;
}

static void cookie_store_server(int idx, const uint8_t *scookie, int slen) {
    if (slen <= 0 || slen > DNS_COOKIE_SERVER_MAX)
        return;
    pthread_mutex_lock(&g_cookie_mutex);
    memcpy(g_server_cookie[idx], scookie, (size_t) slen);
    g_server_cookie_len[idx] = slen;
    pthread_mutex_unlock(&g_cookie_mutex);
}

/* Walk a response's OPT RR. Returns the 12-bit extended RCODE (combining the
 * header's low nibble with the OPT TTL's high byte — needed because BADCOOKIE=23
 * does not fit the 4-bit header field), or the basic header RCODE if there is no
 * OPT. If a COOKIE option is present, the Server Cookie portion (the bytes after
 * the 8-byte Client Cookie, 8..32 bytes) is copied into the scookie/slen outs.
 * Bounds-checked throughout; fails toward "no cookie" on any malformed input. */
static int response_opt_parse(const uint8_t *pkt, int plen, uint8_t *scookie, int *slen) {
    *slen = 0;
    if (plen < 12)
        return -1;
    const dns_hdr_t *h = (const dns_hdr_t *) pkt;
    int rcode = ntohs(h->flags) & DNS_RCODE_MASK;
    int off = 12;
    char nm[256];
    /* Question section */
    for (int i = 0; i < ntohs(h->qdcount); i++) {
        off = name_from_wire(pkt, plen, off, nm, sizeof(nm));
        if (off < 0 || off + 4 > plen)
            return rcode;
        off += 4;
    }
    /* Answer + authority RRs — skip over rdata */
    int skip = ntohs(h->ancount) + ntohs(h->nscount);
    for (int i = 0; i < skip; i++) {
        off = name_from_wire(pkt, plen, off, nm, sizeof(nm));
        if (off < 0 || off + 10 > plen)
            return rcode;
        int rdl = get16(pkt, off + 8);
        off += 10 + rdl;
        if (off > plen)
            return rcode;
    }
    /* Additional RRs — look for OPT */
    for (int i = 0; i < ntohs(h->arcount); i++) {
        off = name_from_wire(pkt, plen, off, nm, sizeof(nm));
        if (off < 0 || off + 10 > plen)
            return rcode;
        uint16_t rtype = get16(pkt, off);
        int rdl = get16(pkt, off + 8);
        if (rtype == DNS_TYPE_OPT) {
            int ext_rcode = pkt[off + 4]; /* OPT TTL high byte = extended RCODE */
            rcode = (ext_rcode << 4) | (rcode & 0x0F);
            int rp = off + 10;
            int end = rp + rdl;
            while (rp + 4 <= end && rp + 4 <= plen) {
                uint16_t oc = get16(pkt, rp);
                uint16_t ol = get16(pkt, rp + 2);
                rp += 4;
                if (rp + ol > plen)
                    break;
                if (oc == EDNS_OPT_COOKIE && ol > DNS_COOKIE_LEN) {
                    int sl = ol - DNS_COOKIE_LEN;
                    if (sl > DNS_COOKIE_SERVER_MAX)
                        sl = DNS_COOKIE_SERVER_MAX;
                    memcpy(scookie, pkt + rp + DNS_COOKIE_LEN, (size_t) sl);
                    *slen = sl;
                }
                rp += ol;
            }
        }
        off += 10 + rdl;
        if (off > plen)
            return rcode;
    }
    return rcode;
}

/* CSPRNG 16-bit value for transaction IDs and source ports — the resolver's
 * primary anti-spoofing entropy (RFC 5452). rand()/srand(time()) is predictable;
 * fall back to it only if OpenSSL's RNG ever fails (it should not). */
/* A random 16-bit value for DNS message IDs / source ports. Fails closed:
 * returns -1 when the CSPRNG fails, never a predictable fallback (a guessable
 * ID or port is the cache-poisoning surface). Test hook: g_csprng_fail. */
#ifdef UNIT_TEST
static int g_csprng_fail = 0;
#endif
static int csprng_u16(uint16_t *out) {
#ifdef UNIT_TEST
    if (g_csprng_fail)
        return -1;
#endif
    if (RAND_bytes((unsigned char *) out, sizeof(*out)) != 1)
        return -1;
    return 0;
}

/* Two DNS names equal ignoring case and a single trailing dot. */
static int names_equal_nocase(const char *a, const char *b) {
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la && a[la - 1] == '.')
        la--;
    if (lb && b[lb - 1] == '.')
        lb--;
    return la == lb && strncasecmp(a, b, la) == 0;
}

/* RFC 5452 §2.2 0x20 case randomization: mix the outbound QNAME's letter case
 * so an off-path attacker must also guess this query's case pattern, not just
 * the ID and source port. Fresh randomness per call — case-flip decisions are
 * independent of any previous query, so replaying an old pattern doesn't help
 * a forger. Non-letters pass through unchanged. */
static void dns0x20_mix(const char *qname, char *out, size_t outsz) {
    size_t n = strlen(qname);
    if (n >= outsz)
        n = outsz - 1;
    uint8_t bits[32];
    if (RAND_bytes(bits, (int) sizeof(bits)) != 1)
        memset(bits, 0, sizeof(bits)); /* fail closed to "no mixing", never UB */
    int bi = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char) qname[i];
        if (c >= 'A' && c <= 'Z')
            c = (unsigned char) (c - 'A' + 'a');
        if (c >= 'a' && c <= 'z') {
            int byte = bi / 8, bit = bi % 8;
            if (byte < (int) sizeof(bits) && (bits[byte] & (1 << bit)))
                c = (unsigned char) (c - 'a' + 'A');
            bi++;
        }
        out[i] = (char) c;
    }
    out[n] = 0;
}

/* True if 0x20 is active for this upstream: globally enabled and not listed in
 * DNS0X20_DISABLE (RFC 5452 guardrail — some upstreams demonstrably break on
 * mixed-case QNAMEs; keep a per-upstream opt-out rather than an all-or-nothing
 * switch). */
static int dns0x20_active_for(int upstream_idx) {
    if (!g_cfg.dns0x20_enabled)
        return 0;
    if (!g_cfg.dns0x20_disable[0])
        return 1;
    char list[512];
    safe_strcpy(list, g_cfg.dns0x20_disable, sizeof(list));
    char *sp = NULL;
    for (char *tok = strtok_r(list, ",", &sp); tok; tok = strtok_r(NULL, ",", &sp)) {
        while (*tok == ' ')
            tok++;
        if (strcasecmp(tok, g_cfg.upstream_host[upstream_idx]) == 0)
            return 0;
    }
    return 1;
}

/* Read the question-section QNAME preserving case (name_from_wire in
 * libdnswire always lowercases — correct for cache keys/comparisons
 * everywhere else, but it destroys the very case information 0x20 needs to
 * verify). Rejects any compression pointer: the question section is the
 * first thing after the 12-byte header, so nothing earlier in the message is
 * a valid backward target — a conforming server never compresses it, and a
 * forger inserting a pointer here is exactly the case to reject, not follow. */
static int qname_from_wire_case_preserving(const uint8_t *pkt, int plen, char *out, int outsz) {
    int off = 12, oi = 0;
    while (off < plen) {
        int lablen = pkt[off];
        if (lablen & 0xC0)
            return -1;
        if (lablen == 0) {
            off++;
            break;
        }
        if (off + 1 + lablen > plen)
            return -1;
        if (oi > 0) {
            if (oi + 1 >= outsz)
                return -1;
            out[oi++] = '.';
        }
        if (oi + lablen >= outsz)
            return -1;
        memcpy(out + oi, pkt + off + 1, (size_t) lablen);
        oi += lablen;
        off += 1 + lablen;
    }
    out[oi] = 0;
    return off;
}

/* RFC 5452 response acceptance: a reply is trusted only if its transaction ID
 * matches the query, the QR bit is set, and the question section echoes the asked
 * QNAME (case-insensitive), QTYPE, and QCLASS. Without this an off-path spoofer
 * only has to guess the 16-bit source port; with it they must also guess the
 * 16-bit ID. When enforce_case is set (0x20 was applied to this query),
 * additionally require the echoed QNAME to match sent_qname byte-for-byte in
 * case — a forger who doesn't see the query never learns the exact pattern,
 * so any mismatch here is treated as a forged/stray packet and dropped. */
static int response_matches_query(const uint8_t *resp, int rlen, uint16_t id,
                                  const char *sent_qname, uint16_t qtype, int enforce_case) {
    if (rlen < 12)
        return 0;
    if (get16(resp, 0) != id)
        return 0;
    if (!(get16(resp, 2) & DNS_QR))
        return 0;
    if (get16(resp, 4) < 1)
        return 0; /* qdcount */
    char rqname[256];
    int off = name_from_wire(resp, rlen, 12, rqname, sizeof(rqname));
    if (off < 0 || off + 4 > rlen)
        return 0;
    if (get16(resp, off) != qtype)
        return 0;
    if (get16(resp, off + 2) != DNS_CLASS_IN) /* we only ever ask IN */
        return 0;
    if (!names_equal_nocase(rqname, sent_qname))
        return 0;
    if (enforce_case) {
        char rqname_cs[256];
        if (qname_from_wire_case_preserving(resp, rlen, rqname_cs, sizeof(rqname_cs)) < 0)
            return 0;
        /* Strip a single trailing dot from each side before comparing, same
         * convention as names_equal_nocase — sent_qname may or may not carry
         * one depending on the caller. */
        size_t rl = strlen(rqname_cs), sl = strlen(sent_qname);
        if (rl && rqname_cs[rl - 1] == '.')
            rl--;
        if (sl && sent_qname[sl - 1] == '.')
            sl--;
        if (rl != sl || strncmp(rqname_cs, sent_qname, rl) != 0)
            return 0;
    }
    return 1;
}

/* =========================================================================
 * EDNS(0) + DNS Cookie
 * ======================================================================= */
static int edns_append(uint8_t *buf, int off, int blen, int do_bit, int upstream_idx) {
    if (off + 11 > blen)
        return off;
    buf[off++] = 0; /* root name */
    buf[off++] = 0;
    buf[off++] = 41; /* OPT */
    uint16_t udp_sz = 1232;
    buf[off++] = udp_sz >> 8;
    buf[off++] = udp_sz & 0xFF;
    buf[off++] = 0;
    buf[off++] = 0; /* extended rcode+version */
    buf[off++] = do_bit ? 0x80 : 0x00;
    buf[off++] = 0; /* DO bit */
    /* RDATA: DNS Cookie option (RFC 7873) — stable Client Cookie for this
     * upstream, plus the learned Server Cookie (if any) so a cookie-enforcing
     * server answers directly instead of with BADCOOKIE. */
    int rdata_off = off + 2;
    int rdata_len = 0;
    uint8_t ccookie[DNS_COOKIE_LEN];
    cookie_get_client(upstream_idx, ccookie);
    uint8_t scookie[DNS_COOKIE_SERVER_MAX];
    int slen = cookie_get_server(upstream_idx, scookie);
    int cookie_opt_len = DNS_COOKIE_LEN + slen; /* 8 + 0..32 */
    if (rdata_off + 4 + cookie_opt_len < blen) {
        put16(buf, rdata_off, EDNS_OPT_COOKIE);
        put16(buf, rdata_off + 2, (uint16_t) cookie_opt_len);
        memcpy(buf + rdata_off + 4, ccookie, DNS_COOKIE_LEN);
        if (slen > 0)
            memcpy(buf + rdata_off + 4 + DNS_COOKIE_LEN, scookie, (size_t) slen);
        rdata_off += 4 + cookie_opt_len;
        rdata_len += 4 + cookie_opt_len;
    }
    put16(buf, off, (uint16_t) rdata_len);
    off = rdata_off;
    dns_hdr_t *h = (dns_hdr_t *) buf;
    h->arcount = htons(ntohs(h->arcount) + 1);
    return off;
}

/* =========================================================================
 * Transport: build query, send, receive response
 * ======================================================================= */
static int build_query(uint8_t *buf, int blen, const char *qname, uint16_t qtype, uint16_t id,
                       int do_bit, int upstream_idx) {
    if (blen < 12)
        return -1;
    memset(buf, 0, 12);
    dns_hdr_t *h = (dns_hdr_t *) buf;
    h->id = htons(id);
    h->flags = htons(DNS_RD); /* recursion desired */
    h->qdcount = htons(1);
    int off = 12;
    int n = name_to_wire(qname, buf + off, blen - off);
    if (n < 0)
        return -1;
    off += n;
    if (off + 4 > blen)
        return -1;
    put16(buf, off, qtype);
    off += 2;
    put16(buf, off, DNS_CLASS_IN);
    off += 2;
    off = edns_append(buf, off, blen, do_bit, upstream_idx);
    off = tsig_sign_query(buf, off, blen, id);
    return off;
}

/* Bind the expected peer identity to a client SSL so the handshake fails on a
 * certificate that does not match `host`. SSL_set_tlsext_host_name() only sets the
 * SNI extension — it does NOT verify the cert, which left DoT/DoH open to MITM by
 * any CA-valid cert (CSA-TLS-002). SSL_set1_host checks DNS names only, so an IP
 * literal upstream is verified via set1_ip against the cert's IP SANs instead. */
static void tls_verify_peer_name(SSL *ssl, const char *host) {
    X509_VERIFY_PARAM *vp = SSL_get0_param(ssl);
    X509_VERIFY_PARAM_set_hostflags(vp, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    unsigned char addr[16];
    if (inet_pton(AF_INET, host, addr) == 1 || inet_pton(AF_INET6, host, addr) == 1)
        X509_VERIFY_PARAM_set1_ip_asc(vp, host);
    else
        X509_VERIFY_PARAM_set1_host(vp, host, 0);
}

/* Open a DoT connection to the upstream server */
/* The whole dispatch chain (dot_connect / tcp_query / upstream_dispatch)
 * takes the upstream host/port explicitly. It used to read
 * g_cfg.upstream_host[0], forcing upstream_query_one to temporarily rewrite
 * slot 0 and restore it — an unlocked data race once two threads resolve
 * concurrently (TCP client threads and prefetch already did; the UDP worker
 * pool makes it constant). g_cfg is read-only after startup now. */
static SSL *dot_connect(int *fd_out, const char *host, int port) {
    struct addrinfo hints = {0}, *res;
    char ps[8];
    snprintf(ps, sizeof(ps), "%d", port);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, ps, &hints, &res) != 0)
        return NULL;
    int fd = socket(res->ai_family, res->ai_socktype, 0);
    if (fd < 0) {
        freeaddrinfo(res);
        return NULL;
    }
    struct timeval tv = {.tv_sec = 5};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd);
        freeaddrinfo(res);
        return NULL;
    }
    freeaddrinfo(res);
    SSL *ssl = SSL_new(g_dot_ctx);
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, host);
    tls_verify_peer_name(ssl, host);
    if (SSL_connect(ssl) <= 0) {
        SSL_free(ssl);
        close(fd);
        return NULL;
    }
    *fd_out = fd;
    return ssl;
}

/* Send a query over TCP or DoT (with 2-byte length prefix) */
static int tcp_query(const uint8_t *query, int qlen, uint8_t *resp, int resp_sz, int use_dot,
                     const char *host, int port) {
    int fd = -1;
    SSL *ssl = NULL;
    if (use_dot) {
        ssl = dot_connect(&fd, host, port);
        if (!ssl)
            return -1;
    } else {
        struct addrinfo hints = {0}, *res;
        char ps[8];
        snprintf(ps, sizeof(ps), "%d", port);
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, ps, &hints, &res) != 0)
            return -1;
        fd = socket(res->ai_family, res->ai_socktype, 0);
        if (fd < 0) {
            freeaddrinfo(res);
            return -1;
        }
        struct timeval tv = {.tv_sec = 5};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
            close(fd);
            freeaddrinfo(res);
            return -1;
        }
        freeaddrinfo(res);
    }
    /* send with 2-byte length prefix */
    uint8_t lb[2];
    lb[0] = qlen >> 8;
    lb[1] = qlen & 0xFF;
    int ok;
    if (ssl) {
        ok = (SSL_write(ssl, lb, 2) == 2 && SSL_write(ssl, query, qlen) == qlen);
    } else {
        ok = (send(fd, lb, 2, MSG_NOSIGNAL) == 2 && send(fd, query, qlen, MSG_NOSIGNAL) == qlen);
    }
    if (!ok) {
        if (ssl) {
            SSL_shutdown(ssl);
            SSL_free(ssl);
        }
        close(fd);
        return -1;
    }
    /* receive response */
    uint8_t rl[2];
    int got = 0;
    while (got < 2) {
        int n = ssl ? SSL_read(ssl, rl + got, 2 - got) : (int) recv(fd, rl + got, 2 - got, 0);
        if (n <= 0)
            goto fail;
        got += n;
    }
    int rlen = (rl[0] << 8) | rl[1];
    if (rlen < 12 || rlen > resp_sz)
        goto fail;
    got = 0;
    while (got < rlen) {
        int n =
            ssl ? SSL_read(ssl, resp + got, rlen - got) : (int) recv(fd, resp + got, rlen - got, 0);
        if (n <= 0)
            goto fail;
        got += n;
    }
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    close(fd);
    return rlen;
fail:
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    close(fd);
    return -1;
}

/* =========================================================================
 * DNS-over-HTTPS client (RFC 8484)
 *
 * Sends a POST to /.well-known/dns-query (or g_cfg.doh_path) with:
 *   Content-Type: application/dns-message
 *   Body: raw DNS wire-format query
 *
 * Receives HTTP/1.1 response; body is raw DNS wire-format response.
 * Uses the same SSL context as DoT (g_dot_ctx).
 * No HTTP/2 or external library required.
 * ======================================================================= */
static int doh_query_on(const char *host, int port, const char *path, const uint8_t *query,
                        int qlen, uint8_t *resp, int resp_sz) {
    struct addrinfo hints = {0}, *res;
    char ps[8];
    snprintf(ps, sizeof(ps), "%d", port);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, ps, &hints, &res) != 0)
        return -1;
    int fd = socket(res->ai_family, res->ai_socktype, 0);
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }
    struct timeval tv = {.tv_sec = 10};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    /* TLS handshake */
    if (!g_dot_ctx) {
        close(fd);
        return -1;
    }
    SSL *ssl = SSL_new(g_dot_ctx);
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, host);
    tls_verify_peer_name(ssl, host);
    if (SSL_connect(ssl) <= 0) {
        SSL_free(ssl);
        close(fd);
        return -1;
    }
    /* Build HTTP/1.1 POST request */
    char req[1024];
    int rp = 0;
    rp += snprintf(req + rp, sizeof(req) - rp,
                   "POST %s HTTP/1.1\r\n"
                   "Host: %s\r\n"
                   "Content-Type: application/dns-message\r\n"
                   "Accept: application/dns-message\r\n"
                   "Content-Length: %d\r\n"
                   "Connection: close\r\n"
                   "\r\n",
                   path, host, qlen);
    /* Send headers */
    int sent = 0;
    while (sent < rp) {
        int n = SSL_write(ssl, req + sent, rp - sent);
        if (n <= 0)
            goto fail;
    }
    /* Send DNS wire body */
    sent = 0;
    while (sent < qlen) {
        int n = SSL_write(ssl, (const char *) query + sent, qlen - sent);
        if (n <= 0)
            goto fail;
        sent += n;
    }
    /* Read HTTP response — collect everything */
    char *rbuf = malloc(resp_sz + 4096);
    int rtotal = 0;
    if (!rbuf)
        goto fail;
    for (;;) {
        int n = SSL_read(ssl, rbuf + rtotal, resp_sz + 4096 - rtotal - 1);
        if (n <= 0)
            break;
        rtotal += n;
    }
    rbuf[rtotal] = 0;
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    /* Parse HTTP status line */
    int status = 0;
    sscanf(rbuf, "HTTP/1.%*c %d", &status);
    if (status != 200) {
        free(rbuf);
        return -1;
    }
    /* Find end of headers */
    char *body = strstr(rbuf, "\r\n\r\n");
    if (!body) {
        free(rbuf);
        return -1;
    }
    body += 4;
    /* Content-Length tells us the DNS response size */
    int clen = -1;
    char *cl = strcasestr(rbuf, "Content-Length:");
    if (cl)
        clen = atoi(cl + 15);
    int blen = (int) (rtotal - (int) (body - rbuf));
    if (clen > 0 && clen < blen)
        blen = clen;
    if (blen < 12 || blen > resp_sz) {
        free(rbuf);
        return -1;
    }
    memcpy(resp, body, blen);
    free(rbuf);
    return blen;
fail:
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    return -1;
}

/* =========================================================================
 * Route table helpers
 * ======================================================================= */

/*
 * route_find — longest-suffix match for qname.
 * Returns the upstream index to use, or -1 if no route matches
 * (caller falls back to EMA-sorted upstream selection).
 *
 * Matching rules (same as dnsmasq):
 *   suffix "."        matches any name (catch-all)
 *   suffix "corp.local"  matches "corp.local" and "*.corp.local"
 */
static int route_find(const char *qname) {
    int best_idx = -1;
    size_t best_len = 0;
    pthread_mutex_lock(&g_route_mutex);
    for (int i = 0; i < g_route_count; i++) {
        const char *sfx = g_routes[i].suffix;
        /* Catch-all "." matches everything */
        if (sfx[0] == '.' && sfx[1] == '\0') {
            if (best_len == 0) {
                best_idx = g_routes[i].upstream_idx;
                best_len = 1;
            }
            continue;
        }
        size_t sl = strlen(sfx), ql = strlen(qname);
        int match = 0;
        if (sl == ql && strcasecmp(qname, sfx) == 0)
            match = 1;
        else if (ql > sl + 1 && qname[ql - sl - 1] == '.' && strcasecmp(qname + ql - sl, sfx) == 0)
            match = 1;
        if (match && sl > best_len) {
            best_idx = g_routes[i].upstream_idx;
            best_len = sl;
        }
    }
    pthread_mutex_unlock(&g_route_mutex);
    return best_idx;
}

/*
 * route_add — add or replace a routing entry.
 * If host:port:proto is non-NULL and not already in the upstream table,
 * it is appended first.  Returns the upstream index used, or -1 on error.
 */
static int route_add(const char *suffix, const char *host, int port, upstream_proto_t proto) {
    /* Normalise suffix: strip leading/trailing dots except standalone "." */
    char sfx[256];
    safe_strcpy(sfx, suffix, sizeof(sfx));
    strlower(sfx);
    int slen = (int) strlen(sfx);
    while (slen > 1 && sfx[slen - 1] == '.') {
        sfx[--slen] = 0;
    }

    /* Find or add upstream */
    int uidx = -1;
    for (int i = 0; i < g_cfg.upstream_count; i++) {
        if (strcasecmp(g_cfg.upstream_host[i], host) == 0 && g_cfg.upstream_port[i] == port &&
            g_cfg.upstream_proto[i] == proto) {
            uidx = i;
            break;
        }
    }
    if (uidx < 0) {
        if (g_cfg.upstream_count >= MAX_UPSTREAMS)
            return -1;
        uidx = g_cfg.upstream_count;
        safe_strcpy(g_cfg.upstream_host[uidx], host, sizeof(g_cfg.upstream_host[uidx]));
        g_cfg.upstream_port[uidx] = port;
        g_cfg.upstream_proto[uidx] = proto;
        g_cfg.upstream_count++;
    }

    /* Find or add route */
    pthread_mutex_lock(&g_route_mutex);
    int ridx = -1;
    for (int i = 0; i < g_route_count; i++) {
        if (strcasecmp(g_routes[i].suffix, sfx) == 0) {
            ridx = i;
            break;
        }
    }
    if (ridx < 0) {
        if (g_route_count >= MAX_ROUTES) {
            pthread_mutex_unlock(&g_route_mutex);
            return -1;
        }
        ridx = g_route_count++;
    }
    safe_strcpy(g_routes[ridx].suffix, sfx, sizeof(g_routes[ridx].suffix));
    g_routes[ridx].upstream_idx = uidx;
    pthread_mutex_unlock(&g_route_mutex);
    return uidx;
}

/*
 * parse_server_arg — parse dnsmasq-style /suffix/host:port[:proto] string.
 * Also accepts "suffix=host:port[:proto]" (env-var style).
 * Returns 1 on success.
 */
static int parse_server_arg(const char *arg) {
    char buf[512];
    safe_strcpy(buf, arg, sizeof(buf));
    char *suffix = buf, *hostpart = NULL;

    if (buf[0] == '/') {
        /* /suffix/host:port[:proto] */
        suffix = buf + 1;
        char *sl = strchr(suffix, '/');
        if (!sl)
            return 0;
        *sl = 0;
        hostpart = sl + 1;
    } else {
        /* suffix=host:port[:proto] */
        char *eq = strchr(buf, '=');
        if (!eq)
            return 0;
        *eq = 0;
        hostpart = eq + 1;
    }
    /* Parse host:port[:proto] */
    char host[256] = "";
    int port = 53;
    upstream_proto_t proto = PROTO_UDP;
    char *col = strchr(hostpart, ':');
    if (col) {
        int hlen = (int) (col - hostpart);
        if (hlen > 255)
            hlen = 255;
        memcpy(host, hostpart, hlen);
        host[hlen] = 0; /* exact-length prefix copy */
        char *col2 = strchr(col + 1, ':');
        if (col2) {
            port = atoi(col + 1);
            if (!strcasecmp(col2 + 1, "dot"))
                proto = PROTO_DOT;
            else if (!strcasecmp(col2 + 1, "tcp"))
                proto = PROTO_TCP;
            else if (!strcasecmp(col2 + 1, "doh"))
                proto = PROTO_DOH;
        } else {
            port = atoi(col + 1);
        }
    } else {
        safe_strcpy(host, hostpart, sizeof(host));
    }
    if (!host[0])
        return 0;
    return route_add(suffix, host, port, proto) >= 0 ? 1 : 0;
}

/* Send one already-built query over the current upstream's transport (g_cfg.proto
 * + slot 0, set by the caller). Returns response length or -1. Factored out so
 * the RFC 7873 BADCOOKIE retry can resend without duplicating the transport
 * fan-out. */
static int upstream_dispatch(const uint8_t *query, int qlen, uint8_t *resp, int resp_sz,
                             const char *host, int port, upstream_proto_t proto) {
    int rlen = -1;
    if (proto == PROTO_DOT)
        rlen = tcp_query(query, qlen, resp, resp_sz, 1, host, port);
    else if (proto == PROTO_TCP)
        rlen = tcp_query(query, qlen, resp, resp_sz, 0, host, port);
    else if (proto == PROTO_DOH) {
        const char *doh_path = g_cfg.doh_path[0] ? g_cfg.doh_path : "/dns-query";
        rlen = doh_query_on(host, g_cfg.doh_port ? g_cfg.doh_port : 443, doh_path, query, qlen,
                            resp, resp_sz);
    } else {
        struct addrinfo hints = {0}, *res;
        char ps[8];
        snprintf(ps, sizeof(ps), "%d", port);
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        if (getaddrinfo(host, ps, &hints, &res) == 0) {
            int fd = socket(res->ai_family, res->ai_socktype, 0);
            if (fd >= 0) {
                /* Random source port */
                struct sockaddr_storage local = {0};
                local.ss_family = (sa_family_t) res->ai_family;
                int rng_ok = 1;
                for (int a = 0; a < 16; a++) {
                    uint16_t r16;
                    if (csprng_u16(&r16) != 0) {
                        rng_ok = 0; /* fail closed: send nothing from a guessable port */
                        break;
                    }
                    uint16_t sp = (uint16_t) (1024 + (r16 % 64511));
                    if (local.ss_family == AF_INET)
                        ((struct sockaddr_in *) &local)->sin_port = htons(sp);
                    else
                        ((struct sockaddr_in6 *) &local)->sin6_port = htons(sp);
                    int o2 = 1;
                    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &o2, sizeof(o2));
                    if (bind(fd, (struct sockaddr *) &local,
                             (socklen_t) (local.ss_family == AF_INET
                                              ? sizeof(struct sockaddr_in)
                                              : sizeof(struct sockaddr_in6))) == 0)
                        break;
                }
                struct timeval tv2 = {.tv_sec = 3};
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv2, sizeof(tv2));
                if (rng_ok && connect(fd, res->ai_addr, res->ai_addrlen) == 0 &&
                    send(fd, query, qlen, 0) == qlen)
                    rlen = (int) recv(fd, resp, resp_sz, 0);
                close(fd);
                if (rlen >= 2 && (get16(resp, 2) & DNS_TC))
                    rlen = tcp_query(query, qlen, resp, resp_sz, 0, host, port);
            }
            freeaddrinfo(res);
        }
    }
    return rlen;
}

/* Send a query to one specific upstream (by index). Returns rlen or -1. */
static int upstream_query_one(const char *qname, uint16_t qtype, uint8_t *resp, int resp_sz,
                              int upstream_idx, long *rtt_us_out) {
    uint16_t id;
    if (csprng_u16(&id) != 0) {
        fprintf(stderr, "[resolverd] CSPRNG failure — refusing to send a query with a "
                        "predictable ID\n");
        return -1;
    }
    uint8_t query[DNS_BUF];
    /* The chosen upstream is passed straight down the dispatch chain — no
     * more rewriting g_cfg slot 0 (an unlocked data race under concurrent
     * resolves). */
    const char *up_host = g_cfg.upstream_host[upstream_idx];
    int up_port = g_cfg.upstream_port[upstream_idx];
    upstream_proto_t up_proto = g_cfg.upstream_proto[upstream_idx];
    /* RFC 5452 §2.2 0x20: wire-encode (and later verify) a case-mixed QNAME
     * instead of the plain one when this upstream hasn't opted out. qname
     * itself is left untouched — callers outside this function (cache keys,
     * logging) still see the original case. */
    int use_0x20 = dns0x20_active_for(upstream_idx);
    char qname_sent[256];
    if (use_0x20)
        dns0x20_mix(qname, qname_sent, sizeof(qname_sent));
    else
        safe_strcpy(qname_sent, qname, sizeof(qname_sent));
    int qlen = build_query(query, sizeof(query), qname_sent, qtype, id, 1, upstream_idx);
    int rlen = -1;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    rlen = upstream_dispatch(query, qlen, resp, resp_sz, up_host, up_port, up_proto);
    /* RFC 5452: drop any reply whose ID/question does not match what we asked —
     * fail closed so a spoofed or stray packet is never cached or trusted. */
    if (rlen >= 12 && !response_matches_query(resp, rlen, id, qname_sent, qtype, use_0x20))
        rlen = -1;
    /* RFC 7873: learn the Server Cookie from the (now validated) response; if the
     * upstream rejected us with BADCOOKIE (no/stale Server Cookie), retry once
     * carrying the fresh one (new ID). Subsequent queries reuse the stored cookie
     * via edns_append, so this round trip happens at most once per upstream. */
    if (rlen >= 12) {
        uint8_t scookie[DNS_COOKIE_SERVER_MAX];
        int slen = 0;
        int full_rcode = response_opt_parse(resp, rlen, scookie, &slen);
        if (slen > 0)
            cookie_store_server(upstream_idx, scookie, slen);
        if (full_rcode == DNS_RCODE_BADCOOKIE && slen > 0) {
            if (csprng_u16(&id) != 0)
                return -1;
            if (use_0x20)
                dns0x20_mix(qname, qname_sent, sizeof(qname_sent));
            qlen = build_query(query, sizeof(query), qname_sent, qtype, id, 1, upstream_idx);
            rlen = upstream_dispatch(query, qlen, resp, resp_sz, up_host, up_port, up_proto);
            if (rlen >= 12 && !response_matches_query(resp, rlen, id, qname_sent, qtype, use_0x20))
                rlen = -1;
            if (rlen >= 12) {
                int slen2 = 0;
                response_opt_parse(resp, rlen, scookie, &slen2);
                if (slen2 > 0)
                    cookie_store_server(upstream_idx, scookie, slen2);
            }
        }
    }
    /* Names in rdata can end in a pointer to the question: clients must not see the mixed case. */
    for (int off = 12; use_0x20 && off < rlen && resp[off] && !(resp[off] & 0xC0);) {
        int next = off + 1 + resp[off];
        for (int i = off + 1; i < next && i < rlen; i++)
            resp[i] = (uint8_t) tolower(resp[i]);
        off = next;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long rtt = (long) ((t1.tv_sec - t0.tv_sec) * 1000000L + (t1.tv_nsec - t0.tv_nsec) / 1000L);
    if (rtt_us_out)
        *rtt_us_out = rtt;
    /* Update EMA RTT for this upstream */
    if (rlen > 0) {
        pthread_mutex_lock(&g_upstream_mutex);
        if (g_upstream_rtt_ema[upstream_idx] == 0)
            g_upstream_rtt_ema[upstream_idx] = rtt;
        else
            g_upstream_rtt_ema[upstream_idx] =
                (long) (0.8 * g_upstream_rtt_ema[upstream_idx] + 0.2 * rtt);
        pthread_mutex_unlock(&g_upstream_mutex);
    }
    return rlen;
}

/*
 * upstream_query — try each configured upstream in order of EMA RTT.
 * Falls back to next upstream on failure after one retry.
 * Returns response length or -1.
 */
static int upstream_query(const char *qname, uint16_t qtype, uint8_t *resp, int resp_sz,
                          long *rtt_us_out) {
    /* Per-domain routing: check route table first (longest-suffix match) */
    {
        /* the parent zone has the DS (RFC 4035 3.1.4.1), and can be at another upstream */
        const char *dot = qtype == DNS_TYPE_DS ? strchr(qname, '.') : NULL;
        int routed = route_find(dot ? dot + 1 : qname);
        if (routed >= 0 && routed < g_cfg.upstream_count) {
            long rtt = 0;
            int rlen = upstream_query_one(qname, qtype, resp, resp_sz, routed, &rtt);
            if (rtt_us_out)
                *rtt_us_out = rtt;
            return rlen; /* route matched — skip EMA fallback */
        }
    }

    /* No route match — sort upstreams by EMA RTT (fastest first) */
    int order[MAX_UPSTREAMS];
    int nc = g_cfg.upstream_count;
    for (int i = 0; i < nc; i++)
        order[i] = i;
    pthread_mutex_lock(&g_upstream_mutex);
    /* Simple insertion sort on EMA RTT */
    for (int i = 1; i < nc; i++) {
        int key = order[i];
        int j = i - 1;
        while (j >= 0 && (g_upstream_rtt_ema[order[j]] > g_upstream_rtt_ema[key] &&
                          g_upstream_rtt_ema[key] > 0)) {
            order[j + 1] = order[j];
            j--;
        }
        order[j + 1] = key;
    }
    pthread_mutex_unlock(&g_upstream_mutex);
    int rlen = -1;
    if (rtt_us_out)
        *rtt_us_out = 0;
    for (int oi = 0; oi < nc; oi++) {
        int idx = order[oi];
        long rtt = 0;
        rlen = upstream_query_one(qname, qtype, resp, resp_sz, idx, &rtt);
        if (rlen > 0) {
            if (rtt_us_out)
                *rtt_us_out = rtt;
            break;
        }
        /* backoff before trying next upstream */
        if (oi + 1 < nc) {
            struct timespec sl = {0, .tv_nsec = 50000000L};
            nanosleep(&sl, NULL);
        }
    }
    /* UDP fallback handled inside upstream_query_one */
    return rlen;
}

/* =========================================================================
 * Cache: key, hash, insert, lookup, eviction
 * ======================================================================= */
static uint32_t cache_hash(const char *name, uint16_t qtype) {
    uint32_t h = 2166136261u;
    for (const char *p = name; *p; p++) {
        h ^= (uint8_t) *p;
        h *= 16777619u;
    }
    h ^= qtype;
    h *= 16777619u;
    return h & CACHE_BUCKET_MASK;
}

/* Remaining TTL of an entry (0 if expired) */
static uint32_t entry_remaining_ttl(const cache_entry_t *e) {
    if (e->negative) {
        uint32_t elapsed = (uint32_t) (time(NULL) - e->inserted_at);
        return elapsed < e->neg_ttl ? e->neg_ttl - elapsed : 0;
    }
    if (e->nrr == 0 || !e->rrs)
        return 0; /* no RRs (or not yet/partly built) — treat as expired */
    uint32_t min_remain = UINT32_MAX;
    for (int i = 0; i < e->nrr; i++) {
        uint32_t elapsed = (uint32_t) (time(NULL) - e->rrs[i].inserted_at);
        uint32_t remain = elapsed < e->rrs[i].ttl_original ? e->rrs[i].ttl_original - elapsed : 0;
        if (remain < min_remain)
            min_remain = remain;
    }
    return min_remain == UINT32_MAX ? 0 : min_remain;
}

/* How long ago an already-expired entry became expired (0 if still live or
 * has no RRs to judge from). Shared by the in-memory and Valkey-backed
 * stale-serve windows (RFC 8767). */
static uint32_t entry_expired_for(const cache_entry_t *e) {
    time_t now = time(NULL);
    if (e->negative) {
        uint32_t elapsed = (uint32_t) (now - e->inserted_at);
        return elapsed > e->neg_ttl ? elapsed - e->neg_ttl : 0;
    }
    if (e->nrr == 0 || !e->rrs)
        return 0;
    uint32_t max_age = 0, min_orig = UINT32_MAX;
    for (int i = 0; i < e->nrr; i++) {
        uint32_t age = (uint32_t) (now - e->rrs[i].inserted_at);
        if (age > max_age)
            max_age = age;
        if (e->rrs[i].ttl_original < min_orig)
            min_orig = e->rrs[i].ttl_original;
    }
    if (min_orig == UINT32_MAX)
        return 0;
    return max_age > min_orig ? max_age - min_orig : 0;
}

/* LRU primitives — the caller MUST hold g_cache_mutex. */
static void lru_unlink_locked(cache_entry_t *e) {
    if (e->lru_prev)
        e->lru_prev->lru_next = e->lru_next;
    else if (g_lru_head == e)
        g_lru_head = e->lru_next;
    if (e->lru_next)
        e->lru_next->lru_prev = e->lru_prev;
    else if (g_lru_tail == e)
        g_lru_tail = e->lru_prev;
    e->lru_prev = e->lru_next = NULL;
}

static void lru_insert_locked(cache_entry_t *e) {
    e->lru_prev = NULL;
    e->lru_next = g_lru_head;
    if (g_lru_head)
        g_lru_head->lru_prev = e;
    g_lru_head = e;
    if (!g_lru_tail)
        g_lru_tail = e;
}

static void lru_touch_locked(cache_entry_t *e) {
    lru_unlink_locked(e);
    lru_insert_locked(e);
}

static void cache_entry_free(cache_entry_t *e) {
    if (e->rrs)
        for (int i = 0; i < e->nrr; i++) {
            free(e->rrs[i].rdata);
            free(e->rrs[i].name);
        }
    free(e->rrs);
    free(e);
}

/* Unlink `e` from its hash chain (bucket `bkt`). Caller holds g_cache_mutex. */
static void cache_hash_unlink_locked(cache_entry_t *e, uint32_t bkt) {
    cache_entry_t **pp = &g_cache[bkt].head;
    while (*pp && *pp != e)
        pp = &(*pp)->hash_next;
    if (*pp) {
        *pp = e->hash_next;
        g_cache[bkt].count--;
        g_cache_total--;
    }
    e->hash_next = NULL;
}

/* Evict the LRU tail. Caller holds g_cache_mutex. */
static void cache_evict_one_locked(void) {
    cache_entry_t *victim = g_lru_tail;
    if (!victim)
        return;
    lru_unlink_locked(victim);
    cache_hash_unlink_locked(victim, cache_hash(victim->qname, victim->qtype));
    cache_entry_free(victim);
}

#ifdef DEBUG
/* Debug-build invariant (caller holds g_cache_mutex): the LRU walk from head
 * reaches tail and visits exactly g_cache_total entries, the bucket counts
 * sum to g_cache_total, and the cache is within its configured size. */
static void cache_check_invariant_locked(const char *where) {
    int n = 0;
    cache_entry_t *last = NULL;
    for (cache_entry_t *e = g_lru_head; e; e = e->lru_next) {
        if (e->lru_prev != last || ++n > g_cache_total + 1)
            break;
        last = e;
    }
    long sum = 0;
    for (int b = 0; b < CACHE_BUCKETS; b++)
        sum += g_cache[b].count;
    if (n != g_cache_total || last != g_lru_tail || sum != g_cache_total ||
        (g_cfg.cache_size > 0 && g_cache_total > g_cfg.cache_size)) {
        fprintf(stderr,
                "cache invariant violated in %s: lru=%d total=%d buckets=%ld tail_ok=%d "
                "cap=%d\n",
                where, n, g_cache_total, sum, last == g_lru_tail, g_cfg.cache_size);
        abort();
    }
}
#define CACHE_CHECK(where) cache_check_invariant_locked(where)
#else
#define CACHE_CHECK(where) ((void) 0)
#endif

/*
 * cache_insert — add or replace an entry.
 * Caller provides pre-built cache_entry_t (we take ownership). Another thread
 * may free it as soon as the lock is dropped, so the caller must not touch it
 * again: persist it first.
 */
static void cache_insert(cache_entry_t *e) {
    uint32_t bkt = cache_hash(e->qname, e->qtype);
    e->lru_prev = e->lru_next = e->hash_next = NULL;
    pthread_mutex_lock(&g_cache_mutex);
    /* Replace an existing entry for the same name+type */
    for (cache_entry_t *old = g_cache[bkt].head; old; old = old->hash_next) {
        if (old->qtype == e->qtype && strcasecmp(old->qname, e->qname) == 0) {
            lru_unlink_locked(old);
            cache_hash_unlink_locked(old, bkt);
            cache_entry_free(old);
            break;
        }
    }
    e->hash_next = g_cache[bkt].head;
    g_cache[bkt].head = e;
    g_cache[bkt].count++;
    g_cache_total++;
    lru_insert_locked(e);
    while (g_cfg.cache_size > 0 && g_cache_total > g_cfg.cache_size && g_lru_tail)
        cache_evict_one_locked();
    CACHE_CHECK("cache_insert");
    pthread_mutex_unlock(&g_cache_mutex);
}

/*
 * cache_lookup — find a cache entry. Returns a copy (caller frees).
 * With allow_stale=0 (the normal live-lookup path), returns NULL on miss or
 * expiry — a fresh answer or nothing, never opportunistically-stale data.
 * With allow_stale=1 (the RFC 8767 upstream-failure fallback), also returns
 * an already-expired entry if it's still within g_cfg.serve_stale_max,
 * marked served_stale=1.
 */
static cache_entry_t *cache_lookup(const char *qname, uint16_t qtype, int allow_stale) {
    uint32_t bkt = cache_hash(qname, qtype);
    pthread_mutex_lock(&g_cache_mutex);
    cache_entry_t *e = g_cache[bkt].head;
    while (e) {
        if (e->qtype == qtype && strcasecmp(e->qname, qname) == 0)
            break;
        e = e->hash_next;
    }
    if (!e) {
        pthread_mutex_unlock(&g_cache_mutex);
        return NULL;
    }
    int is_stale = 0;
    if (entry_remaining_ttl(e) == 0) {
        if (!allow_stale || entry_expired_for(e) > g_cfg.serve_stale_max) {
            pthread_mutex_unlock(&g_cache_mutex);
            if (allow_stale) {
                STAT_INC(g_stat_expired);
            }
            return NULL;
        }
        is_stale = 1;
        STAT_INC(g_stat_expired);
    }
    /* Deep copy — the index entry must never be used once the lock drops. */
    cache_entry_t *copy = malloc(sizeof(cache_entry_t));
    if (!copy) {
        pthread_mutex_unlock(&g_cache_mutex);
        return NULL;
    }
    memcpy(copy, e, sizeof(cache_entry_t));
    copy->lru_prev = copy->lru_next = copy->hash_next = NULL;
    copy->rrs = NULL;
    if (e->nrr > 0) {
        copy->rrs = malloc(e->nrr * sizeof(cache_rr_t));
        if (!copy->rrs) {
            free(copy);
            pthread_mutex_unlock(&g_cache_mutex);
            return NULL;
        }
        memcpy(copy->rrs, e->rrs, e->nrr * sizeof(cache_rr_t));
        for (int i = 0; i < e->nrr; i++) {
            if (e->rrs[i].rdata && e->rrs[i].rdlen > 0) {
                copy->rrs[i].rdata = malloc(e->rrs[i].rdlen);
                if (copy->rrs[i].rdata)
                    memcpy(copy->rrs[i].rdata, e->rrs[i].rdata, e->rrs[i].rdlen);
            } else
                copy->rrs[i].rdata = NULL;
            copy->rrs[i].name = e->rrs[i].name ? strdup(e->rrs[i].name) : NULL;
        }
    }
    copy->served_stale = is_stale;
    lru_touch_locked(e);
    pthread_mutex_unlock(&g_cache_mutex);
    return copy;
}

static void cache_entry_copy_free(cache_entry_t *e) {
    if (!e)
        return;
    if (e->rrs) {
        for (int i = 0; i < e->nrr; i++) {
            free(e->rrs[i].rdata);
            free(e->rrs[i].name);
        }
        free(e->rrs);
    }
    free(e);
}

/* =========================================================================
 * RFC 8198 — aggressive NSEC/NSEC3 span store
 *
 * A bounded ring buffer of validated denial spans (see dnssec_validate_
 * negative() above). Ring/FIFO eviction rather than LRU or expiry-aware
 * bookkeeping: this is a best-effort accelerator layered on top of the real
 * cache/upstream path, never the only source of an answer's correctness, so
 * the O(1)-insert/O(n)-scan tradeoff is fine at this bound.
 * ======================================================================= */
#define MAX_AGG_NSEC 2048

typedef struct {
    nsec_proof_t proof;
    time_t expiry;
    int in_use;
} agg_nsec_slot_t;

static agg_nsec_slot_t g_agg_nsec[MAX_AGG_NSEC];
static int g_agg_nsec_next = 0;
static pthread_mutex_t g_agg_nsec_mutex = PTHREAD_MUTEX_INITIALIZER;

/* ttl_secs is the entry's already-computed negative TTL (SOA minimum, capped
 * by g_cfg.cache_neg_ttl) — the span never outlives the record it came from,
 * satisfying the "do not exceed the original denial TTL" guardrail. */
static void aggressive_nsec_insert(const nsec_proof_t *proof, uint32_t ttl_secs) {
    if (ttl_secs == 0)
        return;
    pthread_mutex_lock(&g_agg_nsec_mutex);
    agg_nsec_slot_t *slot = &g_agg_nsec[g_agg_nsec_next];
    g_agg_nsec_next = (g_agg_nsec_next + 1) % MAX_AGG_NSEC;
    slot->proof = *proof;
    slot->expiry = time(NULL) + (time_t) ttl_secs;
    slot->in_use = 1;
    pthread_mutex_unlock(&g_agg_nsec_mutex);
}

/* True if `name` is inside (or equal to) `zone` (case-insensitive suffix
 * match on whole labels only). Bounds aggressive spans to the zone they were
 * proven in — a resolverd forwarding for many unrelated domains must never
 * let one zone's NSEC chain answer for another. */
static int name_in_zone(const char *name, const char *zone) {
    if (!zone[0])
        return 1; /* root zone covers everything */
    size_t nlen = strlen(name), zlen = strlen(zone);
    if (nlen < zlen)
        return 0;
    if (strcasecmp(name + (nlen - zlen), zone) != 0)
        return 0;
    return nlen == zlen || name[nlen - zlen - 1] == '.';
}

/*
 * aggressive_nsec_answer — consult validated denial spans for a name that
 * just missed the ordinary cache. On a match, populates *out and returns 1
 * (NXDOMAIN for a gap match, NODATA for an owner-name/type-bitmap match);
 * returns 0 if nothing covers it (caller falls through to upstream).
 */
typedef struct {
    int is_nxdomain; /* 1 = name doesn't exist; 0 = name exists, type doesn't (NODATA) */
} agg_nsec_result_t;

/* Is `h` strictly between the two hashes of an NSEC3, or the name between those of an NSEC? */
static int nsec3_gap_has(const nsec_proof_t *p, const uint8_t h[20]) {
    int after = memcmp(h, p->owner_hash, 20) > 0, before = memcmp(h, p->next_hash, 20) < 0;
    int wraps = memcmp(p->owner_hash, p->next_hash, 20) >= 0;
    return !p->exact_only && memcmp(h, p->owner_hash, 20) != 0 &&
           (wraps ? after || before : after && before);
}

static int nsec_gap_has(const nsec_proof_t *p, const char *name) {
    int after = canon_name_cmp(name, p->owner), before = canon_name_cmp(name, p->next);
    int wraps = canon_name_cmp(p->owner, p->next) >= 0;
    return !p->exact_only && after != 0 &&
           (wraps ? after > 0 || before < 0 : after > 0 && before < 0) &&
           !name_in_zone(p->next, name); /* an empty non-terminal: it exists */
}

/* The longest name that `a` and `b` are both at or below, as a part of `a`. */
static const char *common_ancestor(const char *a, const char *b) {
    while (a && !name_in_zone(b, a)) {
        a = strchr(a, '.');
        a = a ? a + 1 : NULL;
    }
    return a ? a : "";
}

/* `gap` shows that there is no `qname`. That is NXDOMAIN only if no wildcard makes the name:
 * RFC 8198 5.3 and 5.4 ask for the proof that "*.<closest encloser>" does not exist either.
 * If that is not in the store, the query goes upstream. Caller holds g_agg_nsec_mutex. */
static int agg_no_wildcard(const nsec_proof_t *gap, const char *qname, time_t now) {
    char w[260];
    uint8_t h[20], eh[20];
    int parent_ok = !gap->is_nsec3, denied = 0;
    if (gap->is_nsec3) {
        /* A hash does not tell what is above the name. So the name one label up has to have a
         * proof of its own, and no DNAME or delegation (RFC 5155 8.3). */
        const char *dot = strchr(qname, '.');
        if (!dot || !name_in_zone(dot + 1, gap->zone))
            return 0;
        snprintf(w, sizeof(w), "*.%s", dot + 1);
        nsec3_hash_raw(w, gap->nsec3_salt, gap->nsec3_saltlen, gap->nsec3_iters, h);
        nsec3_hash_raw(dot + 1, gap->nsec3_salt, gap->nsec3_saltlen, gap->nsec3_iters, eh);
    } else {
        /* The names beside a gap are the nearest ones, so they show the closest encloser. */
        const char *x = common_ancestor(qname, gap->owner), *y = common_ancestor(qname, gap->next);
        snprintf(w, sizeof(w), "*.%s", strlen(x) > strlen(y) ? x : y);
    }
    for (int i = 0; i < MAX_AGG_NSEC && !(parent_ok && denied); i++) {
        const nsec_proof_t *p = &g_agg_nsec[i].proof;
        if (!g_agg_nsec[i].in_use || g_agg_nsec[i].expiry <= now || p->is_nsec3 != gap->is_nsec3 ||
            p->nxname || strcasecmp(p->zone, gap->zone) != 0)
            continue;
        if (!p->is_nsec3) {
            if (strcasecmp(p->owner, w) == 0)
                return 0; /* there is one */
            denied |= nsec_gap_has(p, w) && !nsec_proof_redirects(p, w);
            continue;
        }
        if (p->nsec3_iters != gap->nsec3_iters || p->nsec3_saltlen != gap->nsec3_saltlen ||
            memcmp(p->nsec3_salt, gap->nsec3_salt, (size_t) gap->nsec3_saltlen) != 0)
            continue;
        if (memcmp(p->owner_hash, h, 20) == 0)
            return 0;
        if (memcmp(p->owner_hash, eh, 20) == 0) {
            if (nsec_proof_redirects(p, qname))
                return 0;
            parent_ok = 1;
        }
        denied |= !p->optout && nsec3_gap_has(p, h);
    }
    return parent_ok && denied;
}

static int aggressive_nsec_answer(const char *qname, uint16_t qtype, agg_nsec_result_t *out) {
    if (!g_cfg.aggressive_nsec_enabled)
        return 0;
    time_t now = time(NULL);
    uint8_t qhash[20];
    int qhash_valid_for_iters = -1, qhash_valid_for_saltlen = -1;
    int found = 0;
    pthread_mutex_lock(&g_agg_nsec_mutex);
    for (int i = 0; i < MAX_AGG_NSEC && !found; i++) {
        agg_nsec_slot_t *slot = &g_agg_nsec[i];
        if (!slot->in_use || slot->expiry <= now)
            continue;
        nsec_proof_t *p = &slot->proof;
        if (!name_in_zone(qname, p->zone))
            continue;
        if (p->is_nsec3) {
            if (p->optout)
                continue; /* RFC 8198 §5 / RFC 5155 §7.2.1: never synthesize
                             across an opt-out span. */
            /* Hash the candidate once per distinct (iterations, saltlen)
             * pair seen — in practice every span in one zone shares params. */
            if (qhash_valid_for_iters != p->nsec3_iters ||
                qhash_valid_for_saltlen != p->nsec3_saltlen) {
                nsec3_hash_raw(qname, p->nsec3_salt, p->nsec3_saltlen, p->nsec3_iters, qhash);
                qhash_valid_for_iters = p->nsec3_iters;
                qhash_valid_for_saltlen = p->nsec3_saltlen;
            }
            if (memcmp(qhash, p->owner_hash, 20) == 0) {
                if (p->nxname)
                    continue; /* RFC 9824: owner does not exist — not NODATA */
                if (nsec_bitmap_has_type(p->bitmap, p->bitmap_len, qtype))
                    continue; /* type actually exists here — can't help */
                out->is_nxdomain = 0;
                found = 1;
            } else if (nsec3_gap_has(p, qhash)) {
                out->is_nxdomain = 1;
                found = agg_no_wildcard(p, qname, now);
                break; /* another copy of this gap has nothing to add */
            }
        } else {
            if (strcasecmp(qname, p->owner) == 0) {
                if (p->nxname)
                    continue; /* RFC 9824: owner does not exist — not NODATA */
                if (nsec_bitmap_has_type(p->bitmap, p->bitmap_len, qtype))
                    continue;
                out->is_nxdomain = 0;
                found = 1;
            } else if (nsec_gap_has(p, qname) && !nsec_proof_redirects(p, qname)) {
                out->is_nxdomain = 1;
                found = agg_no_wildcard(p, qname, now);
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_agg_nsec_mutex);
    return found;
}

/* Flush one specific entry (or all entries if qname is NULL) */
static int cache_flush(const char *qname, uint16_t qtype) {
    int count = 0;
    if (!qname) {
        /* Flush all — the persistent tier is flushed after the lock drops. */
        pthread_mutex_lock(&g_cache_mutex);
        for (int b = 0; b < CACHE_BUCKETS; b++) {
            cache_entry_t *e = g_cache[b].head, *nx;
            while (e) {
                nx = e->hash_next;
                cache_entry_free(e);
                count++;
                e = nx;
            }
            g_cache[b].head = NULL;
            g_cache[b].count = 0;
        }
        g_lru_head = g_lru_tail = NULL;
        g_cache_total = 0;
        CACHE_CHECK("cache_flush(all)");
        pthread_mutex_unlock(&g_cache_mutex);
        if (g_cfg.cache_backend == CACHE_BACKEND_OBJECTDB) {
            pog_cache_flush(NULL);
        } else if (g_cfg.cache_backend == CACHE_BACKEND_VALKEY && g_cfg.valkey_enabled) {
            count += vk_del_all("dnscache:*");
        }
        return count;
    }
    uint32_t bkt = cache_hash(qname, qtype);
    pthread_mutex_lock(&g_cache_mutex);
    for (cache_entry_t *e = g_cache[bkt].head; e; e = e->hash_next) {
        if (e->qtype == qtype && strcasecmp(e->qname, qname) == 0) {
            lru_unlink_locked(e);
            cache_hash_unlink_locked(e, bkt);
            cache_entry_free(e);
            count++;
            break;
        }
    }
    CACHE_CHECK("cache_flush");
    pthread_mutex_unlock(&g_cache_mutex);
    if (g_cfg.cache_backend != CACHE_BACKEND_NONE) {
        char vk_key[600];
        snprintf(vk_key, sizeof(vk_key), "dnscache:%s:%s", qname, type2str(qtype));
        if (g_cfg.cache_backend == CACHE_BACKEND_OBJECTDB)
            pog_cache_flush(vk_key);
        else if (g_cfg.valkey_enabled)
            count += vk_del(vk_key);
    }
    return count;
}

/* =========================================================================
 * Valkey persistent cache: serialise/deserialise entries
 *
 * Format (plain text, pipe-separated):
 *   <nrr>|<rcode>|<negative>|<neg_ttl>|<inserted_at>|
 *   <type>:<ttl_orig>:<rdlen>:<rdata_hex>:<owner_hex>|...
 * ======================================================================= */
static char g_anchors_mark[17];
static pthread_once_t g_anchors_mark_once = PTHREAD_ONCE_INIT;
static void anchors_mark_make(void) {
    uint8_t all[32] = {0}, one[32 + 256 + 1];
    for (int i = 0; i < g_trust_anchor_count; i++) { /* in any order */
        int zl = (int) strlen(g_trust_anchors[i].zone);
        memcpy(one, g_trust_anchors[i].hash, 32);
        one[32] = (uint8_t) g_trust_anchors[i].has_zone;
        memcpy(one + 33, g_trust_anchors[i].zone, (size_t) zl);
        uint8_t h[32];
        sha256_buf(one, 33 + zl, h);
        for (int j = 0; j < 32; j++)
            all[j] ^= h[j];
    }
    for (int i = 0; i < 8; i++)
        snprintf(g_anchors_mark + 2 * i, 3, "%02x", all[i]);
}

/* The configured anchors, as a mark for what was validated with them: a stored record that was
 * validated with others, or not at all, is looked up again. */
static const char *anchors_mark(void) {
    pthread_once(&g_anchors_mark_once, anchors_mark_make);
    return g_anchors_mark;
}

static void cache_store_persist(const cache_entry_t *e) {
    if (g_cfg.cache_backend == CACHE_BACKEND_NONE)
        return;
    if (g_cfg.cache_backend == CACHE_BACKEND_VALKEY && !g_cfg.valkey_enabled)
        return;
    char vk_key[600];
    snprintf(vk_key, sizeof(vk_key), "dnscache:%s:%s", e->qname, type2str(e->qtype));
    /* Compute longest TTL for Valkey expiry */
    uint32_t max_ttl = e->negative ? e->neg_ttl : 0;
    for (int i = 0; i < e->nrr; i++)
        if (e->rrs[i].ttl_original > max_ttl)
            max_ttl = e->rrs[i].ttl_original;
    if (max_ttl == 0) {
        vkw_enqueue(vk_key, NULL, 0); /* async DEL */
        return;
    }
    /* Serialise */
    static const char hexdig[] = "0123456789abcdef";
    char buf[RESP_BUF];
    int pos = 0;
    pos += snprintf(buf + pos, RESP_BUF - pos, "%d|%u|%d|%u|%ld|", e->nrr, (uint32_t) e->rcode,
                    e->negative, e->neg_ttl, (long) e->inserted_at);
    for (int i = 0; i < e->nrr && pos < RESP_BUF - 256; i++) {
        pos += snprintf(buf + pos, RESP_BUF - pos, "%u:%u:%u:", e->rrs[i].type,
                        e->rrs[i].ttl_original, e->rrs[i].rdlen);
        for (int j = 0; j < (int) e->rrs[i].rdlen && pos + 3 < RESP_BUF; j++) {
            buf[pos++] = hexdig[e->rrs[i].rdata[j] >> 4];
            buf[pos++] = hexdig[e->rrs[i].rdata[j] & 0x0f];
        }
        if (pos < RESP_BUF - 1)
            buf[pos++] = ':';
        for (const char *n = e->rrs[i].name; n && *n && pos + 3 < RESP_BUF; n++) {
            buf[pos++] = hexdig[(uint8_t) *n >> 4];
            buf[pos++] = hexdig[(uint8_t) *n & 0x0f];
        }
        if (pos < RESP_BUF - 1)
            buf[pos++] = '|';
    }
    if (pos >= RESP_BUF - 256) { /* too long: do not keep a part */
        vkw_enqueue(vk_key, NULL, 0);
        return;
    }
    snprintf(buf + pos, RESP_BUF - pos, "v%d:%s", e->dnssec_status, anchors_mark());
    vkw_enqueue(vk_key, buf, max_ttl); /* async SET — off the resolve path */
}

static cache_entry_t *cache_load_persist(const char *qname, uint16_t qtype, int allow_stale) {
    if (g_cfg.cache_backend == CACHE_BACKEND_NONE)
        return NULL;
    char vk_key[600];
    snprintf(vk_key, sizeof(vk_key), "dnscache:%s:%s", qname, type2str(qtype));
    char buf[RESP_BUF];
    if (g_cfg.cache_backend == CACHE_BACKEND_OBJECTDB) {
        if (!pog_cache_get(vk_key, buf, sizeof(buf)))
            return NULL;
    } else {
        if (!g_cfg.valkey_enabled)
            return NULL;
        if (!vk_get(vk_key, buf, sizeof(buf)))
            return NULL;
    }
    cache_entry_t *e = calloc(1, sizeof(cache_entry_t));
    if (!e)
        return NULL;
    safe_strcpy(e->qname, qname, sizeof(e->qname));
    e->qtype = qtype;
    /* Parse header: nrr|rcode|negative|neg_ttl|inserted_at| */
    char *sp4 = NULL;
    char *tok = strtok_r(buf, "|", &sp4);
    if (!tok) {
        free(e);
        return NULL;
    }
    e->nrr = atoi(tok);
    tok = strtok_r(NULL, "|", &sp4);
    if (tok)
        e->rcode = (uint8_t) atoi(tok);
    tok = strtok_r(NULL, "|", &sp4);
    if (tok)
        e->negative = atoi(tok);
    tok = strtok_r(NULL, "|", &sp4);
    if (tok)
        e->neg_ttl = (uint32_t) atoi(tok);
    tok = strtok_r(NULL, "|", &sp4);
    if (tok)
        e->inserted_at = (time_t) atol(tok);
    if (e->nrr < 0 || e->nrr > DNS_BUF) { /* more than a message can hold */
        free(e);
        return NULL;
    }
    if (e->nrr > 0) {
        e->rrs = calloc(e->nrr, sizeof(cache_rr_t));
        if (!e->rrs) {
            free(e);
            return NULL;
        }
        for (int i = 0; i < e->nrr; i++) {
            tok = strtok_r(NULL, "|", &sp4);
            if (!tok) {
                cache_entry_free(e); /* not all of it */
                return NULL;
            }
            /* format: type:ttl_orig:rdlen:hex:owner_hex */
            unsigned tp = 0, ttlo = 0, rdl = 0;
            int at = 0;
            sscanf(tok, "%u:%u:%u:%n", &tp, &ttlo, &rdl, &at);
            char *hexdata = at ? tok + at : tok + strlen(tok), *own = strchr(hexdata, ':');
            if (own)
                *own++ = 0;
            if ((!own || !*own) && (tp == DNS_TYPE_CNAME || tp == DNS_TYPE_DNAME)) {
                cache_entry_free(e); /* of an older release: whose the records are is lost */
                return NULL;
            }
            if (rdl > 65535 || strlen(hexdata) != 2 * (size_t) rdl) {
                cache_entry_free(e);
                return NULL;
            }
            e->rrs[i].type = (uint16_t) tp;
            e->rrs[i].ttl_original = ttlo;
            e->rrs[i].rdlen = (uint16_t) rdl;
            e->rrs[i].inserted_at = e->inserted_at;
            if (rdl > 0 && hexdata[0]) {
                e->rrs[i].rdata = calloc(1, rdl);
                if (e->rrs[i].rdata)
                    hex_dec(hexdata, e->rrs[i].rdata, (int) rdl);
            }
            /* Older releases stored the names in rdata compressed, as in a message that is gone. */
            uint8_t plain[RESULT_RDATA];
            if (rdl && (!e->rrs[i].rdata ||
                        (rdl <= sizeof(plain) &&
                         (plain_rdata(e->rrs[i].rdata, (int) rdl, 0, (int) rdl, (uint16_t) tp,
                                      plain, sizeof(plain)) != (int) rdl ||
                          memcmp(plain, e->rrs[i].rdata, rdl) != 0)))) {
                cache_entry_free(e);
                return NULL;
            }
            if (own && *own) {
                char name[256];
                int nl = hex_dec(own, (uint8_t *) name, sizeof(name) - 1);
                name[nl > 0 ? nl : 0] = 0;
                e->rrs[i].name = strdup(name);
            }
        }
    }
    /* Releases before 2027 do not write how it was validated. */
    tok = strtok_r(NULL, "|", &sp4);
    if (tok && tok[0] == 'v' && tok[1] >= '0' && tok[1] <= '2' && tok[2] == ':' &&
        strcmp(tok + 3, anchors_mark()) == 0) {
        e->dnssec_status = tok[1] - '0';
    } else if (g_cfg.dnssec_enabled && g_trust_anchor_count > 0) {
        cache_entry_free(e);
        return NULL;
    }
    /* Rebuild TTL against current time. Must run AFTER e->rrs is populated: the
     * positive-entry path of entry_remaining_ttl() reads each RR's
     * ttl_original/inserted_at, so calling it earlier (with nrr>0 but rrs not yet
     * allocated) dereferenced a NULL e->rrs and crashed on the first Valkey cache
     * hit after an in-memory miss (e.g. a freshly (re)started resolverd). */
    if (entry_remaining_ttl(e) == 0) {
        if (!allow_stale || entry_expired_for(e) > g_cfg.serve_stale_max) {
            cache_entry_free(e);
            return NULL;
        }
        e->served_stale = 1;
    }
    return e;
}

/* =========================================================================
 * Parse DNS response into a cache entry
 * ======================================================================= */
static cache_entry_t *parse_response_to_entry(const uint8_t *resp, int rlen, const char *qname,
                                              uint16_t qtype) {
    if (rlen < 12)
        return NULL;
    const dns_hdr_t *h = (const dns_hdr_t *) resp;
    uint8_t rcode = (uint8_t) (ntohs(h->flags) & DNS_RCODE_MASK);
    int ancount = ntohs(h->ancount);
    int nscount = ntohs(h->nscount);
    cache_entry_t *e = calloc(1, sizeof(cache_entry_t));
    if (!e)
        return NULL;
    safe_strcpy(e->qname, qname, sizeof(e->qname));
    e->qtype = qtype;
    e->rcode = rcode;
    e->inserted_at = time(NULL);
    /* Skip question section */
    int off = 12;
    for (int i = 0; i < ntohs(h->qdcount); i++) {
        char tmp[256];
        off = name_from_wire(resp, rlen, off, tmp, sizeof(tmp));
        if (off < 0)
            goto fail;
        off += 4;
        if (off > rlen)
            goto fail;
    }
    /* Handle NXDOMAIN / NODATA: extract SOA minimum TTL for negative cache TTL */
    if (rcode == 3 /*NXDOMAIN*/ || (rcode == 0 && ancount == 0)) {
        e->negative = 1;
        /* Scan authority section for SOA minimum TTL */
        uint32_t soa_min = g_cfg.cache_neg_ttl;
        int aoff = off;
        /* skip answer RRs (none for NXDOMAIN but be safe) */
        for (int i = 0; i < ancount && aoff < rlen; i++) {
            char nm[256];
            int a = name_from_wire(resp, rlen, aoff, nm, sizeof(nm));
            if (a < 0)
                break;
            if (a + 10 > rlen)
                break;
            uint16_t rdl = get16(resp, a + 8);
            aoff = a + 10 + (int) rdl;
        }
        for (int i = 0; i < nscount && aoff < rlen; i++) {
            char nm[256];
            int a = name_from_wire(resp, rlen, aoff, nm, sizeof(nm));
            if (a < 0)
                break;
            if (a + 10 > rlen)
                break;
            uint16_t rtype = get16(resp, a), rdl = get16(resp, a + 8);
            if (rtype == DNS_TYPE_SOA && a + 10 + (int) rdl <= rlen) {
                /* SOA rdata: mname(wire) rname(wire) serial(4) refresh(4) retry(4) expire(4)
                 * minimum(4) */
                int sp = a + 10;
                char mn[256], rn[256];
                sp = name_from_wire(resp, rlen, sp, mn, sizeof(mn));
                if (sp > 0)
                    sp = name_from_wire(resp, rlen, sp, rn, sizeof(rn));
                if (sp > 0 && sp + 20 <= rlen) {
                    uint32_t minimum = get32(resp, sp + 16);
                    if (minimum < soa_min)
                        soa_min = minimum;
                }
            }
            aoff = a + 10 + (int) rdl;
        }
        e->neg_ttl = (soa_min > g_cfg.cache_neg_ttl) ? g_cfg.cache_neg_ttl : soa_min;
        STAT_INC(g_stat_negcache);
        return e;
    }
    /* Parse answer RRs */
    if (ancount > 0) {
        e->rrs = calloc(ancount, sizeof(cache_rr_t));
        if (!e->rrs)
            goto fail;
        for (int i = 0; i < ancount; i++) {
            char rname[256];
            int a = name_from_wire(resp, rlen, off, rname, sizeof(rname));
            if (a < 0 || a + 10 > rlen)
                goto fail; /* only a part of the records */
            uint16_t rtype = get16(resp, a), rclass = get16(resp, a + 2);
            uint32_t ttl = get32(resp, a + 4);
            uint16_t rdlen = get16(resp, a + 8);
            if (rclass != DNS_CLASS_IN || rtype == DNS_TYPE_OPT) {
                off = a + 10 + (int) rdlen;
                continue;
            }
            if (a + 10 + (int) rdlen > rlen)
                goto fail; /* only a part of the records */
            /* Clamp TTL */
            if (ttl > g_cfg.cache_ttl_max)
                ttl = g_cfg.cache_ttl_max;
            cache_rr_t *rr = &e->rrs[e->nrr];
            rr->type = rtype;
            rr->ttl_original = ttl;
            rr->inserted_at = time(NULL);
            rr->name = strdup(rname);
            uint8_t plain[RESULT_RDATA];
            int pl = plain_rdata(resp, rlen, a + 10, rdlen, rtype, plain, sizeof(plain));
            e->nrr++; /* now cache_entry_free() sees the name */
            if (pl < 0)
                goto fail;
            rr->rdlen = (uint16_t) pl;
            if (pl > 0) {
                rr->rdata = malloc((size_t) pl);
                if (!rr->rdata)
                    goto fail;
                memcpy(rr->rdata, plain, (size_t) pl);
            }
            off = a + 10 + (int) rdlen;
        }
    }
    /* Set prefetch threshold: re-query when TTL < original/PREFETCH_RATIO */
    if (e->nrr > 0) {
        uint32_t min_ttl = UINT32_MAX;
        for (int i = 0; i < e->nrr; i++)
            if (e->rrs[i].ttl_original < min_ttl)
                min_ttl = e->rrs[i].ttl_original;
        e->prefetch_ttl = min_ttl / PREFETCH_RATIO;
    }
    return e;
fail:
    cache_entry_free(e);
    return NULL;
}

/* Has the entry a record for the question, or a CNAME there? */
static int answers(const cache_entry_t *ce, const char *qname, uint16_t qtype) {
    size_t ql = strlen(qname);
    if (ql > 0 && qname[ql - 1] == '.')
        ql--;
    for (int i = 0; i < ce->nrr; i++) {
        const cache_rr_t *rr = &ce->rrs[i];
        if ((rr->type == qtype || rr->type == DNS_TYPE_CNAME || qtype == DNS_TYPE_ANY) &&
            rr->name && strlen(rr->name) == ql && strncasecmp(rr->name, qname, ql) == 0)
            return 1;
    }
    return 0;
}

/* Parse and validate a response: every one goes through here before it is used or cached.
 * Returns 0 and the entry, -1 if it is malformed, or -2 if it is bogus. *ttl_cap is how long it
 * may be kept. */
static int accept_response(const uint8_t *resp, int rlen, const char *qname, uint16_t qtype,
                           cache_entry_t **out, uint32_t *ttl_cap) {
    *ttl_cap = UINT32_MAX;
    cache_entry_t *ce = parse_response_to_entry(resp, rlen, qname, qtype);
    if (!ce)
        return -1;
    t_bogus_ede = 0;
    nsec_proof_t proofs[MAX_NEG_PROOFS];
    int proof_n = 0;
    dnssec_status_t st = DNSSEC_UNCHECKED; /* --no-dnssec */
    if (g_cfg.dnssec_enabled && ce->negative) {
        st = dnssec_validate_negative(resp, rlen, qname, qtype, proofs, MAX_NEG_PROOFS, &proof_n,
                                      ttl_cap);
        /* The denial is for the end of the chain in the answer, if there is one. */
        if (st != DNSSEC_BOGUS && ntohs(((const dns_hdr_t *) resp)->ancount) > 0) {
            dnssec_status_t chain = dnssec_validate_response(resp, rlen, ttl_cap);
            st = chain == DNSSEC_SECURE ? st : chain;
        }
    } else if (g_cfg.dnssec_enabled) {
        st = dnssec_validate_response(resp, rlen, ttl_cap);
        /* A signed record of another type would pass for "no data" (nothing denies the type). */
        if (ce->rcode == 0 && ntohs(((const dns_hdr_t *) resp)->ancount) > 0 &&
            !answers(ce, qname, qtype) &&
            (st == DNSSEC_SECURE || (st == DNSSEC_INSECURE && must_be_signed(qname, qtype)))) {
            t_bogus_ede = EDE_NSEC_MISSING;
            st = DNSSEC_BOGUS;
        }
    }
    if (st == DNSSEC_BOGUS) {
        fprintf(stderr, ";; DNSSEC BOGUS: %s for %s\n",
                t_bogus_ede == EDE_SIG_EXPIRED         ? "signature EXPIRED"
                : t_bogus_ede == EDE_SIG_NOT_YET_VALID ? "signature NOT YET VALID (check the clock)"
                : t_bogus_ede == EDE_NSEC_MISSING      ? "no proof that there is no such record"
                : t_bogus_ede == EDE_RRSIGS_MISSING
                    ? "no good signature, and no proof that the zone is unsigned"
                    : "signature verification FAILED",
                qname);
        cache_entry_free(ce);
        return -2;
    }
    ce->dnssec_status = (int) st;
    if (ce->neg_ttl > *ttl_cap)
        ce->neg_ttl = *ttl_cap;
    for (int i = 0; i < ce->nrr; i++)
        if (ce->rrs[i].ttl_original > *ttl_cap)
            ce->rrs[i].ttl_original = *ttl_cap;
    if (ce->prefetch_ttl > *ttl_cap / PREFETCH_RATIO)
        ce->prefetch_ttl = *ttl_cap / PREFETCH_RATIO;
    if (st == DNSSEC_SECURE)
        for (int i = 0; i < proof_n; i++)
            aggressive_nsec_insert(&proofs[i], ce->neg_ttl);
    *out = ce;
    return 0;
}

/*
 * RFC 9520 — cache a synthetic SERVFAIL briefly so a persistently failing
 * name doesn't retrigger an upstream query (and the query storm that invites)
 * on every subsequent lookup. Mirrors the NXDOMAIN/NODATA negative-entry
 * shape from parse_response_to_entry (nrr=0, negative=1).
 */
static void cache_servfail(const char *qname, uint16_t qtype) {
    if (g_cfg.servfail_cache_ttl == 0)
        return;
    cache_entry_t *e = calloc(1, sizeof(cache_entry_t));
    if (!e)
        return;
    safe_strcpy(e->qname, qname, sizeof(e->qname));
    e->qtype = qtype;
    e->rcode = 2 /* SERVFAIL */;
    e->negative = 1;
    e->neg_ttl = g_cfg.servfail_cache_ttl;
    e->inserted_at = time(NULL);
    cache_store_persist(e);
    cache_insert(e);
}

/* =========================================================================
 * Prefetch thread
 * ======================================================================= */
typedef struct {
    char qname[256];
    uint16_t qtype;
} prefetch_job_t;

/* Bounded prefetch queue + one long-lived worker. The old code spawned a
 * detached thread per prefetch; a burst of serve-stale hits (exactly when
 * upstream is slow) became a thread-creation storm. Queue-full or duplicate
 * jobs are dropped — prefetch is opportunistic by definition. */
#define PREFETCH_QUEUE_LEN 64
static prefetch_job_t g_prefetch_queue[PREFETCH_QUEUE_LEN];
static int g_prefetch_head = 0;
static int g_prefetch_count = 0;
static pthread_mutex_t g_prefetch_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_prefetch_cond = PTHREAD_COND_INITIALIZER;

static void prefetch_do(const prefetch_job_t *j) {
    uint8_t resp[DNS_BUF];
    long rtt = 0;
    int rlen = upstream_query(j->qname, j->qtype, resp, sizeof(resp), &rtt);
    /* A failed refresh (no response, or upstream SERVFAIL) must not clobber
     * the entry it was meant to refresh — this fires right after a serve-
     * stale hit (RFC 8767), i.e. exactly when upstream is known to be down. */
    if (rlen >= 12 && (ntohs(((dns_hdr_t *) resp)->flags) & DNS_RCODE_MASK) != 2) {
        cache_entry_t *e;
        uint32_t cap;
        if (accept_response(resp, rlen, j->qname, j->qtype, &e, &cap) == 0) {
            cache_store_persist(e);
            cache_insert(e);
        }
    }
}

static void *prefetch_worker(void *arg) {
    (void) arg;
    for (;;) {
        pthread_mutex_lock(&g_prefetch_mutex);
        while (g_prefetch_count == 0)
            pthread_cond_wait(&g_prefetch_cond, &g_prefetch_mutex);
        prefetch_job_t job = g_prefetch_queue[g_prefetch_head];
        g_prefetch_head = (g_prefetch_head + 1) % PREFETCH_QUEUE_LEN;
        g_prefetch_count--;
        pthread_mutex_unlock(&g_prefetch_mutex);
        prefetch_do(&job);
    }
    return NULL;
}

static void prefetch_async(const char *qname, uint16_t qtype) {
    pthread_mutex_lock(&g_prefetch_mutex);
    if (g_prefetch_count == PREFETCH_QUEUE_LEN) {
        pthread_mutex_unlock(&g_prefetch_mutex);
        return; /* full — drop, it's opportunistic */
    }
    for (int i = 0; i < g_prefetch_count; i++) {
        prefetch_job_t *q = &g_prefetch_queue[(g_prefetch_head + i) % PREFETCH_QUEUE_LEN];
        if (q->qtype == qtype && strcasecmp(q->qname, qname) == 0) {
            pthread_mutex_unlock(&g_prefetch_mutex);
            return; /* already queued */
        }
    }
    int slot = (g_prefetch_head + g_prefetch_count) % PREFETCH_QUEUE_LEN;
    safe_strcpy(g_prefetch_queue[slot].qname, qname, sizeof(g_prefetch_queue[slot].qname));
    g_prefetch_queue[slot].qtype = qtype;
    g_prefetch_count++;
    pthread_cond_signal(&g_prefetch_cond);
    pthread_mutex_unlock(&g_prefetch_mutex);
}

static void prefetch_start(void) {
    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&tid, &attr, prefetch_worker, NULL);
    pthread_attr_destroy(&attr);
}

/* =========================================================================
 * Main resolve function: cache check → upstream → cache fill
 * ======================================================================= */
typedef struct {
    int from_cache;
    uint32_t cache_ttl_remaining;
    long rtt_us;
    int rcode;
    int ancount;
    int dnssec_status; /* 0=unchecked 1=secure 2=insecure 3=bogus */
    int no_ad;         /* not to be called authentic: stale, incomplete or made here */
    int cut;           /* there was no room for all: it must not be sent as the answer */
    int rdata_used;
    int nnames;
    /* from here on, only what ancount, rdata_used and nnames cover is set: see result_init */
    uint16_t answer_types[RESULT_MAX];
    uint32_t answer_ttls[RESULT_MAX];
    uint16_t rdata_off[RESULT_MAX], rdata_len[RESULT_MAX];
    uint8_t name_ix[RESULT_MAX]; /* into names[] */
    char names[RESULT_NAMES][256];
    uint8_t rdata[RESULT_RDATA]; /* wire form, no compression */
} resolve_result_t;

/* Zero only the scalar header of a resolve_result_t (~24 KB of answer
 * arrays follow `answers`). Every consumer reads the arrays strictly up to
 * ancount, and every producer fully writes each element it counts, so
 * zeroing the arrays bought nothing but a 25 KB memset per resolution
 * (recursed per CNAME hop / search-domain attempt). The arrays MUST stay
 * the trailing members for this offsetof to cover every scalar. */
static void result_init(resolve_result_t *r) {
    memset(r, 0, offsetof(resolve_result_t, answer_types));
}

/* Add a record. If it does not fit, the result is marked as cut. */
static void result_add(resolve_result_t *r, const char *name, uint16_t type, uint32_t ttl,
                       const uint8_t *rdata, int rdlen) {
    int n = r->ancount, ix = r->nnames - 1;
    while (ix >= 0 && strcmp(r->names[ix], name) != 0)
        ix--;
    if (ix < 0 && r->nnames < RESULT_NAMES) {
        ix = r->nnames++;
        safe_strcpy(r->names[ix], name, sizeof(r->names[ix]));
    }
    if (ix < 0 || n >= RESULT_MAX || rdlen < 0 || rdlen > (int) sizeof(r->rdata) - r->rdata_used) {
        r->cut = 1;
        return;
    }
    r->answer_types[n] = type;
    r->answer_ttls[n] = ttl;
    r->name_ix[n] = (uint8_t) ix;
    r->rdata_off[n] = (uint16_t) r->rdata_used;
    r->rdata_len[n] = (uint16_t) rdlen;
    if (rdlen > 0)
        memcpy(r->rdata + r->rdata_used, rdata, (size_t) rdlen);
    r->rdata_used += rdlen;
    r->ancount++;
}

static const char *result_name(const resolve_result_t *r, int i) {
    return r->names[r->name_ix[i]];
}

/* Add a record of a message. */
static void result_add_wire(resolve_result_t *r, const char *name, uint16_t type, uint32_t ttl,
                            const uint8_t *pkt, int plen, int rdoff, int rdlen) {
    uint8_t plain[RESULT_RDATA];
    plain[0] = 0; /* a failed copy is not read: its length is -1 */
    result_add(r, name, type, ttl, plain,
               plain_rdata(pkt, plen, rdoff, rdlen, type, plain, sizeof(plain)));
}

/* Record i as text, to be read by people; for a CNAME, its target. */
static const char *result_text(const resolve_result_t *r, int i, char *out, int olen) {
    int off = r->rdata_off[i];
    rdata_to_str(r->rdata, off + r->rdata_len[i], off, r->rdata_len[i], r->answer_types[i], out,
                 olen);
    return out;
}

/*
 * Populate `result` from a cache entry obtained via cache_lookup/
 * cache_load_persist (which have already applied the stale-window check) and
 * free it. Handles negative answers, prefetch triggering, and RFC 8767
 * stale-serve accounting. Returns what dns_resolve should return: 0 for a
 * positive answer (already filled in), or the cached rcode for a negative
 * one.
 */
static int serve_cached_entry(cache_entry_t *ce, const char *qname, resolve_result_t *result) {
    STAT_INC(g_stat_hits);
    result->from_cache = 1;
    result->cache_ttl_remaining = entry_remaining_ttl(ce);
    result->rcode = ce->rcode;
    result->dnssec_status = ce->dnssec_status;
    if (ce->served_stale) {
        prefetch_async(qname, ce->qtype);
        result->from_cache = 2;
        result->no_ad = 1;
        STAT_INC(g_stat_stale);
    } else if (!ce->negative && ce->prefetch_ttl > 0 &&
               result->cache_ttl_remaining <= ce->prefetch_ttl) {
        prefetch_async(qname, ce->qtype);
    }
    if (ce->negative) {
        int rc = result->rcode;
        cache_entry_copy_free(ce);
        return rc;
    }
    time_t now = time(NULL);
    for (int i = 0; i < ce->nrr; i++) {
        const cache_rr_t *rr = &ce->rrs[i];
        uint32_t age = now > rr->inserted_at ? (uint32_t) (now - rr->inserted_at) : 0;
        result_add(result, rr->name ? rr->name : qname, rr->type,
                   age < rr->ttl_original ? rr->ttl_original - age : 0, rr->rdata,
                   rr->rdata || !rr->rdlen ? rr->rdlen : -1);
    }
    cache_entry_copy_free(ce);
    return 0;
}

static int dns_resolve_core(const char *qname_in, uint16_t qtype, resolve_result_t *result);

/* If the answer ends with a CNAME (its own, or one that a DNAME made), look up where it
 * leads and add that. What the answer has already is not asked for again. The rcode is that
 * of the last name (RFC 6604), and the whole is as secure as its weakest part (RFC 6672
 * 5.3.3). Returns 0, the rcode, or -2 if a part is bogus. */
static int follow_chain(const char *qname, uint16_t qtype, resolve_result_t *result) {
    static __thread int inside; /* the lookups below do not follow on their own */
    if (inside || result->rcode != 0 || result->ancount == 0 || qtype == DNS_TYPE_CNAME ||
        qtype == DNS_TYPE_ANY)
        return result->rcode;
    char cur[256];
    safe_strcpy(cur, qname, sizeof(cur));
    for (int hop = 0; hop < MAX_CNAME_HOPS; hop++) {
        int moved = 0;
        for (int i = 0, steps = 0; i < result->ancount && steps <= RESULT_MAX; i++) {
            if (strcasecmp(result_name(result, i), cur) != 0)
                continue;
            if (result->answer_types[i] == qtype)
                return 0;
            if (result->answer_types[i] == DNS_TYPE_CNAME) {
                result_text(result, i, cur, sizeof(cur));
                moved = 1;
                steps++;
                i = -1; /* its records can be anywhere */
            }
        }
        if (!moved || !cur[0])
            return 0;
        resolve_result_t sub;
        inside = 1;
        int rc = dns_resolve_core(cur, qtype, &sub);
        inside = 0;
        result->no_ad |= rc < 0 || sub.no_ad;
        if (rc < 0)
            return rc == -2 ? -2 : 0;
        if (result->dnssec_status == (int) DNSSEC_SECURE)
            result->dnssec_status = sub.dnssec_status;
        for (int j = 0; j < sub.ancount; j++)
            result_add(result, result_name(&sub, j), sub.answer_types[j], sub.answer_ttls[j],
                       sub.rdata + sub.rdata_off[j], sub.rdata_len[j]);
        result->cut |= sub.cut;
        result->rcode = sub.rcode;
        if (sub.rcode != 0 || sub.ancount == 0)
            return sub.rcode;
    }
    result->no_ad = 1; /* the chain goes on */
    return 0;
}

static int dns_resolve_core(const char *qname_in, uint16_t qtype, resolve_result_t *result) {
    result_init(result);
    char qname[256];
    safe_strcpy(qname, qname_in, sizeof(qname));
    strlower(qname);
    STAT_INC(g_stat_queries);

    /* -1. mDNS for .local names (RFC 6762) — try multicast before unicast */
    if (g_cfg.mdns_enabled && is_local_name(qname)) {
        uint8_t mresp[DNS_BUF * 2];
        int mrlen = mdns_query(qname, qtype, mresp, sizeof(mresp));
        if (mrlen > 0) {
            /* Parse the mDNS response into the cache and result */
            cache_entry_t *mce = parse_response_to_entry(mresp, mrlen, qname, qtype);
            if (mce && mce->nrr > 0) {
                mce->dnssec_status = (int) DNSSEC_INSECURE; /* mDNS is not DNSSEC-signed */
                cache_store_persist(mce);
                cache_insert(mce);
                mce = NULL; /* the cache's now: another thread may free it */
                STAT_INC(g_stat_hits);
                result->from_cache = 0;
                result->rtt_us = MDNS_COLLECT_MS * 1000;
                result->dnssec_status = (int) DNSSEC_INSECURE;
                /* Populate result */
                int anc = ntohs(((dns_hdr_t *) mresp)->ancount);
                int mo = 12;
                for (int qi = 0; qi < ntohs(((dns_hdr_t *) mresp)->qdcount) && mo < mrlen; qi++) {
                    char tmp[256];
                    mo = name_from_wire(mresp, mrlen, mo, tmp, sizeof(tmp));
                    if (mo < 0)
                        break;
                    mo += 4;
                }
                for (int i = 0; i < anc && mo < mrlen; i++) {
                    char rn[256];
                    int a = name_from_wire(mresp, mrlen, mo, rn, sizeof(rn));
                    if (a < 0 || a + 10 > mrlen)
                        break;
                    uint16_t rt = get16(mresp, a), rcl = get16(mresp, a + 2);
                    uint32_t ttl = get32(mresp, a + 4);
                    uint16_t rdl = get16(mresp, a + 8);
                    if (rcl == DNS_CLASS_IN && rt != DNS_TYPE_OPT)
                        result_add_wire(result, rn, rt, ttl, mresp, mrlen, a + 10, rdl);
                    mo = a + 10 + (int) rdl;
                }
                if (result->ancount > 0)
                    return 0;
            }
            if (mce)
                cache_entry_free(mce);
        }
        /* mDNS failed or no answers — fall through to unicast */
    }

    /* 0. Search domain expansion for unqualified names (no dot in name) */
    if (g_cfg.search_domain_count > 0 && !strchr(qname, '.')) {
        /* Try each search domain in order until we get a non-NXDOMAIN response */
        for (int sdi = 0; sdi < g_cfg.search_domain_count; sdi++) {
            char expanded[256];
            snprintf(expanded, sizeof(expanded), "%s.%s", qname, g_cfg.search_domains[sdi]);
            resolve_result_t sub;
            result_init(&sub);
            if (dns_resolve_core(expanded, qtype, &sub) == 0 && sub.rcode != 3 /*NXDOMAIN*/) {
                *result = sub;
                return 0;
            }
        }
        /* All search domains exhausted — fall through to exact name */
    }

    /* 1. Memory cache lookup (fresh only — never opportunistically stale) */
    cache_entry_t *ce = cache_lookup(qname, qtype, 0);
    /* 2. Valkey persistent cache fallback */
    if (!ce)
        ce = cache_load_persist(qname, qtype, 0);
    if (ce) {
        int rc = serve_cached_entry(ce, qname, result);
        return rc ? rc : follow_chain(qname, qtype, result);
    }

    /* 2.5 RFC 8198: a validated NSEC/NSEC3 denial span from an earlier query
     * may already prove this name/type doesn't exist — answer from it
     * without going upstream at all. */
    agg_nsec_result_t agg;
    if (aggressive_nsec_answer(qname, qtype, &agg)) {
        STAT_INC(g_stat_hits);
        result->from_cache = 1;
        result->ancount = 0;
        result->dnssec_status = (int) DNSSEC_SECURE;
        result->rcode = agg.is_nxdomain ? 3 /* NXDOMAIN */ : 0 /* NOERROR/NODATA */;
        return result->rcode;
    }

    /* 3. Miss — query upstream */
    STAT_INC(g_stat_misses);
    uint8_t resp[DNS_BUF * 2];
    int rlen = upstream_query(qname, qtype, resp, sizeof(resp), &result->rtt_us);
    int upstream_failed = (rlen < 12);
    if (!upstream_failed) {
        result->rcode = ntohs(((dns_hdr_t *) resp)->flags) & DNS_RCODE_MASK;
        /* RFC 8767 §3 / RFC 9520 treat an upstream SERVFAIL the same as no
         * response at all — it is a resolution failure, not an answer to
         * cache as one. */
        upstream_failed = (result->rcode == 2 /* SERVFAIL */);
    }
    if (upstream_failed) {
        /* RFC 8767: prefer a recently-expired cache entry over failing the
         * query outright. */
        cache_entry_t *sce = cache_lookup(qname, qtype, 1);
        if (!sce)
            sce = cache_load_persist(qname, qtype, 1);
        if (sce) {
            int rc = serve_cached_entry(sce, qname, result);
            return rc ? rc : follow_chain(qname, qtype, result);
        }
        /* RFC 9520: nothing to serve — cache the failure briefly so repeated
         * queries for this name don't retrigger the same failing lookup. */
        cache_servfail(qname, qtype);
        return -1;
    }
    /* 4. Parse response + DNSSEC validation */
    uint32_t ttl_cap;
    int bad = accept_response(resp, rlen, qname, qtype, &ce, &ttl_cap);
    result->dnssec_status = bad == -2 ? (int) DNSSEC_BOGUS : bad ? 0 : ce->dnssec_status;
    if (bad)
        return bad; /* the client gets SERVFAIL */
    cache_store_persist(ce);
    cache_insert(ce);
    /* 5. Populate result from raw response */
    int ancount = ntohs(((dns_hdr_t *) resp)->ancount);
    int off = 12;
    for (int i = 0; i < ntohs(((dns_hdr_t *) resp)->qdcount) && off < rlen; i++) {
        char tmp[256];
        off = name_from_wire(resp, rlen, off, tmp, sizeof(tmp));
        if (off < 0)
            break;
        off += 4;
    }
    for (int i = 0; i < ancount && off < rlen; i++) {
        char rname[256];
        int a = name_from_wire(resp, rlen, off, rname, sizeof(rname));
        if (a < 0 || a + 10 > rlen)
            break;
        uint16_t rtype = get16(resp, a), rclass = get16(resp, a + 2);
        uint32_t ttl = get32(resp, a + 4);
        uint16_t rdlen = get16(resp, a + 8);
        if (rclass == DNS_CLASS_IN && rtype != DNS_TYPE_OPT)
            result_add_wire(result, rname, rtype, ttl < ttl_cap ? ttl : ttl_cap, resp, rlen, a + 10,
                            rdlen);
        off = a + 10 + (int) rdlen;
    }
    return follow_chain(qname, qtype, result);
}

/* =========================================================================
 * RFC 6147 DNS64 — synthesize AAAA from A on a genuine AAAA NODATA
 * ======================================================================= */

/* RFC 6147 §5.1 / RFC 6052 §2.2, /96 well-known-prefix form only: the IPv4
 * address occupies the last 32 bits unchanged, no interleaving needed. */
static void dns64_synthesize(const uint8_t prefix[16], const uint8_t a4[4], uint8_t out_aaaa[16]) {
    memcpy(out_aaaa, prefix, 16);
    memcpy(out_aaaa + 12, a4, 4);
}

/* True if qname falls under any comma-separated suffix in dns64_exclude
 * (e.g. networks already reachable over IPv6, or the NAT64 prefix's own
 * reverse zone). Reuses the same suffix-match aggressive_nsec_answer uses
 * for zone-scoping. */
static int dns64_excluded(const char *qname) {
    if (!g_cfg.dns64_exclude[0])
        return 0;
    char buf[512];
    safe_strcpy(buf, g_cfg.dns64_exclude, sizeof(buf));
    char *sp = NULL;
    for (char *tok = strtok_r(buf, ",", &sp); tok; tok = strtok_r(NULL, ",", &sp)) {
        if (name_in_zone(qname, tok))
            return 1;
    }
    return 0;
}

/* Pure: given a_result (an already-resolved A lookup for the same qname),
 * synthesize AAAA answers into result in place of it, preserving any CNAME
 * chain with the correct owner name at each hop. Split out from
 * dns64_maybe_synthesize below so it's unit-testable without a live
 * upstream (dns_resolve_core needs one; this doesn't). */
/* The response-policy filter of the query this thread is resolving, or NULL.
 * DNS64 needs it: an address removed by the filter must not come back inside a
 * synthesized AAAA. Nothing filtered is ever cached. */
static __thread const pol_filter_t *t_pol_filter;

static void dns64_synthesize_from_a(const resolve_result_t *a_result, resolve_result_t *result) {
    result->no_ad = 1;
    for (int i = 0; i < a_result->ancount; i++) {
        const uint8_t *rd = a_result->rdata + a_result->rdata_off[i];
        if (a_result->answer_types[i] == DNS_TYPE_CNAME) {
            /* Preserve the chain so the synthesized AAAA's owner isn't a
             * silent mismatch against the original query name. */
            result_add(result, result_name(a_result, i), DNS_TYPE_CNAME, a_result->answer_ttls[i],
                       rd, a_result->rdata_len[i]);
            continue;
        }
        if (a_result->answer_types[i] != DNS_TYPE_A || a_result->rdata_len[i] != 4)
            continue;
        if (t_pol_filter && !policy_filter_keeps(t_pol_filter, AF_INET, rd))
            continue;
        uint8_t synth[16];
        dns64_synthesize(g_cfg.dns64_prefix, rd, synth);
        result_add(result, result_name(a_result, i), DNS_TYPE_AAAA, a_result->answer_ttls[i], synth,
                   sizeof(synth));
    }
    result->cut |= a_result->cut;
}

/*
 * dns64_maybe_synthesize — called only from the outer dns_resolve() wrapper,
 * only for qtype==AAAA, only on the top-level query (not CNAME-hop or
 * search-domain recursion, which already resolve through dns_resolve_core
 * directly). On a genuine NODATA (name exists, no AAAA), looks up A for the
 * same name and, if any exist, synthesizes AAAA answers in their place.
 */
static void dns64_maybe_synthesize(const char *qname, uint16_t qtype, resolve_result_t *result,
                                   int rc) {
    if (!g_cfg.dns64_enabled || qtype != DNS_TYPE_AAAA)
        return;
    if (rc != 0 || result->rcode != 0 /* NOERROR */ || result->ancount != 0)
        return; /* not a genuine NODATA — nothing to synthesize over */
    /* RFC 6147 §3 / §5.5: never synthesize over a validated (SECURE) denial
     * as if it were authentic — that's the classic DNS64×DNSSEC gotcha the
     * plan explicitly calls out. */
    if (result->dnssec_status == (int) DNSSEC_SECURE)
        return;
    if (dns64_excluded(qname))
        return;
    resolve_result_t a_result;
    memset(&a_result, 0, sizeof(a_result));
    if (dns_resolve_core(qname, DNS_TYPE_A, &a_result) != 0 || a_result.ancount == 0)
        return;
    dns64_synthesize_from_a(&a_result, result);
}

/* Public entry point: dns_resolve_core plus RFC 6147 DNS64 synthesis on top.
 * Kept separate from the core so CNAME-hop and search-domain recursion
 * (which call dns_resolve_core directly) don't each re-run synthesis. */
static int dns_resolve(const char *qname_in, uint16_t qtype, resolve_result_t *result) {
    int rc = dns_resolve_core(qname_in, qtype, result);
    if (rc >= 0)
        dns64_maybe_synthesize(qname_in, qtype, result, rc);
    return result->cut ? -1 : rc; /* part of an answer would pass for all of it */
}

/*
 * Maps a dns_resolve() failure code to an RFC 8914 Extended DNS Error so a
 * stub client that sent EDNS learns *why* an answer is SERVFAIL, rather than
 * just that it is. Only meaningful for rc<0 (success codes never call this).
 */
static void ede_for_resolve_failure(int rc, int *ede_code, const char **ede_text) {
    if (rc == -2) {
        *ede_code = t_bogus_ede ? t_bogus_ede : EDE_DNSSEC_BOGUS;
        *ede_text = "DNSSEC validation failed";
    } else {
        *ede_code = EDE_NETWORK_ERROR;
        *ede_text = "No response from upstream";
    }
}

/* =========================================================================
 * RFC 9462 DDR — Discovery of Designated Resolvers
 *
 * If resolverd's own DoT listener is configured (dot_server_init below), a
 * client already talking to us in the clear can ask this same resolver
 * "do you also offer encrypted transport?" by querying _dns.resolver.arpa
 * SVCB. Precomputed once at startup — see dot_server_init — reused by every
 * matching query, per RFC 9460 wire form (SvcPriority | TargetName |
 * SvcParams), built via libdnswire's svcb_present_to_tlv/svcb_tlv_to_wire
 * (the same encoder dnsd uses for zone SVCB records — no second copy).
 * ======================================================================= */
#define DDR_OWNER "_dns.resolver.arpa"
#define DDR_TTL 300u
#define DDR_MAX_RECORDS 3 /* DoT, HTTP/3, HTTP/2 */
#define DDR_PLAIN_UDP 512
static struct {
    uint8_t rdata[512];
    int len;
} g_ddr[DDR_MAX_RECORDS];
static int g_ddr_count = 0;

/* Add one record, built by the encoder dnsd's zone data uses. */
static void ddr_add(const char *present) {
    uint8_t tlv[512];
    if (g_ddr_count >= DDR_MAX_RECORDS)
        return;
    int tl = svcb_present_to_tlv_at(DDR_OWNER, present, tlv, sizeof(tlv));
    int n = tl > 0 ? svcb_tlv_to_wire(tlv, tl, g_ddr[g_ddr_count].rdata,
                                      sizeof(g_ddr[g_ddr_count].rdata))
                   : -1;
    if (n <= 0) {
        fprintf(stderr, "[ddr] could not build the SVCB record '%s'\n", present);
        return;
    }
    g_ddr[g_ddr_count++].len = n;
}

/* 1 if the decision means this query gets no records. */
static int policy_stops(const pol_decision_t *d, int is_tcp) {
    return d->not_ready || d->action == POL_REFUSE || d->action == POL_DROP ||
           d->action == POL_NXDOMAIN || d->action == POL_NODATA ||
           (d->action == POL_TCP && !is_tcp);
}

/* The reply for a query the response policy stops; `off` is the end of the
 * question already in `resp`. Returns its length, or -1 for no reply. */
static int policy_response(const uint8_t *pkt, int plen, int is_tcp, uint8_t *resp, int off,
                           int cap, uint16_t flags, const pol_decision_t *d) {
    if (!d->not_ready && d->action == POL_DROP)
        return -1;
    dns_hdr_t *rh = (dns_hdr_t *) resp;
    int ede = d->ede;
    if (d->not_ready) {
        flags |= 2; /* SERVFAIL */
    } else if (d->action == POL_REFUSE) {
        flags |= 5;
        if (ede < 0)
            ede = POL_EDE_PROHIBITED;
    } else if (d->action == POL_NXDOMAIN || d->action == POL_NODATA) {
        flags |= d->action == POL_NXDOMAIN ? 3 : 0;
        if (ede < 0)
            ede = POL_EDE_BLOCKED;
    } else {
        flags |= DNS_TC; /* POL_TCP */
    }
    rh->flags = htons(flags);
    rh->ancount = rh->nscount = rh->arcount = 0;
    edns_info_t ei;
    edns_parse(pkt, plen, &ei);
    if (ei.present) {
        int end = edns_append_opt(resp, off, cap, is_tcp, ei.do_bit, 0, &ei, NULL, NULL, ede, NULL,
                                  -1, 0, NULL, 0, 0, 0, 0);
        if (end > off) {
            off = end;
            rh->arcount = htons(1);
        }
    }
    return off;
}

/*
 * build_dns_response — resolve the query in pkt[0..plen) and build a
 * complete response (header, question, answers, EDE) into resp[0..cap).
 * Shared by the plain-UDP, plain-TCP, and DoT response paths so the
 * per-type rdata encoding and EDE-attachment logic exists in exactly one
 * place. Returns the response length, or -1 if the query is malformed
 * enough that nothing should be sent back at all.
 */
/* May the answer be called authentic (RFC 4035 3.2.3)? All of it is validated, and nobody has
 * changed it here. */
static int result_authentic(const resolve_result_t *r) {
    if (r->dnssec_status != (int) DNSSEC_SECURE || r->no_ad)
        return 0;
    /* DNSKEYs without a signature are let through beside an answer, as key material */
    for (int i = 0; i < r->ancount; i++) {
        int sig = r->answer_types[i] != DNS_TYPE_DNSKEY;
        for (int j = 0; j < r->ancount && !sig; j++)
            sig = r->answer_types[j] == DNS_TYPE_RRSIG && r->rdata_len[j] > 2 &&
                  get16(r->rdata, r->rdata_off[j]) == DNS_TYPE_DNSKEY &&
                  strcasecmp(result_name(r, i), result_name(r, j)) == 0;
        if (!sig)
            return 0;
    }
    return 1;
}

static int build_dns_response(const uint8_t *pkt, int plen, int is_tcp, const client_addr_t *client,
                              int relayed, const uint8_t *token, uint8_t *resp, int cap) {
    if (plen < 12)
        return -1;
    const dns_hdr_t *qh = (const dns_hdr_t *) pkt;
    if (ntohs(qh->flags) & DNS_QR)
        return -1; /* ignore responses */
    if (ntohs(qh->qdcount) != 1)
        return -1;
    char qname[256] = {0};
    int after = name_from_wire(pkt, plen, 12, qname, sizeof(qname));
    if (after < 0 || after + 3 >= plen)
        return -1;
    uint16_t qtype = get16(pkt, after);

    memset(resp, 0, 12);
    dns_hdr_t *rh = (dns_hdr_t *) resp;
    rh->id = qh->id;
    uint16_t flags = DNS_QR | DNS_RA | (ntohs(qh->flags) & (DNS_RD | DNS_CD));
    rh->qdcount = htons(1);
    int off = 12;
    int qsec = after - 12 + 4;
    if (off + qsec < cap) {
        memcpy(resp + off, pkt + 12, qsec);
        off += qsec;
    }
    int ancount = 0;

    if (g_ddr_count > 0 && qtype == DNS_TYPE_SVCB && !strcasecmp(qname, DDR_OWNER)) {
        /* Answer the discovery query directly — never touches dns_resolve,
         * the cache, or an upstream; this is data about resolverd itself. */
        rh->flags = htons(flags | 0 /* NOERROR */);
        rh->arcount = 0;
        int question_end = off;
        for (int i = 0; i < g_ddr_count; i++) {
            int n = name_to_wire(qname, resp + off, cap - off);
            if (n <= 0 || off + n + 10 + g_ddr[i].len > cap)
                break;
            off += n;
            put16(resp, off, DNS_TYPE_SVCB);
            off += 2;
            put16(resp, off, DNS_CLASS_IN);
            off += 2;
            put32(resp, off, DDR_TTL);
            off += 4;
            put16(resp, off, (uint16_t) g_ddr[i].len);
            off += 2;
            memcpy(resp + off, g_ddr[i].rdata, (size_t) g_ddr[i].len);
            off += g_ddr[i].len;
            ancount++;
        }
        /* Several records can outgrow a datagram: send the client to TCP. */
        edns_info_t ei;
        edns_parse(pkt, plen, &ei);
        int limit = ei.present && ei.max_udp > DDR_PLAIN_UDP ? ei.max_udp : DDR_PLAIN_UDP;
        if (!is_tcp && off > limit) {
            rh->flags = htons(flags | DNS_TC);
            off = question_end;
            ancount = 0;
        }
        rh->ancount = htons((uint16_t) ancount);
        return off;
    }

    /* Response policy (CLAUDE-policy.md Add 4): a stopped query goes no
     * further, so it causes no upstream query. There are no server cookies
     * here, so only TCP, TLS and a PROXY header prove an address. */
    pol_decision_t pd;
    memset(&pd, 0, sizeof(pd));
    int pol = 0;
    int qend = off;
    if (pol_live_enabled()) {
        pol_client_t c;
        memset(&c, 0, sizeof(c));
        c.addr = *client;
        c.verified = is_tcp || relayed;
        c.token = token;
        pol = pol_live_eval(&c, qname, qtype, 1, &pd);
        if (pol && policy_stops(&pd, is_tcp)) {
            int n = policy_response(pkt, plen, is_tcp, resp, qend, cap, flags, &pd);
            pol_live_release(&pd);
            return n;
        }
    }

    resolve_result_t result;
    memset(&result, 0, sizeof(result));
    t_pol_filter = pol && pd.action == POL_FILTER ? pd.filter : NULL;
    int rc = dns_resolve(qname, qtype, &result);
    t_pol_filter = NULL;
    rh->flags = htons(flags | (uint16_t) (rc < 0 ? 2 /* SERVFAIL */ : result.rcode));

    edns_info_t req_ei;
    edns_parse(pkt, plen, &req_ei);
    /* Append answer RRs, all or none. Signatures only for a client that asks for them (RFC
     * 3225 section 3). */
    int want_sigs = req_ei.do_bit || qtype == DNS_TYPE_RRSIG || qtype == DNS_TYPE_ANY;
    int fits = 1;
    for (int i = 0; rc >= 0 && fits && i < result.ancount; i++) {
        int rdlen = result.rdata_len[i], n = 2;
        if (result.answer_types[i] == DNS_TYPE_RRSIG && !want_sigs)
            continue;
        if (off + 2 <= cap && strcasecmp(result_name(&result, i), qname) == 0)
            put16(resp, off, 0xC000 | 12); /* the name in the question */
        else
            n = name_to_wire(result_name(&result, i), resp + off, cap - off);
        if (n <= 0 || off + n + 10 + rdlen > cap) {
            fits = 0;
            break;
        }
        off += n;
        put16(resp, off, result.answer_types[i]);
        put16(resp, off + 2, DNS_CLASS_IN);
        put32(resp, off + 4, result.answer_ttls[i]);
        put16(resp, off + 8, (uint16_t) rdlen);
        memcpy(resp + off + 10, result.rdata + result.rdata_off[i], (size_t) rdlen);
        off += 10 + rdlen;
        ancount++;
    }
    if (!fits) {
        off = qend;
        ancount = 0;
        rh->flags = htons(flags | (is_tcp ? 2 /* SERVFAIL */ : DNS_TC));
    }
    rh->ancount = htons((uint16_t) ancount);
    /* Policy acts on the resolved answer; the cache stays unfiltered. CNAME
     * targets can still stop the query here. */
    int whole = off; /* as it was validated */
    if (pol && pol_live_wants_answer(&pd)) {
        if (pol_live_answer(&pd, resp, &off, cap) != 0) {
            pd.not_ready = 1; /* cannot be filtered, so must not be sent */
            pd.ede = -1;
        }
        if (policy_stops(&pd, is_tcp)) {
            int n = policy_response(pkt, plen, is_tcp, resp, qend, cap, flags, &pd);
            pol_live_release(&pd);
            return n;
        }
    }
    if (pol)
        pol_live_release(&pd);
    /* RFC 8914: tell an EDNS-speaking client why a failed resolution is
     * SERVFAIL. Only attach an OPT record at all if the client sent one. */
    int arcount = 0;
    /* RFC 2181 9 and RFC 6891 6.2.5: what the client cannot take over UDP is not sent, and
     * the TC bit sends it to TCP. The OPT record below is at most this long. */
    int limit = req_ei.present && req_ei.max_udp > 512 ? req_ei.max_udp : 512;
    if (limit > EDNS_MAX_UDP)
        limit = EDNS_MAX_UDP;
    if (!is_tcp && off + (req_ei.present ? 11 : 0) > limit) {
        rh->flags = htons(ntohs(rh->flags) | DNS_TC);
        rh->ancount = 0;
        off = qend;
    }
    /* RFC 6840 5.8: for a client that set DO or AD. */
    if (rc >= 0 && off == whole && !(ntohs(rh->flags) & DNS_TC) && fits &&
        (req_ei.do_bit || (ntohs(qh->flags) & DNS_AD)) && result_authentic(&result))
        rh->flags = htons(ntohs(rh->flags) | DNS_AD);
    if (req_ei.present) {
        int ede_code = -1;
        const char *ede_text = NULL;
        if (rc < 0)
            ede_for_resolve_failure(rc, &ede_code, &ede_text);
        int new_off = edns_append_opt(resp, off, cap, is_tcp, req_ei.do_bit, 0, &req_ei, NULL, NULL,
                                      ede_code, ede_text, -1, 0, NULL, 0, 0, 0, 0);
        if (new_off > off) {
            off = new_off;
            arcount = 1;
        }
    }
    rh->arcount = htons((uint16_t) arcount);
    return off;
}

/* =========================================================================
 * Proxy mode: listen on local UDP, forward, respond from cache
 * ======================================================================= */
/* CSA-AUTH-007: REFUSED (header + question) for a client outside
 * g_cfg.client_allow. Returns the response length, or -1 to stay silent. */
static int acl_refused_response(const uint8_t *pkt, int plen, uint8_t *resp, int cap) {
    if (plen < 12 || (pkt[2] & 0x80))
        return -1; /* not a query */
    char qn[256];
    int qa = name_from_wire(pkt, plen, 12, qn, sizeof(qn));
    int qend = (qa > 0 && qa + 4 <= plen && get16(pkt, 4) == 1) ? qa + 4 : 12;
    if (qend > cap)
        return -1;
    memcpy(resp, pkt, (size_t) qend);
    resp[2] = (uint8_t) (0x80 | (pkt[2] & 0x79)); /* QR, keep opcode + RD */
    resp[3] = 5;                                  /* RA=0, RCODE REFUSED */
    put16(resp, 4, qend > 12 ? 1 : 0);
    put16(resp, 6, 0);
    put16(resp, 8, 0);
    put16(resp, 10, 0);
    return qend;
}

/* The token hash a relay vouched for with query q, or 0. */
static int relayed_token(const uint8_t *hdr, int hl, const uint8_t *q, int qlen,
                         uint8_t token[PROXY_ID_HASH_LEN]) {
    uint8_t key[PROXY_ID_KEY_MAX];
    int kl = hl > 0 && pol_live_enabled() ? pol_live_token_key(key) : 0;
    return kl && proxy_v2_identity(hdr, hl, q, qlen, key, kl, (uint64_t) time(NULL), token);
}

/* RESOLVERD_ALLOW, with one exception (CLAUDE-policy.md Add 4): a token a relay
 * vouched for and the active policy names, so that a roaming device is served
 * from any address. */
static int client_admitted(const client_addr_t *ca, const uint8_t *token) {
    return acl_allows(g_cfg.client_allow, ca) || (token && pol_live_has_token(token));
}

static void proxy_handle(int srv_fd, int relay, const uint8_t *pkt, int plen,
                         const struct sockaddr *src, socklen_t srclen) {
    uint8_t resp[DNS_BUF * 2];
    /* A loopback relay names its client in a PROXY v2 header; the ACL judges
     * that client, the reply goes back to the relay. A header is read only on a
     * listener that is for relays. */
    client_addr_t ca;
    const uint8_t *wire = pkt;
    if (!relay)
        client_from_sockaddr(&ca, src);
    else if (proxy_v2_resolve_dgram(&pkt, &plen, src, &ca, 1) != 0)
        return;
    uint8_t hash[PROXY_ID_HASH_LEN];
    const uint8_t *token = relayed_token(wire, (int) (pkt - wire), pkt, plen, hash) ? hash : NULL;
    if (!client_admitted(&ca, token)) {
        int r = acl_refused_response(pkt, plen, resp, (int) sizeof(resp));
        if (r > 0)
            sendto(srv_fd, resp, r, 0, src, srclen);
        return;
    }
    int off = build_dns_response(pkt, plen, 0 /* is_tcp */, &ca, pkt != wire, token, resp,
                                 (int) sizeof(resp));
    if (off < 0)
        return;
    sendto(srv_fd, resp, off, 0, src, srclen);
}

/* =========================================================================
 * UDP worker pool
 *
 * UDP queries used to be resolved inline in proxy_run's select() loop: one
 * slow upstream lookup stalled EVERY client — including pure cache hits —
 * for its full round-trip (measured as a perfect per-query staircase under
 * concurrent misses). The loop now only receives and enqueues; a fixed pool
 * of workers (RESOLVERD_UDP_WORKERS, default 8) resolves and replies.
 * Concurrent sendto() on the shared listener fd is safe: UDP datagrams are
 * atomic. Queue-full drops the packet (the client retries, as with any lost
 * UDP datagram) and counts it in g_stat_udp_dropped.
 * ======================================================================= */
#define UDP_WORKERS_DEFAULT 8
#define UDP_WORKERS_MAX 64
#define UDP_QUEUE_LEN 256
typedef struct {
    int srv_fd;
    int relay;
    int plen;
    socklen_t srclen;
    struct sockaddr_storage src;
    uint8_t pkt[DNS_BUF];
} udp_job_t;
static udp_job_t g_udp_queue[UDP_QUEUE_LEN];
static int g_udp_head = 0;
static int g_udp_count = 0;
static pthread_mutex_t g_udp_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_udp_cond = PTHREAD_COND_INITIALIZER;

static void *udp_worker(void *arg) {
    (void) arg;
    /* Per-worker job copy: the queue slot is released before the (long)
     * resolve so the ring never blocks on a slow worker. */
    udp_job_t job;
    for (;;) {
        pthread_mutex_lock(&g_udp_mutex);
        while (g_udp_count == 0)
            pthread_cond_wait(&g_udp_cond, &g_udp_mutex);
        job = g_udp_queue[g_udp_head];
        g_udp_head = (g_udp_head + 1) % UDP_QUEUE_LEN;
        g_udp_count--;
        pthread_mutex_unlock(&g_udp_mutex);
        proxy_handle(job.srv_fd, job.relay, job.pkt, job.plen, (struct sockaddr *) &job.src,
                     job.srclen);
    }
    return NULL;
}

static void udp_enqueue(int srv_fd, int relay, const uint8_t *pkt, int plen,
                        const struct sockaddr *src, socklen_t srclen) {
    if (plen <= 0 || plen > (int) sizeof(g_udp_queue[0].pkt))
        return;
    if (srclen > (socklen_t) sizeof(struct sockaddr_storage))
        return;
    pthread_mutex_lock(&g_udp_mutex);
    if (g_udp_count == UDP_QUEUE_LEN) {
        pthread_mutex_unlock(&g_udp_mutex);
        STAT_INC(g_stat_udp_dropped);
        return;
    }
    udp_job_t *slot = &g_udp_queue[(g_udp_head + g_udp_count) % UDP_QUEUE_LEN];
    slot->srv_fd = srv_fd;
    slot->relay = relay;
    slot->plen = plen;
    slot->srclen = srclen;
    memcpy(&slot->src, src, srclen);
    memcpy(slot->pkt, pkt, (size_t) plen);
    g_udp_count++;
    pthread_cond_signal(&g_udp_cond);
    pthread_mutex_unlock(&g_udp_mutex);
}

static void udp_workers_start(int n) {
    if (n < 1)
        n = 1;
    if (n > UDP_WORKERS_MAX)
        n = UDP_WORKERS_MAX;
    for (int i = 0; i < n; i++) {
        pthread_t tid;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_create(&tid, &attr, udp_worker, NULL);
        pthread_attr_destroy(&attr);
    }
}

/* proxy_handle_tcp — serve one DNS-over-TCP session (2-byte length-framing) */
static void proxy_handle_tcp(int cfd, int relay) {
    uint8_t lb[2];
    int got = 0;
    struct timeval tv = {.tv_sec = 5};
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    if (getpeername(cfd, (struct sockaddr *) &ss, &sl) != 0)
        goto done;
    client_addr_t ca;
    client_from_sockaddr(&ca, (struct sockaddr *) &ss);
    uint8_t ph[PROXY_V2_MAX_HDR];
    int phl = 0;
    if (relay && proxy_v2_resolve_stream_hdr(cfd, &ca, 1, ph, &phl) != 0)
        goto done;
    while (got < 2) {
        int n = (int) recv(cfd, lb + got, 2 - got, 0);
        if (n <= 0)
            goto done;
        got += n;
    }
    int qlen = (lb[0] << 8) | lb[1];
    if (qlen < 12 || qlen > DNS_BUF)
        goto done;
    uint8_t pkt[DNS_BUF];
    got = 0;
    while (got < qlen) {
        int n = (int) recv(cfd, pkt + got, qlen - got, 0);
        if (n <= 0)
            goto done;
        got += n;
    }
    /* Resolve and send back over TCP */
    if (pkt[2] & 0x80)
        goto done; /* ignore responses */
    uint8_t resp[DNS_BUF * 2];
    uint8_t hash[PROXY_ID_HASH_LEN];
    const uint8_t *token = relayed_token(ph, phl, pkt, qlen, hash) ? hash : NULL;
    int off = client_admitted(&ca, token)
                  ? build_dns_response(pkt, qlen, 1 /* is_tcp */, &ca, phl > 0, token, resp,
                                       (int) sizeof(resp))
                  : acl_refused_response(pkt, qlen, resp, (int) sizeof(resp));
    if (off < 0)
        goto done;
    /* Send with 2-byte length prefix */
    uint8_t hdr[2];
    hdr[0] = off >> 8;
    hdr[1] = off & 0xFF;
    send(cfd, hdr, 2, MSG_NOSIGNAL);
    send(cfd, resp, off, MSG_NOSIGNAL);
done:
    close(cfd);
}

typedef struct {
    int cfd;
    int relay; /* a PROXY header from loopback names the client */
} tcp_client_arg_t;
static void *tcp_client_thread(void *arg) {
    tcp_client_arg_t *a = (tcp_client_arg_t *) arg;
    int cfd = a->cfd;
    int relay = a->relay;
    free(a);
    proxy_handle_tcp(cfd, relay);
    return NULL;
}

/* proxy_handle_dot — serve one DoT (RFC 7858) session: TLS handshake, then
 * the same 2-byte length-prefixed framing as plain DNS-over-TCP, just
 * inside the TLS record layer. One query per connection, matching
 * proxy_handle_tcp's existing simplification (no pipelining). */
static void proxy_handle_dot(int cfd) {
    struct timeval tv = {.tv_sec = 5};
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    SSL *ssl = SSL_new(g_dot_server_ctx);
    if (!ssl) {
        close(cfd);
        return;
    }
    SSL_set_fd(ssl, cfd);
    if (SSL_accept(ssl) <= 0)
        goto done;
    {
        uint8_t lb[2];
        int got = 0;
        while (got < 2) {
            int n = SSL_read(ssl, lb + got, 2 - got);
            if (n <= 0)
                goto done;
            got += n;
        }
        int qlen = (lb[0] << 8) | lb[1];
        if (qlen < 12 || qlen > DNS_BUF)
            goto done;
        uint8_t pkt[DNS_BUF];
        got = 0;
        while (got < qlen) {
            int n = SSL_read(ssl, pkt + got, qlen - got);
            if (n <= 0)
                goto done;
            got += n;
        }
        if (pkt[2] & 0x80)
            goto done; /* ignore responses */
        uint8_t resp[DNS_BUF * 2];
        struct sockaddr_storage ss;
        socklen_t sl = sizeof(ss);
        if (getpeername(cfd, (struct sockaddr *) &ss, &sl) != 0)
            goto done;
        client_addr_t ca;
        client_from_sockaddr(&ca, (struct sockaddr *) &ss);
        int off = acl_allows(g_cfg.client_allow, &ca)
                      ? build_dns_response(pkt, qlen, 1 /* is_tcp */, &ca, 0, NULL, resp,
                                           (int) sizeof(resp))
                      : acl_refused_response(pkt, qlen, resp, (int) sizeof(resp));
        if (off < 0)
            goto done;
        uint8_t hdr[2] = {(uint8_t) (off >> 8), (uint8_t) (off & 0xFF)};
        SSL_write(ssl, hdr, 2);
        SSL_write(ssl, resp, off);
    }
done:
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(cfd);
}

static void *dot_client_thread(void *arg) {
    tcp_client_arg_t *a = (tcp_client_arg_t *) arg;
    int cfd = a->cfd;
    free(a);
    proxy_handle_dot(cfd);
    return NULL;
}

static void apply_sandbox(void); /* defined below; drops privs + seccomp post-bind */
static void resolverd_log(int level, const char *fmt, ...);

static const char *getenv_or(const char *key, const char *def) {
    const char *v = getenv(key);
    return v && v[0] ? v : def;
}

/* ── Listeners (CLAUDE-anycast.md Add 3) ────────────────────────────────────
 * Without RESOLVERD_LISTEN: the wildcard sockets of before. With it: LISTEN_PORT
 * on 127.0.0.1 only, for apid and doh3d (a PROXY header is read there and nowhere
 * else), RESOLVERD_SERVICE_PORT (53) on each listed address, and DoT there. */
typedef enum { L_UDP, L_TCP, L_DOT } listener_kind_t;

typedef struct {
    int fd;
    listener_kind_t kind;
    int relay;
} listener_t;

#define LISTENERS_MAX (3 * SVC_ADDR_MAX + 8)
#define SERVICE_PORT_DEFAULT "53"

static listener_t g_listeners[LISTENERS_MAX];
static int g_nlisteners = 0;

static void listener_add(int fd, listener_kind_t kind, int relay) {
    if (g_nlisteners >= LISTENERS_MAX) { /* cannot happen: the list is bounded */
        close(fd);
        return;
    }
    g_listeners[g_nlisteners++] = (listener_t) {.fd = fd, .kind = kind, .relay = relay};
}

/* A socket on the wildcard address, with the options it always had; a failure
 * is not fatal by itself. */
static void listen_wildcard(int family, listener_kind_t kind, int port, const char *what) {
    const int one = 1;
    int type = kind == L_UDP ? SOCK_DGRAM : SOCK_STREAM;
    int s = socket(family, type, 0);
    if (s < 0)
        return;
    struct sockaddr_storage ss;
    socklen_t len;
    memset(&ss, 0, sizeof(ss));
    ss.ss_family = (sa_family_t) family;
    if (family == AF_INET6) {
        ((struct sockaddr_in6 *) &ss)->sin6_port = htons((uint16_t) port);
        len = sizeof(struct sockaddr_in6);
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    } else {
        ((struct sockaddr_in *) &ss)->sin_port = htons((uint16_t) port);
        len = sizeof(struct sockaddr_in);
    }
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(s, (struct sockaddr *) &ss, len) < 0 || (type == SOCK_STREAM && listen(s, 32) < 0)) {
        fprintf(stderr, "[proxy] %s %s port %d: %s (non-fatal)\n",
                family == AF_INET6 ? "IPv6" : "IPv4", what, port, strerror(errno));
        close(s);
        return;
    }
    listener_add(s, kind, 1);
    printf("[proxy] Listening: %s %s :%d\n", family == AF_INET6 ? "IPv6" : "IPv4", what, port);
}

/* A socket on one address. It is needed: exits if it cannot be had. */
static void listen_address(const svc_addr_t *a, int port, listener_kind_t kind, int relay) {
    const char *what = "";
    int fd = svc_bind(a, port, kind == L_UDP ? SOCK_DGRAM : SOCK_STREAM, 32, 0, &what);
    if (fd < 0) {
        int e = errno;
        char text[INET6_ADDRSTRLEN];
        fprintf(stderr, "[proxy] FATAL: cannot listen on %s port %d/%s (%s): %s\n",
                svc_addr_text(a, text), port, kind == L_UDP ? "udp" : "tcp", what, strerror(e));
        exit(1);
    }
    listener_add(fd, kind, relay);
}

static void listeners_open(void) {
    svc_addr_t list[SVC_ADDR_MAX];
    int n = svc_listen_load("RESOLVERD_LISTEN", "RESOLVERD_LISTEN", NULL, list, SVC_ADDR_MAX,
                            resolverd_log);
    if (n < 0)
        exit(1);
    if (n == 0) {
        listen_wildcard(AF_INET, L_UDP, g_cfg.listen_port, "UDP");
        listen_wildcard(AF_INET6, L_UDP, g_cfg.listen_port, "UDP");
        if (g_nlisteners == 0) {
            fprintf(stderr, "[proxy] No sockets available\n");
            exit(1);
        }
        if (g_cfg.listen_tcp) {
            listen_wildcard(AF_INET, L_TCP, g_cfg.listen_port, "TCP");
            listen_wildcard(AF_INET6, L_TCP, g_cfg.listen_port, "TCP");
        }
        /* DoT only when dot_server_init() built a context: a client must never
         * be pointed at an encrypted endpoint that does not exist. */
        if (g_dot_server_ctx) {
            listen_wildcard(AF_INET, L_DOT, g_cfg.dot_server_port, "DoT");
            listen_wildcard(AF_INET6, L_DOT, g_cfg.dot_server_port, "DoT");
        }
        return;
    }
    const char *pv = getenv_or("RESOLVERD_SERVICE_PORT", SERVICE_PORT_DEFAULT);
    char *end = NULL;
    long port = strtol(pv, &end, 10);
    if (*end || port < 1 || port > 65535) {
        fprintf(stderr, "[proxy] FATAL: RESOLVERD_SERVICE_PORT \"%s\" is not a port\n", pv);
        exit(1);
    }
    for (int i = 0; i < n; i++)
        if (svc_addr_is_loopback(&list[i])) {
            char text[INET6_ADDRSTRLEN];
            fprintf(stderr,
                    "[proxy] FATAL: %s is a loopback address: 127.0.0.1 is listened on already "
                    "(port %d)\n",
                    svc_addr_text(&list[i], text), g_cfg.listen_port);
            exit(1);
        }
    svc_addr_t lo = {.family = AF_INET};
    lo.u.v4.s_addr = htonl(INADDR_LOOPBACK);
    listen_address(&lo, g_cfg.listen_port, L_UDP, 1);
    if (g_cfg.listen_tcp)
        listen_address(&lo, g_cfg.listen_port, L_TCP, 1);
    printf("[proxy] Listening: 127.0.0.1 port %d, for the relays\n", g_cfg.listen_port);
    for (int i = 0; i < n; i++) {
        char text[INET6_ADDRSTRLEN];
        listen_address(&list[i], (int) port, L_UDP, 0);
        if (g_cfg.listen_tcp)
            listen_address(&list[i], (int) port, L_TCP, 0);
        if (g_dot_server_ctx)
            listen_address(&list[i], g_cfg.dot_server_port, L_DOT, 0);
        printf("[proxy] Listening: %s port %ld\n", svc_addr_text(&list[i], text), port);
    }
}

/* Accept one stream connection and hand it to a thread of its own. */
static void stream_serve(const listener_t *l) {
    int cfd = accept(l->fd, NULL, NULL);
    if (cfd < 0)
        return;
    tcp_client_arg_t *ta = malloc(sizeof(*ta));
    if (!ta) {
        close(cfd); /* fail closed: drop the connection */
        return;
    }
    ta->cfd = cfd;
    ta->relay = l->relay;
    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&tid, &attr, l->kind == L_DOT ? dot_client_thread : tcp_client_thread, ta) !=
        0) {
        close(cfd);
        free(ta);
    }
    pthread_attr_destroy(&attr);
}

static void *proxy_run(void *arg) {
    (void) arg;
    const char *proto_label = g_cfg.proto == PROTO_DOT   ? "DoT"
                              : g_cfg.proto == PROTO_DOH ? "DoH"
                              : g_cfg.proto == PROTO_TCP ? "TCP"
                                                         : "UDP";

    listeners_open();
    printf("        → %s:%d + %d upstream(s) (%s)\n", g_cfg.upstream_host[0],
           g_cfg.upstream_port[0], g_cfg.upstream_count, proto_label);
    if (g_dot_server_ctx)
        printf("[proxy] DoT (RFC 7858) on port %d  DDR adn=%s\n", g_cfg.dot_server_port,
               g_cfg.dot_server_adn);

    /* All listeners are bound. Drop root, confine the filesystem, and install the
     * syscall filter before the loop touches untrusted query/response bytes. */
    if (g_cfg.valkey_enabled) {
        /* the location databases are opened while their paths can be seen */
        char country[1024] = "";
        char asn[1024] = "";
        vk_get("config:policy_geo_country_db", country, sizeof(country));
        vk_get("config:policy_geo_asn_db", asn, sizeof(asn));
        pol_live_geo_preload(country, asn, resolverd_log);
    }
    apply_sandbox();

    /* Loaded before any query is served, then kept current by a thread of its
     * own. It comes from Valkey, so --no-valkey means no policy. */
    if (g_cfg.valkey_enabled) {
        pol_live_cfg_t pc = {"resolverd", g_cfg.valkey_host, g_cfg.valkey_port, g_cfg.valkey_pass,
                             resolverd_log};
        pol_live_start(&pc);
    }

    /* The embedded cache store opens after the sandbox: the path is
     * interpreted post-chroot and its files are created as the privdrop
     * user, so checkpoint's rename/reopen keeps working confined. */
    pog_cache_open();

    /* Every worker — UDP pool, async cache writer, prefetcher — starts after
     * the sandbox so it inherits the dropped privileges, the confined
     * filesystem and the syscall filter (CSA-SBX-001). */
    vkw_start();
    prefetch_start();
    learn_start(1);
    udp_workers_start(g_cfg.udp_workers);

    struct pollfd fds[LISTENERS_MAX];
    for (int i = 0; i < g_nlisteners; i++) {
        fds[i].fd = g_listeners[i].fd;
        fds[i].events = POLLIN;
        fds[i].revents = 0;
    }
    uint8_t buf[DNS_BUF];
    for (;;) {
        int r = poll(fds, (nfds_t) g_nlisteners, 30000);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            perror("poll");
            break;
        }
        if (r == 0)
            continue;
        for (int i = 0; i < g_nlisteners; i++) {
            const listener_t *l = &g_listeners[i];
            if (!fds[i].revents)
                continue;
            if (l->kind != L_UDP) {
                stream_serve(l);
                continue;
            }
            struct sockaddr_storage src;
            socklen_t sl = sizeof(src);
            ssize_t n = recvfrom(l->fd, buf, sizeof(buf), 0, (struct sockaddr *) &src, &sl);
            if (n > 0)
                udp_enqueue(l->fd, l->relay, buf, (int) n, (struct sockaddr *) &src, sl);
        }
    }
    for (int i = 0; i < g_nlisteners; i++)
        close(g_listeners[i].fd);
    return NULL;
}

/* =========================================================================
 * Configuration loading
 * ======================================================================= */
static void config_load_env(void) {
    safe_strcpy(g_cfg.upstream_host[0], getenv_or("UPSTREAM_HOST", "127.0.0.1"),
                sizeof(g_cfg.upstream_host[0]));
    g_cfg.upstream_port[0] = atoi(getenv_or("UPSTREAM_PORT", "5353"));
    g_cfg.upstream_proto[0] = PROTO_UDP; /* overridden below by UPSTREAM_PROTO */
    g_cfg.upstream_count = 1;
    /* Parse UPSTREAM_FALLBACKS: comma-separated host:port[:proto] */
    const char *fallbacks = getenv_or("UPSTREAM_FALLBACKS", "");
    if (fallbacks[0]) {
        char fb[512];
        safe_strcpy(fb, fallbacks, sizeof(fb));
        char *sp5 = NULL;
        char *tok = strtok_r(fb, ",", &sp5);
        while (tok && g_cfg.upstream_count < MAX_UPSTREAMS) {
            int idx = g_cfg.upstream_count;
            /* format: host:port[:udp|tcp|dot] */
            char h[256] = "";
            int p = 5353;
            char pr[8] = "udp";
            char *col = strchr(tok, ':');
            if (col) {
                *col = 0;
                safe_strcpy(h, tok, sizeof(h));
                char *col2 = strchr(col + 1, ':');
                if (col2) {
                    *col2 = 0;
                    p = atoi(col + 1);
                    safe_strcpy(pr, col2 + 1, sizeof(pr));
                } else
                    p = atoi(col + 1);
            } else
                safe_strcpy(h, tok, sizeof(h));
            safe_strcpy(g_cfg.upstream_host[idx], h, sizeof(g_cfg.upstream_host[idx]));
            g_cfg.upstream_port[idx] = p;
            if (!strcasecmp(pr, "dot"))
                g_cfg.upstream_proto[idx] = PROTO_DOT;
            else if (!strcasecmp(pr, "tcp"))
                g_cfg.upstream_proto[idx] = PROTO_TCP;
            else if (!strcasecmp(pr, "doh"))
                g_cfg.upstream_proto[idx] = PROTO_DOH;
            else
                g_cfg.upstream_proto[idx] = PROTO_UDP;
            g_cfg.upstream_count++;
            tok = strtok_r(NULL, ",", &sp5);
        }
    }
    g_cfg.listen_port = atoi(getenv_or("LISTEN_PORT", "5354"));
    const char *proto = getenv_or("UPSTREAM_PROTO", "udp");
    if (!strcasecmp(proto, "dot")) {
        g_cfg.proto = PROTO_DOT;
        g_cfg.upstream_proto[0] = PROTO_DOT;
    } else if (!strcasecmp(proto, "tcp")) {
        g_cfg.proto = PROTO_TCP;
        g_cfg.upstream_proto[0] = PROTO_TCP;
    } else if (!strcasecmp(proto, "doh")) {
        g_cfg.proto = PROTO_DOH;
        g_cfg.upstream_proto[0] = PROTO_DOH;
    } else {
        g_cfg.proto = PROTO_UDP;
        g_cfg.upstream_proto[0] = PROTO_UDP;
    }
    safe_strcpy(g_cfg.tsig_key_name, getenv_or("TSIG_KEY_NAME", ""), sizeof(g_cfg.tsig_key_name));
    const char *tsig_b64 = getenv_or("TSIG_SECRET_B64", "");
    if (tsig_b64[0])
        g_cfg.tsig_secret_len = b64std_dec(tsig_b64, g_cfg.tsig_secret, sizeof(g_cfg.tsig_secret));
    const char *ckhex = getenv_or("COOKIE_SECRET", "");
    if (ckhex[0])
        hex_dec(ckhex, g_cfg.cookie_secret, 16);
    else
        RAND_bytes(g_cfg.cookie_secret, 16);
    vkc_log = resolverd_log;
    safe_strcpy(g_cfg.valkey_host, getenv_or("VALKEY_HOST", "127.0.0.1"),
                sizeof(g_cfg.valkey_host));
    g_cfg.valkey_port = atoi(getenv_or("VALKEY_PORT", "6379"));
    safe_strcpy(g_cfg.valkey_pass, getenv_or("VALKEY_PASS", ""), sizeof(g_cfg.valkey_pass));
    g_cfg.cache_size = atoi(getenv_or("CACHE_SIZE", "8192"));
    g_cfg.cache_ttl_max = (uint32_t) atoi(getenv_or("CACHE_TTL_MAX", "3600"));
    g_cfg.cache_neg_ttl = (uint32_t) atoi(getenv_or("CACHE_NEG_TTL", "300"));
    safe_strcpy(g_cfg.dot_ca_pem, getenv_or("DOT_CA_PEM", ""), sizeof(g_cfg.dot_ca_pem));
    g_cfg.cache_neg_ttl_min = (uint32_t) atoi(getenv_or("CACHE_NEG_TTL_MIN", "1"));
    g_cfg.serve_stale_max = (uint32_t) atoi(getenv_or("SERVE_STALE_MAX", "3600"));
    g_cfg.servfail_cache_ttl = (uint32_t) atoi(getenv_or("SERVFAIL_CACHE_TTL", "30"));
    safe_strcpy(g_cfg.doh_path, getenv_or("DOH_PATH", "/dns-query"), sizeof(g_cfg.doh_path));
    g_cfg.doh_port = atoi(getenv_or("DOH_PORT", "443"));
    g_cfg.listen_tcp = atoi(getenv_or("LISTEN_TCP", "1"));
    g_cfg.dns0x20_enabled = atoi(getenv_or("DNS0X20_ENABLED", "1"));
    safe_strcpy(g_cfg.dns0x20_disable, getenv_or("DNS0X20_DISABLE", ""),
                sizeof(g_cfg.dns0x20_disable));
    g_cfg.aggressive_nsec_enabled = atoi(getenv_or("AGGRESSIVE_NSEC", "1"));
    g_cfg.dot_server_enabled = atoi(getenv_or("DOT_SERVER_ENABLED", "0"));
    g_cfg.dot_server_port = atoi(getenv_or("DOT_SERVER_PORT", "8854"));
    safe_strcpy(g_cfg.dot_server_cert_pem, getenv_or("DOT_SERVER_CERT_PEM", ""),
                sizeof(g_cfg.dot_server_cert_pem));
    safe_strcpy(g_cfg.dot_server_key_pem, getenv_or("DOT_SERVER_KEY_PEM", ""),
                sizeof(g_cfg.dot_server_key_pem));
    safe_strcpy(g_cfg.dot_server_adn, getenv_or("DOT_SERVER_ADN", ""),
                sizeof(g_cfg.dot_server_adn));
    g_cfg.dns64_enabled = atoi(getenv_or("DNS64_ENABLED", "0"));
    {
        char pfx[64];
        safe_strcpy(pfx, getenv_or("DNS64_PREFIX", "64:ff9b::/96"), sizeof(pfx));
        char *slash = strchr(pfx, '/');
        int plen = 96;
        if (slash) {
            *slash = 0;
            plen = atoi(slash + 1);
        }
        /* Only the /96 well-known-prefix form (RFC 6147 §2.2) is supported —
         * shorter prefixes interleave the IPv4 bits around a reserved byte
         * (RFC 6052 §2.2) and need a different synthesis routine. Fall back
         * to the well-known prefix rather than silently mis-synthesizing. */
        if (plen != 96 || inet_pton(AF_INET6, pfx, g_cfg.dns64_prefix) != 1) {
            if (plen != 96 && g_cfg.dns64_enabled)
                fprintf(stderr, "[dns64] only /96 prefixes are supported — falling back to the "
                                "well-known 64:ff9b::/96\n");
            inet_pton(AF_INET6, "64:ff9b::", g_cfg.dns64_prefix);
            plen = 96;
        }
        g_cfg.dns64_prefix_len = plen;
    }
    safe_strcpy(g_cfg.dns64_exclude, getenv_or("DNS64_EXCLUDE", ""), sizeof(g_cfg.dns64_exclude));
    g_cfg.udp_workers = atoi(getenv_or("RESOLVERD_UDP_WORKERS", "8"));
    safe_strcpy(g_cfg.client_allow,
                getenv_or("RESOLVERD_ALLOW", "127.0.0.0/8, ::1, 10.0.0.0/8, 172.16.0.0/12, "
                                             "192.168.0.0/16, fc00::/7"),
                sizeof(g_cfg.client_allow));
    g_cfg.dnssec_enabled = 1;
    g_cfg.mdns_enabled = 1;
    if (g_cfg.udp_workers < 1)
        g_cfg.udp_workers = 1;
    if (g_cfg.udp_workers > UDP_WORKERS_MAX)
        g_cfg.udp_workers = UDP_WORKERS_MAX;
    /* Persistent cache tier (ADR-008): valkey (default) | objectdb | none */
    {
        const char *cb = getenv_or("RESOLVERD_CACHE_BACKEND", "valkey");
        if (!strcasecmp(cb, "objectdb"))
            g_cfg.cache_backend = CACHE_BACKEND_OBJECTDB;
        else if (!strcasecmp(cb, "none"))
            g_cfg.cache_backend = CACHE_BACKEND_NONE;
        else
            g_cfg.cache_backend = CACHE_BACKEND_VALKEY;
    }
    safe_strcpy(g_cfg.cache_db_path,
                getenv_or("RESOLVERD_CACHE_DB", "/var/lib/resolverd/cache.pog"),
                sizeof(g_cfg.cache_db_path));
    g_cfg.cache_db_max = atoi(getenv_or("RESOLVERD_CACHE_DB_MAX", "32768"));
    if (g_cfg.cache_db_max < 64)
        g_cfg.cache_db_max = 64;
    /* Search domains: SEARCH_DOMAINS=domain1,domain2,... */
    g_cfg.search_domain_count = 0;
    const char *sdomains = getenv_or("SEARCH_DOMAINS", "");
    if (sdomains[0]) {
        char sd_buf[1024];
        safe_strcpy(sd_buf, sdomains, sizeof(sd_buf));
        char *sp6 = NULL;
        char *stok = strtok_r(sd_buf, ",", &sp6);
        while (stok && g_cfg.search_domain_count < MAX_SEARCH_DOMAINS) {
            safe_strcpy(g_cfg.search_domains[g_cfg.search_domain_count], stok,
                        sizeof(g_cfg.search_domains[g_cfg.search_domain_count]));
            g_cfg.search_domain_count++;
            stok = strtok_r(NULL, ",", &sp6);
        }
    }
    /* Per-domain routing: DOMAIN_ROUTES=suffix=host:port[:proto],... */
    const char *dr_env = getenv_or("DOMAIN_ROUTES", "");
    if (dr_env[0]) {
        char dr_buf[2048];
        safe_strcpy(dr_buf, dr_env, sizeof(dr_buf));
        char *sp7 = NULL;
        char *dr_tok = strtok_r(dr_buf, ",", &sp7);
        while (dr_tok) {
            parse_server_arg(dr_tok);
            dr_tok = strtok_r(NULL, ",", &sp7);
        }
    }
    /* DNSSEC trust anchors: DNSSEC_TRUST_ANCHORS=[zone=]hex,[zone=]hex,... */
    const char *ta_env = getenv_or("DNSSEC_TRUST_ANCHORS", "");
    if (ta_env[0]) {
        static char ta_buf[MAX_TRUST_ANCHORS * 330];
        safe_strcpy(ta_buf, ta_env, sizeof(ta_buf));
        char *sp8 = NULL;
        char *ta_tok = strtok_r(ta_buf, ",", &sp8);
        while (ta_tok) {
            dnssec_add_trust_anchor(ta_tok);
            ta_tok = strtok_r(NULL, ",", &sp8);
        }
    }
    safe_strcpy(g_anchor_file, getenv_or("DNSSEC_ANCHOR_FILE", ""), sizeof(g_anchor_file));
    /* Load persisted routes from Valkey: domain_route:<suffix> → host:port:proto */
    /* (called after vk is connected — deferred to first use in dns_resolve) */
    /* Try Valkey if reachable */
    g_cfg.valkey_enabled = 1;
    memset(&g_vk, 0, sizeof(g_vk));
    g_vk.fd = -1;
}

static void config_load_file(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f)
        return;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!line[0] || line[0] == '#')
            continue;
        char *eq = strchr(line, '=');
        if (!eq)
            continue;
        *eq = 0;
        char *k = line, *v = eq + 1;
        while (*v == ' ')
            v++;
        setenv(k, v, 1);
    }
    fclose(f);
    config_load_env();
}

/* =========================================================================
 * DoT SSL context initialisation
 * ======================================================================= */
static void dot_init(void) {
    g_dot_ctx = SSL_CTX_new(TLS_client_method());
    if (!g_dot_ctx)
        return;
    SSL_CTX_set_min_proto_version(g_dot_ctx, TLS1_2_VERSION);
    if (g_cfg.dot_ca_pem[0]) {
        /* Explicit PEM file: loaded eagerly into the in-memory store here. */
        if (SSL_CTX_load_verify_locations(g_dot_ctx, g_cfg.dot_ca_pem, NULL) != 1)
            fprintf(stderr,
                    "[dot] warning: could not load CA bundle '%s' — upstream TLS "
                    "verification will fail\n",
                    g_cfg.dot_ca_pem);
    } else {
        /* Default system trust store. SSL_CTX_set_default_verify_paths only
         * records the path and resolves it lazily at handshake time — which,
         * under the sandbox, happens after chroot/pivot_root has removed
         * /etc/ssl. Eagerly load the default CA *file* now (pre-sandbox) so peer
         * verification still works once confined; keep set_default_verify_paths
         * as the (lazy) hashed-dir fallback. */
        const char *cafile = X509_get_default_cert_file();
        if (!cafile || SSL_CTX_load_verify_locations(g_dot_ctx, cafile, NULL) != 1)
            fprintf(stderr,
                    "[dot] warning: could not eagerly load default CA file '%s' — "
                    "upstream TLS verification may fail under chroot\n",
                    cafile ? cafile : "(null)");
        SSL_CTX_set_default_verify_paths(g_dot_ctx);
    }
    SSL_CTX_set_verify(g_dot_ctx, SSL_VERIFY_PEER, NULL);
}

/* Read a whole file into buf (NUL-terminated). Returns the length, or -1 on
 * any I/O error or if it doesn't fit. */
static int read_pem_file(const char *path, char *buf, int bufsz) {
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    int n = (int) fread(buf, 1, (size_t) (bufsz - 1), f);
    int had_more = !feof(f);
    fclose(f);
    if (n <= 0 || had_more)
        return -1;
    buf[n] = 0;
    return n;
}

#define DOT_SERVER_PEM_MAX 16384

/*
 * dot_server_init — RFC 7858 DoT server for resolverd's own stub clients,
 * plus the RFC 9462 DDR record that advertises it. Both are opt-in and only
 * activate together: a client must never be told about an encrypted
 * endpoint resolverd doesn't actually serve, so the DDR SVCB record
 * (g_ddr) is only populated when the DoT context itself loaded
 * successfully. Cert/key are read into memory HERE, before apply_sandbox()
 * confines the filesystem — same reasoning as dot_init's eager CA load
 * above (the chroot may not carry these files).
 */
static void dot_server_init(void) {
    if (!g_cfg.dot_server_enabled)
        return;
    if (!g_cfg.dot_server_cert_pem[0] || !g_cfg.dot_server_key_pem[0] || !g_cfg.dot_server_adn[0]) {
        fprintf(stderr, "[dot-server] DOT_SERVER_ENABLED=1 but cert/key/ADN is not fully "
                        "configured — DoT listener and DDR advertisement stay OFF\n");
        return;
    }
    static char cert_pem[DOT_SERVER_PEM_MAX];
    static char key_pem[DOT_SERVER_PEM_MAX];
    if (read_pem_file(g_cfg.dot_server_cert_pem, cert_pem, sizeof(cert_pem)) < 0) {
        fprintf(stderr, "[dot-server] could not read cert PEM '%s' — DoT listener stays OFF\n",
                g_cfg.dot_server_cert_pem);
        return;
    }
    if (read_pem_file(g_cfg.dot_server_key_pem, key_pem, sizeof(key_pem)) < 0) {
        fprintf(stderr, "[dot-server] could not read key PEM '%s' — DoT listener stays OFF\n",
                g_cfg.dot_server_key_pem);
        return;
    }
    g_dot_server_ctx = tls_server_ctx_from_pem(cert_pem, key_pem, NULL, 0);
    if (!g_dot_server_ctx) {
        fprintf(stderr, "[dot-server] cert/key failed to load — DoT listener stays OFF\n");
        return;
    }
    /* RFC 7858 §3.2: select "dot" ALPN (shared with dnsd — see dns_wire.c). */
    SSL_CTX_set_alpn_select_cb(g_dot_server_ctx, dot_alpn_select_cb, NULL);

    /* RFC 9462 DDR: advertise this listener. */
    char present[512];
    snprintf(present, sizeof(present), "1 %s alpn=dot port=%d", g_cfg.dot_server_adn,
             g_cfg.dot_server_port);
    ddr_add(present);
}

/* DDR for DNS over HTTPS (CLAUDE-DoH3.md Add 5): HTTP/3 through doh3d, and
 * HTTP/2 through apid's public port when that answers from this resolver. Read
 * once, at startup. It reports configuration, not health. */
#define DOH3_PORT_DEFAULT 8444
static int ddr_port(const char *key) {
    char v[32] = "";
    int port = vk_get(key, v, sizeof(v)) ? atoi(v) : 0;
    return port > 0 && port <= 65535 ? port : 0;
}

static void ddr_doh_init(void) {
    char adn[256] = "", v[32] = "", backend[32] = "", present[512];
    if (!vk_get("config:doh3_adn", adn, sizeof(adn)) || !adn[0])
        return;
    if (strpbrk(adn, " \t") || !strcmp(adn, ".") || !strncasecmp(adn, "resolver.arpa", 13)) {
        fprintf(stderr, "[ddr] config:doh3_adn is not a usable host name\n");
        return;
    }
    int h3 = 0, h2 = 0;
    if (vk_get("config:doh3_enabled", v, sizeof(v)) && !strcmp(v, "1")) {
        h3 = ddr_port("config:doh3_port");
        if (!h3)
            h3 = DOH3_PORT_DEFAULT;
    }
    /* h2 only where apid answers it from resolverd (D4) */
    if (vk_get("config:doh_backend", backend, sizeof(backend)) && !strcmp(backend, "resolverd"))
        h2 = ddr_port("config:doh_tls_port");
    static const char path[] = "dohpath=/dns-query{?dns}";
    int prio = g_ddr_count + 1;
    if (h3) {
        snprintf(present, sizeof(present), "%d %s alpn=%s port=%d %s", prio++, adn,
                 h2 == h3 ? "h2,h3" : "h3", h3, path);
        ddr_add(present);
    }
    if (h2 && h2 != h3) {
        snprintf(present, sizeof(present), "%d %s alpn=h2 port=%d %s", prio, adn, h2, path);
        ddr_add(present);
    }
}

/* =========================================================================
 * Cache initialisation
 * ======================================================================= */
static void cache_init(void) {
    for (int i = 0; i < CACHE_BUCKETS; i++) {
        g_cache[i].head = NULL;
        g_cache[i].count = 0;
    }
}

/* =========================================================================
 * CLI output helpers
 * ======================================================================= */
static void print_result(const char *qname, uint16_t qtype, const resolve_result_t *r,
                         long rtt_us) {
    const char *proto_str = g_cfg.proto == PROTO_DOT   ? "DoT"
                            : g_cfg.proto == PROTO_DOH ? "DoH"
                            : g_cfg.proto == PROTO_TCP ? "TCP"
                                                       : "UDP";
    printf("\n;; Query: %s %s  via %s %s:%d\n", qname, type2str(qtype), proto_str,
           g_cfg.upstream_host[0], g_cfg.upstream_port[0]);
    if (g_cfg.tsig_key_name[0])
        printf(";; TSIG:  %s\n", g_cfg.tsig_key_name);
    const char *sec_str[] = {"UNCHECKED", "SECURE", "INSECURE", "BOGUS"};
    int ds = r->dnssec_status;
    if (ds >= 0 && ds <= 3)
        printf(";; DNSSEC: %s%s\n", sec_str[ds], ds == 1 ? " ✓" : ds == 3 ? " ✗" : "");
    printf(";; Status: %s%s  ",
           r->rcode == 0   ? "NOERROR"
           : r->rcode == 1 ? "FORMERR"
           : r->rcode == 2 ? "SERVFAIL"
           : r->rcode == 3 ? "NXDOMAIN"
           : r->rcode == 5 ? "REFUSED"
                           : "?",
           r->rcode == 3     ? " (NXDOMAIN)"
           : r->ancount == 0 ? " (NODATA)"
                             : "");
    if (r->from_cache == 2)
        printf("(STALE, revalidating in background)\n");
    else if (r->from_cache == 1)
        printf("(CACHED, TTL=%us remaining)\n", r->cache_ttl_remaining);
    else if (rtt_us > 0)
        printf("(UPSTREAM, RTT=%ldµs)\n", rtt_us);
    else
        printf("\n");
    if (r->ancount == 0) {
        printf(";; No answers\n");
        return;
    }
    printf(";; ANSWER SECTION:\n");
    printf("%-40s %-6s %-8s %s\n", "NAME", "TTL", "TYPE", "RDATA");
    printf("%-40s %-6s %-8s %s\n", "----", "---", "----", "-----");
    char text[2048];
    for (int i = 0; i < r->ancount; i++)
        printf("%-40s %-6u %-8s %s\n", result_name(r, i), r->answer_ttls[i],
               type2str(r->answer_types[i]), result_text(r, i, text, sizeof(text)));
}

static void print_stats(void) {
    printf("\n── Cache Statistics ─────────────────────────────\n");
    pthread_mutex_lock(&g_cache_mutex);
    int total_now = g_cache_total;
    pthread_mutex_unlock(&g_cache_mutex);
    printf("  Entries (in-memory):  %d / %d\n", total_now, g_cfg.cache_size);
    printf("  Queries:              %llu\n", (unsigned long long) g_stat_queries);
    printf("  Cache hits:           %llu\n", (unsigned long long) g_stat_hits);
    printf("  Cache misses:         %llu\n", (unsigned long long) g_stat_misses);
    printf("  Expired entries:      %llu\n", (unsigned long long) g_stat_expired);
    printf("  Negative cached:      %llu\n", (unsigned long long) g_stat_negcache);
    printf("  Stale served:         %llu\n", (unsigned long long) g_stat_stale);
    printf("  UDP jobs dropped:     %llu\n", (unsigned long long) g_stat_udp_dropped);
    printf("  Valkey writes dropped:%llu\n", (unsigned long long) g_stat_vkw_dropped);
    if (g_stat_queries > 0)
        printf("  Hit rate:             %.1f%%\n", 100.0 * g_stat_hits / g_stat_queries);
    for (int ui = 0; ui < g_cfg.upstream_count; ui++) {
        const char *pstr = g_cfg.upstream_proto[ui] == PROTO_DOT   ? "DoT"
                           : g_cfg.upstream_proto[ui] == PROTO_DOH ? "DoH"
                           : g_cfg.upstream_proto[ui] == PROTO_TCP ? "TCP"
                                                                   : "UDP";
        printf("  Upstream[%d]:          %s:%d (%s) RTT≈%ldµs\n", ui, g_cfg.upstream_host[ui],
               g_cfg.upstream_port[ui], pstr, g_upstream_rtt_ema[ui]);
    }
    printf("  TSIG:                 %s\n",
           g_cfg.tsig_key_name[0] ? g_cfg.tsig_key_name : "disabled");
    if (g_cfg.cache_backend == CACHE_BACKEND_OBJECTDB) {
        pthread_mutex_lock(&g_pog_mutex);
        size_t pn = g_pog ? class_size(g_pog, "centry") : 0;
        pthread_mutex_unlock(&g_pog_mutex);
        printf("  Persistent cache:     objectdb %s (%zu entries%s)\n", g_cfg.cache_db_path, pn,
               g_pog ? "" : ", NOT OPEN");
        printf("  Store refusals (cap): %llu\n", (unsigned long long) g_stat_pog_full);
    } else if (g_cfg.cache_backend == CACHE_BACKEND_NONE) {
        printf("  Persistent cache:     disabled\n");
    } else {
        printf("  Valkey cache:         %s\n", g_cfg.valkey_enabled ? "enabled" : "disabled");
    }
    if (g_route_count > 0) {
        printf("\n── Domain Routes ────────────────────────────────\n");
        printf("  %-40s → %s\n", "Suffix", "Upstream");
        pthread_mutex_lock(&g_route_mutex);
        for (int i = 0; i < g_route_count; i++) {
            int ui = g_routes[i].upstream_idx;
            const char *ps = g_cfg.upstream_proto[ui] == PROTO_DOT   ? "DoT"
                             : g_cfg.upstream_proto[ui] == PROTO_DOH ? "DoH"
                             : g_cfg.upstream_proto[ui] == PROTO_TCP ? "TCP"
                                                                     : "UDP";
            printf("  %-40s → %s:%d (%s)\n",
                   g_routes[i].suffix[0] == "."[0] && !g_routes[i].suffix[1] ? ".(catch-all)"
                                                                             : g_routes[i].suffix,
                   g_cfg.upstream_host[ui], g_cfg.upstream_port[ui], ps);
        }
        pthread_mutex_unlock(&g_route_mutex);
    }
}

static void dump_cache(void) {
    printf("\n── Cache Dump ───────────────────────────────────\n");
    printf("%-40s %-8s %-8s %s\n", "NAME", "TYPE", "TTL", "RDATA");
    int total = 0;
    for (int b = 0; b < CACHE_BUCKETS; b++) {
        pthread_mutex_lock(&g_cache_mutex);
        cache_entry_t *e = g_cache[b].head;
        while (e) {
            uint32_t rem = entry_remaining_ttl(e);
            if (rem > 0) {
                if (e->negative) {
                    printf("%-40s %-8s %-8s %s\n", e->qname, type2str(e->qtype), "", "NEGATIVE");
                    total++;
                } else
                    for (int i = 0; i < e->nrr; i++) {
                        char rdata_s[256] = "";
                        if (e->rrs[i].rdata && e->rrs[i].rdlen > 0)
                            rdata_to_str(e->rrs[i].rdata, e->rrs[i].rdlen, 0, e->rrs[i].rdlen,
                                         e->rrs[i].type, rdata_s, sizeof(rdata_s));
                        printf("%-40s %-8s %-8u %s\n", e->qname, type2str(e->rrs[i].type), rem,
                               rdata_s);
                        total++;
                    }
            }
            e = e->hash_next;
        }
        pthread_mutex_unlock(&g_cache_mutex);
    }
    printf("── %d live records ──────────────────────────────\n", total);
}

/* =========================================================================
 * main
 * ======================================================================= */
static void usage(const char *prog) {
    printf(
        "Usage:\n"
        "  %s                         Start caching proxy on LISTEN_PORT\n"
        "  %s <name> [type]           One-shot query (default type: A)\n"
        "  %s --stats                 Show cache statistics\n"
        "  %s --flush                 Flush entire cache\n"
        "  %s --flush <name> [type]   Flush specific entry\n"
        "  %s --dump                  Dump all cached records\n"
        "\nOptions (can also be set via environment variables):\n"
        "  --upstream <host:port>     Upstream dns_server  [UPSTREAM_HOST/PORT]\n"
        "  --proto <udp|tcp|dot|doh>  Transport            [UPSTREAM_PROTO]\n"
        "  --listen <port>            Local proxy port     [LISTEN_PORT]\n"
        "  --tsig-key <name:b64>      TSIG key name:secret [TSIG_KEY_NAME/SECRET_B64]\n"
        "  --cookie-secret <hex>      16-byte cookie secret[COOKIE_SECRET]\n"
        "  --valkey <host:port>       Valkey cache server  [VALKEY_HOST/PORT]\n"
        "  --no-valkey                Disable Valkey cache\n"
        "  --cache-size <n>           Max in-memory entries[CACHE_SIZE]\n"
        "  --fallback <host:port[:proto]> Add fallback upstream [UPSTREAM_FALLBACKS]\n"
        "  --search <domain>          Append search domain   [SEARCH_DOMAINS]\n"
        "  --trust-anchor [<zone>=]<hex>  SHA-256 of trusted DNSKEY RDATA; with the zone, answers\n"
        "                             in it must be signed [DNSSEC_TRUST_ANCHORS]\n"
        "                             DNSSEC_ANCHOR_FILE=<path>: learn new KSKs of these zones\n"
        "                             (RFC 5011), and keep them there\n"
        "  --doh-path <path>          DoH URL path         [DOH_PATH=/dns-query]\n"
        "  --doh-port <port>          DoH server port      [DOH_PORT=443]\n"
        "  --server /suffix/host:port[:proto]  Route suffix to upstream (dnsmasq syntax)\n"
        "  --route  suffix=host:port[:proto]   Same, alternate syntax    [DOMAIN_ROUTES]\n"
        "  --no-tcp-proxy             Disable TCP proxy listener\n"
        "  --no-dnssec                Disable DNSSEC validation\n"
        "  --no-mdns                  Disable mDNS for .local names\n"
        "  --allow <list>             Clients allowed to query (IPv4/IPv6 prefixes)\n"
        "                             [RESOLVERD_ALLOW; default loopback+RFC1918+fc00::/7]\n"
        "  --conf <path>              Load config from file\n"
        "\nExamples:\n"
        "  %s example.local A\n"
        "  %s _http._tcp.local SRV --upstream 10.0.0.1:5353\n"
        "  %s example.local MX --proto dot --upstream 10.0.0.1:8853\n"
        "  UPSTREAM_HOST=10.0.0.1 TSIG_SECRET_B64=abc== %s --stats\n",
        prog, prog, prog, prog, prog, prog, prog, prog, prog, prog);
}

/* ==========================================================================
 * Sandbox glue — delegates to libsandbox (sandbox.c/h), shared with dnsd.
 *
 * resolverd is internet-facing on two sides: it parses untrusted *upstream*
 * responses and serves untrusted *downstream* queries, so it gets the same
 * defence-in-depth as dnsd. The hardening logic lives once in sandbox.c; this
 * glue only resolves resolverd-scoped config and hands it over.
 *
 * Config is resolverd-scoped (NOT shared with dnsd's keys) because the two
 * daemons need different filesystem views and syscall sets: resolverd makes
 * outbound connections and resolves upstream hostnames, so its chroot must carry
 * resolver files + a CA bundle. All config is read HERE, before sandbox_apply()
 * chroots, so a chroot that hides the config source cannot silently weaken the
 * filter. seccomp defaults to enforce: the whitelist was strace-harvested across
 * every upstream transport (UDP/TCP/DoT-TLS/DoH, IP + hostname/getaddrinfo
 * upstreams, cache miss/hit, DNSSEC validation) on glibc/Fedora and confirmed to
 * issue no syscall outside sandbox.c's base[]+getaddrinfo group (zero gaps, no
 * EPERM under enforce). Override to "audit" per-deployment to re-harvest on a
 * different libc/kernel before trusting enforce there. */
static void resolverd_log(int level, const char *fmt, ...) {
    (void) level;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

static void apply_sandbox(void) {
    sandbox_config_t sb;
    memset(&sb, 0, sizeof(sb));
    vk_get("config:resolverd_chroot_dir", sb.chroot_dir, sizeof(sb.chroot_dir));
    sandbox_env_override(sb.chroot_dir, sizeof(sb.chroot_dir), "RESOLVERD_CHROOT");
    vk_get("config:resolverd_isolation_mode", sb.isolation_mode, sizeof(sb.isolation_mode));
    sandbox_env_override(sb.isolation_mode, sizeof(sb.isolation_mode), "RESOLVERD_ISOLATION");
    vk_get("config:resolverd_privdrop_user", sb.privdrop_user, sizeof(sb.privdrop_user));
    sandbox_env_override(sb.privdrop_user, sizeof(sb.privdrop_user), "RESOLVERD_USER");
    vk_get("config:resolverd_privdrop_group", sb.privdrop_group, sizeof(sb.privdrop_group));
    sandbox_env_override(sb.privdrop_group, sizeof(sb.privdrop_group), "RESOLVERD_GROUP");
    vk_get("config:resolverd_seccomp_mode", sb.seccomp_mode, sizeof(sb.seccomp_mode));
    sandbox_env_override(sb.seccomp_mode, sizeof(sb.seccomp_mode), "RESOLVERD_SECCOMP");
    /* enforce by default — whitelist harvest-validated across all transports (see above) */
    sb.seccomp_default = SANDBOX_SECCOMP_ENFORCE;
    sb.extra_syscall_groups = SANDBOX_SYS_GETADDRINFO; /* glibc resolver for upstream hostnames */
    if (g_cfg.cache_backend == CACHE_BACKEND_OBJECTDB) {
        /* objectdb WAL fsync + checkpoint rename + lock flock. New group =>
         * re-validate with seccomp_mode=audit before trusting enforce. */
        sb.extra_syscall_groups |= SANDBOX_SYS_FILEWRITE;
    }
    if (g_anchor_file[0]) /* the file of learned KSKs: open, fsync and rename */
        sb.extra_syscall_groups |= SANDBOX_SYS_FILEWRITE;
    sb.log = resolverd_log;
    sb.tag = "resolverd";
    sandbox_apply(&sb);
}

#ifndef UNIT_TEST
/* ADR-003 schema-version gate (serving/proxy path only — one-shot CLI queries do
 * not participate in the long-running bus contract). resolverd is NOT the seeder;
 * dnsd writes schema:version. Absent or Valkey-down is treated as "assume current"
 * and never blocks; only an explicit incompatible major (or unparseable value)
 * refuses. Returns 0 to proceed, -1 to refuse. */
static int schema_gate(void) {
    char sv[32] = "";
    vk_get("schema:version", sv, sizeof(sv));
    switch (schema_version_check(sv)) {
        case SCHEMA_OK:
            return 0;
        case SCHEMA_MINOR_DIFF:
            fprintf(stderr,
                    "[Schema] schema:version %s differs in minor from compiled %s — continuing\n",
                    sv, SCHEMA_VERSION_STR);
            return 0;
        case SCHEMA_ABSENT:
            fprintf(stderr, "[Schema] schema:version absent — assuming compiled %s\n",
                    SCHEMA_VERSION_STR);
            return 0;
        default: /* SCHEMA_MAJOR_DIFF or SCHEMA_MALFORMED */
            fprintf(
                stderr,
                "[Schema] schema:version %s incompatible with compiled %s — refusing to start\n",
                sv[0] ? sv : "(unparseable)", SCHEMA_VERSION_STR);
            return -1;
    }
}

int main(int argc, char **argv) {
    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    signal(SIGPIPE, SIG_IGN);
    srand(time(NULL));
    /* Load defaults */
    config_load_env();
    /* Parse arguments */
    int mode_proxy = 0, mode_stats = 0, mode_flush = 0, mode_dump = 0;
    char query_name[256] = "", query_type_s[32] = "";
    char flush_name[256] = "", flush_type_s[32] = "A";
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            usage(argv[0]);
            return 0;
        } else if (!strcmp(argv[i], "--stats")) {
            mode_stats = 1;
        } else if (!strcmp(argv[i], "--dump")) {
            mode_dump = 1;
        } else if (!strcmp(argv[i], "--flush")) {
            mode_flush = 1;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                safe_strcpy(flush_name, argv[++i], sizeof(flush_name));
                if (i + 1 < argc && argv[i + 1][0] != '-')
                    safe_strcpy(flush_type_s, argv[++i], sizeof(flush_type_s));
            }
        } else if (!strcmp(argv[i], "--upstream") && i + 1 < argc) {
            char *col = strchr(argv[i + 1], ':');
            if (col) {
                *col = 0;
                safe_strcpy(g_cfg.upstream_host[0], argv[i + 1], sizeof(g_cfg.upstream_host[0]));
                g_cfg.upstream_port[0] = atoi(col + 1);
                *col = ':';
            } else
                safe_strcpy(g_cfg.upstream_host[0], argv[++i], sizeof(g_cfg.upstream_host[0]));
            i++;
        } else if (!strcmp(argv[i], "--proto") && i + 1 < argc) {
            i++;
            if (!strcasecmp(argv[i], "dot"))
                g_cfg.proto = PROTO_DOT;
            else if (!strcasecmp(argv[i], "tcp"))
                g_cfg.proto = PROTO_TCP;
            else if (!strcasecmp(argv[i], "doh"))
                g_cfg.proto = PROTO_DOH;
            else
                g_cfg.proto = PROTO_UDP;
            /* The query path dispatches on the per-upstream transport
             * (upstream_proto[0]), not g_cfg.proto. Keep them in sync — as the
             * env UPSTREAM_PROTO path does — so --proto dot/tcp/doh is honoured
             * instead of silently falling back to plaintext UDP. */
            g_cfg.upstream_proto[0] = g_cfg.proto;
        } else if (!strcmp(argv[i], "--listen") && i + 1 < argc) {
            g_cfg.listen_port = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--tsig-key") && i + 1 < argc) {
            i++;
            char *col = strchr(argv[i], ':');
            if (col) {
                *col = 0;
                safe_strcpy(g_cfg.tsig_key_name, argv[i], sizeof(g_cfg.tsig_key_name));
                g_cfg.tsig_secret_len =
                    b64std_dec(col + 1, g_cfg.tsig_secret, sizeof(g_cfg.tsig_secret));
                *col = ':';
            } else
                safe_strcpy(g_cfg.tsig_key_name, argv[i], sizeof(g_cfg.tsig_key_name));
        } else if (!strcmp(argv[i], "--cookie-secret") && i + 1 < argc)
            hex_dec(argv[++i], g_cfg.cookie_secret, 16);
        else if (!strcmp(argv[i], "--valkey") && i + 1 < argc) {
            i++;
            char *col = strchr(argv[i], ':');
            if (col) {
                *col = 0;
                safe_strcpy(g_cfg.valkey_host, argv[i], sizeof(g_cfg.valkey_host));
                g_cfg.valkey_port = atoi(col + 1);
            } else
                safe_strcpy(g_cfg.valkey_host, argv[i], sizeof(g_cfg.valkey_host));
        } else if (!strcmp(argv[i], "--no-valkey")) {
            g_cfg.valkey_enabled = 0;
        } else if (!strcmp(argv[i], "--cache-size") && i + 1 < argc) {
            g_cfg.cache_size = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--fallback") && i + 1 < argc) {
            i++;
            if (g_cfg.upstream_count < MAX_UPSTREAMS) {
                int idx = g_cfg.upstream_count;
                char *col = strchr(argv[i], ':');
                if (col) {
                    *col = 0;
                    safe_strcpy(g_cfg.upstream_host[idx], argv[i],
                                sizeof(g_cfg.upstream_host[idx]));
                    char *col2 = strchr(col + 1, ':');
                    if (col2) {
                        *col2 = 0;
                        g_cfg.upstream_port[idx] = atoi(col + 1);
                        if (!strcasecmp(col2 + 1, "dot"))
                            g_cfg.upstream_proto[idx] = PROTO_DOT;
                        else if (!strcasecmp(col2 + 1, "tcp"))
                            g_cfg.upstream_proto[idx] = PROTO_TCP;
                        else
                            g_cfg.upstream_proto[idx] = PROTO_UDP;
                    } else {
                        g_cfg.upstream_port[idx] = atoi(col + 1);
                        g_cfg.upstream_proto[idx] = PROTO_UDP;
                    }
                } else
                    safe_strcpy(g_cfg.upstream_host[idx], argv[i],
                                sizeof(g_cfg.upstream_host[idx]));
                g_cfg.upstream_count++;
            }
        } else if (!strcmp(argv[i], "--search") && i + 1 < argc) {
            if (g_cfg.search_domain_count < MAX_SEARCH_DOMAINS) {
                safe_strcpy(g_cfg.search_domains[g_cfg.search_domain_count], argv[++i],
                            sizeof(g_cfg.search_domains[g_cfg.search_domain_count]));
                g_cfg.search_domain_count++;
            } else
                i++;
        } else if (!strcmp(argv[i], "--trust-anchor") && i + 1 < argc) {
            dnssec_add_trust_anchor(argv[++i]);
        } else if (!strcmp(argv[i], "--doh-path") && i + 1 < argc)
            safe_strcpy(g_cfg.doh_path, argv[++i], sizeof(g_cfg.doh_path));
        else if (!strcmp(argv[i], "--doh-port") && i + 1 < argc)
            g_cfg.doh_port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--no-tcp-proxy"))
            g_cfg.listen_tcp = 0;
        else if (!strcmp(argv[i], "--server") && i + 1 < argc) {
            /* dnsmasq-compatible: --server /suffix/host:port[:proto] */
            if (!parse_server_arg(argv[++i]))
                fprintf(stderr, "[warn] --server: bad format: %s\n", argv[i]);
        } else if (!strcmp(argv[i], "--route") && i + 1 < argc) {
            /* alternative: --route suffix=host:port[:proto] */
            if (!parse_server_arg(argv[++i]))
                fprintf(stderr, "[warn] --route: bad format: %s\n", argv[i]);
        } else if (!strcmp(argv[i], "--no-dnssec")) {
            g_cfg.dnssec_enabled = 0; /* CSA-AUTH-007: was parsed and ignored */
        } else if (!strcmp(argv[i], "--no-mdns")) {
            g_cfg.mdns_enabled = 0;
        } else if (!strcmp(argv[i], "--allow") && i + 1 < argc) {
            safe_strcpy(g_cfg.client_allow, argv[++i], sizeof(g_cfg.client_allow));
        } else if (!strcmp(argv[i], "--conf") && i + 1 < argc) {
            config_load_file(argv[++i]);
        } else if (argv[i][0] != '-' && !query_name[0]) {
            safe_strcpy(query_name, argv[i], sizeof(query_name));
        } else if (argv[i][0] != '-' && !query_type_s[0]) {
            safe_strcpy(query_type_s, argv[i], sizeof(query_type_s));
        }
    }
    cache_init();
    /* vkw/prefetch threads start where they are needed: the one-shot query
     * below, or proxy_run AFTER apply_sandbox (CSA-SBX-001 — a thread started
     * before the sandbox kept the original mount namespace in mountns mode). */
    if (g_cfg.proto == PROTO_DOT || g_cfg.proto == PROTO_DOH)
        dot_init();
    dot_server_init(); /* no-op unless DOT_SERVER_ENABLED=1; must run before apply_sandbox() */
    ddr_doh_init();
    /* One-shot modes never sandbox, so the embedded cache store can open
     * here; the daemon path opens it in proxy_run after apply_sandbox(). */
    if (mode_stats || mode_flush || mode_dump || query_name[0])
        pog_cache_open();
    /* One-shot modes that don't need proxy */
    if (mode_stats) {
        print_stats();
        return 0;
    }
    if (mode_flush) {
        int n = cache_flush(flush_name[0] ? flush_name : NULL,
                            flush_name[0] ? str2type(flush_type_s) : 0);
        printf("Flushed %d entr%s\n", n, n == 1 ? "y" : "ies");
        return 0;
    }
    if (mode_dump) {
        dump_cache();
        return 0;
    }
    if (query_name[0]) {
        /* One-shot query */
        learn_start(0);
        vkw_start();      /* async Valkey cache writer */
        prefetch_start(); /* single prefetch worker */
        uint16_t qtype = query_type_s[0] ? str2type(query_type_s) : DNS_TYPE_A;
        if (!qtype) {
            fprintf(stderr, "Unknown type: %s\n", query_type_s);
            return 1;
        }
        resolve_result_t result;
        int rc = dns_resolve(query_name, qtype, &result);
        if (rc < 0) {
            fprintf(stderr, "Query failed\n");
            return 1;
        }
        print_result(query_name, qtype, &result, result.rtt_us);
        print_stats();
        vkw_drain(2000); /* let the async cache write land before exiting */
        return result.rcode;
    }
    /* Default: proxy mode */
    if (sec_startup("resolverd", resolverd_log) != 0 || schema_gate() != 0)
        return 1;
    mode_proxy = 1;
    if (mode_proxy) {
        /* Start proxy in main thread (blocking) */
        proxy_run(NULL);
    }
    if (g_dot_ctx)
        SSL_CTX_free(g_dot_ctx);
    if (g_dot_server_ctx)
        SSL_CTX_free(g_dot_server_ctx);
    return 0;
}
#endif /* UNIT_TEST */
