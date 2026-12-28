/* policy_geo.c — see policy_geo.h. */
#include "policy_geo.h"

#include <string.h>

#ifndef HAVE_MAXMINDDB

int pol_geo_built(void) {
    return 0;
}

void pol_geo_configure(const char *country_path, const char *asn_path, pol_geo_log_fn log) {
    static int complained;
    if (!complained && log && (country_path[0] || asn_path[0])) {
        complained = 1;
        log(LOG_ERR, "[policy] built without libmaxminddb: location databases are ignored and "
                     "asn=, country= and continent= are rejected\n");
    }
}

int pol_geo_configured(void) {
    return 0;
}

int pol_geo_missing(void) {
    return 0;
}

int pol_geo_open(void) {
    return 0;
}

void pol_geo_lookup(const client_addr_t *a, pol_geo_t *out) {
    (void) a;
    memset(out, 0, sizeof(*out));
}

int pol_geo_metrics(char *buf, size_t cap) {
    if (cap)
        buf[0] = 0;
    return 0;
}

#else

#include <maxminddb.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>

#define GEO_PATH_MAX 1024

enum { GEO_COUNTRY, GEO_ASN, GEO_DBS };

static const char *const geo_name[GEO_DBS] = {"country", "asn"};

/* One open file. It is closed when the last lookup using it ends. */
typedef struct {
    MMDB_s mmdb;
    int refs;
} geo_db_t;

typedef struct {
    dev_t dev;
    ino_t ino;
    off_t size;
    struct timespec mtime;
} file_id_t;

static struct {
    pthread_mutex_t lock; /* db[] and refs */
    geo_db_t *db[GEO_DBS];
    /* the rest belongs to the configuring thread */
    char path[GEO_DBS][GEO_PATH_MAX];
    file_id_t seen[GEO_DBS]; /* the file last tried, good or not */
    int unseen_logged[GEO_DBS];
    time_t checked;
    atomic_int configured;
    atomic_ulong lookups;
    atomic_ulong failures;
    atomic_ulong unknown;
} geo = {.lock = PTHREAD_MUTEX_INITIALIZER};

int pol_geo_built(void) {
    return 1;
}

static geo_db_t *db_get(int which) {
    pthread_mutex_lock(&geo.lock);
    geo_db_t *d = geo.db[which];
    if (d)
        d->refs++;
    pthread_mutex_unlock(&geo.lock);
    return d;
}

static void db_put(geo_db_t *d) {
    if (!d)
        return;
    pthread_mutex_lock(&geo.lock);
    int last = --d->refs == 0;
    pthread_mutex_unlock(&geo.lock);
    if (last) {
        MMDB_close(&d->mmdb);
        free(d);
    }
}

static void db_swap(int which, geo_db_t *d) {
    pthread_mutex_lock(&geo.lock);
    geo_db_t *old = geo.db[which];
    geo.db[which] = d;
    pthread_mutex_unlock(&geo.lock);
    db_put(old);
}

/* Open a file and answer one lookup with it, or NULL. */
static geo_db_t *db_open(const char *path, const char **why) {
    geo_db_t *d = calloc(1, sizeof(*d));
    if (!d) {
        *why = "out of memory";
        return NULL;
    }
    int rc = MMDB_open(path, MMDB_MODE_MMAP, &d->mmdb);
    if (rc != MMDB_SUCCESS) {
        *why = MMDB_strerror(rc);
        free(d);
        return NULL;
    }
    struct sockaddr_in probe = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x01010101)};
    int err = MMDB_SUCCESS;
    (void) MMDB_lookup_sockaddr(&d->mmdb, (const struct sockaddr *) &probe, &err);
    if (err != MMDB_SUCCESS) {
        *why = MMDB_strerror(err);
        MMDB_close(&d->mmdb);
        free(d);
        return NULL;
    }
    d->refs = 1; /* held by geo.db[] */
    return d;
}

static void check_file(int which, int new_path, pol_geo_log_fn log) {
    const char *path = geo.path[which];
    if (!path[0]) {
        db_swap(which, NULL);
        return;
    }
    struct stat st;
    if (stat(path, &st) != 0) {
        if (!geo.unseen_logged[which] && log)
            log(LOG_ERR,
                "[policy] cannot see the %s database %s (inside a chroot, an updated file "
                "needs a restart unless its directory is there too)\n",
                geo_name[which], path);
        geo.unseen_logged[which] = 1;
        return;
    }
    geo.unseen_logged[which] = 0;
    file_id_t id = {st.st_dev, st.st_ino, st.st_size, st.st_mtim};
    file_id_t *seen = &geo.seen[which];
    if (!new_path && id.dev == seen->dev && id.ino == seen->ino && id.size == seen->size &&
        id.mtime.tv_sec == seen->mtime.tv_sec && id.mtime.tv_nsec == seen->mtime.tv_nsec)
        return;
    *seen = id;
    const char *why = "";
    geo_db_t *d = db_open(path, &why);
    if (!d) {
        if (log)
            log(LOG_ERR, "[policy] %s database %s not loaded: %s\n", geo_name[which], path, why);
        return; /* keep what is open */
    }
    if (log)
        log(LOG_NOTICE, "[policy] %s database %s loaded\n", geo_name[which], path);
    db_swap(which, d);
}

static long check_interval(void) {
    const char *e = getenv("POLICY_GEO_CHECK_SECS");
    long v = e ? strtol(e, NULL, 10) : 0;
    return v > 0 ? v : POL_GEO_CHECK_SECS;
}

void pol_geo_configure(const char *country_path, const char *asn_path, pol_geo_log_fn log) {
    const char *want[GEO_DBS] = {country_path, asn_path};
    time_t now = time(NULL);
    int due = now - geo.checked >= check_interval();
    if (due)
        geo.checked = now;
    for (int i = 0; i < GEO_DBS; i++) {
        int new_path = strncmp(geo.path[i], want[i], GEO_PATH_MAX - 1) != 0;
        if (new_path) {
            safe_strcpy(geo.path[i], want[i], GEO_PATH_MAX);
            geo.unseen_logged[i] = 0;
            memset(&geo.seen[i], 0, sizeof(geo.seen[i]));
        }
        if (new_path || (due && geo.path[i][0]))
            check_file(i, new_path, log);
    }
    atomic_store(&geo.configured, geo.path[GEO_COUNTRY][0] || geo.path[GEO_ASN][0]);
}

int pol_geo_configured(void) {
    return atomic_load(&geo.configured);
}

int pol_geo_missing(void) {
    int missing = 0;
    pthread_mutex_lock(&geo.lock);
    for (int i = 0; i < GEO_DBS; i++)
        missing |= geo.path[i][0] && !geo.db[i];
    pthread_mutex_unlock(&geo.lock);
    return missing;
}

int pol_geo_open(void) {
    pthread_mutex_lock(&geo.lock);
    int open = (geo.db[GEO_COUNTRY] ? POL_GEO_COUNTRY : 0) | (geo.db[GEO_ASN] ? POL_GEO_ASN : 0);
    pthread_mutex_unlock(&geo.lock);
    return open;
}

static int v4_is_local(const uint8_t *b) {
    return b[0] == 0 || b[0] == 10 || b[0] == 127 || (b[0] == 100 && (b[1] & 0xC0) == 64) ||
           (b[0] == 169 && b[1] == 254) || (b[0] == 172 && (b[1] & 0xF0) == 16) ||
           (b[0] == 192 && b[1] == 168) || b[0] >= 224;
}

/* The address to look up, or 0 if it says nothing about a place. */
static int lookup_addr(const client_addr_t *a, struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof(*ss));
    const uint8_t *v4 = NULL;
    if (a->family == AF_INET) {
        v4 = (const uint8_t *) &a->u.v4;
    } else if (a->family == AF_INET6) {
        const uint8_t *b = (const uint8_t *) &a->u.v6;
        if (IN6_IS_ADDR_V4MAPPED(&a->u.v6)) {
            v4 = b + 12;
        } else {
            /* only global unicast has a place */
            if ((b[0] & 0xE0) != 0x20)
                return 0;
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *) ss;
            s6->sin6_family = AF_INET6;
            memcpy(&s6->sin6_addr, b, 16);
            return 1;
        }
    } else {
        return 0;
    }
    if (v4_is_local(v4))
        return 0;
    struct sockaddr_in *s4 = (struct sockaddr_in *) ss;
    s4->sin_family = AF_INET;
    memcpy(&s4->sin_addr, v4, 4);
    return 1;
}

/* 1 and *res filled if the address is listed. */
static int db_find(geo_db_t *d, const struct sockaddr_storage *ss, MMDB_lookup_result_s *res) {
    int err = MMDB_SUCCESS;
    *res = MMDB_lookup_sockaddr(&d->mmdb, (const struct sockaddr *) ss, &err);
    if (err != MMDB_SUCCESS) {
        /* an IPv4-only database simply does not list IPv6 */
        if (err != MMDB_IPV6_LOOKUP_IN_IPV4_DATABASE_ERROR)
            atomic_fetch_add(&geo.failures, 1);
        return 0;
    }
    return res->found_entry;
}

/* A two-letter code at map.key, or nothing. */
static void read_code(MMDB_lookup_result_s *res, const char *map, const char *key, char out[3]) {
    MMDB_entry_data_s v;
    int rc = MMDB_get_value(&res->entry, &v, map, key, NULL);
    if (rc != MMDB_SUCCESS) {
        if (rc != MMDB_LOOKUP_PATH_DOES_NOT_MATCH_DATA_ERROR)
            atomic_fetch_add(&geo.failures, 1);
        return;
    }
    if (!v.has_data || v.type != MMDB_DATA_TYPE_UTF8_STRING || v.data_size != 2 ||
        v.utf8_string[0] < 'A' || v.utf8_string[0] > 'Z' || v.utf8_string[1] < 'A' ||
        v.utf8_string[1] > 'Z')
        return;
    memcpy(out, v.utf8_string, 2);
    out[2] = 0;
}

static uint32_t read_asn(MMDB_lookup_result_s *res) {
    MMDB_entry_data_s v;
    int rc = MMDB_get_value(&res->entry, &v, "autonomous_system_number", NULL);
    if (rc != MMDB_SUCCESS) {
        if (rc != MMDB_LOOKUP_PATH_DOES_NOT_MATCH_DATA_ERROR)
            atomic_fetch_add(&geo.failures, 1);
        return 0;
    }
    if (!v.has_data)
        return 0;
    /* read the member the type names: the files use either width */
    if (v.type == MMDB_DATA_TYPE_UINT32)
        return v.uint32;
    if (v.type == MMDB_DATA_TYPE_UINT16)
        return v.uint16;
    atomic_fetch_add(&geo.failures, 1);
    return 0;
}

void pol_geo_lookup(const client_addr_t *a, pol_geo_t *out) {
    memset(out, 0, sizeof(*out));
    atomic_fetch_add(&geo.lookups, 1);
    struct sockaddr_storage ss;
    if (lookup_addr(a, &ss)) {
        MMDB_lookup_result_s res;
        geo_db_t *d = db_get(GEO_COUNTRY);
        if (d && db_find(d, &ss, &res)) {
            read_code(&res, "country", "iso_code", out->country);
            read_code(&res, "continent", "code", out->continent);
        }
        db_put(d);
        d = db_get(GEO_ASN);
        if (d && db_find(d, &ss, &res))
            out->asn = read_asn(&res);
        db_put(d);
    }
    if (!out->asn && !out->country[0] && !out->continent[0])
        atomic_fetch_add(&geo.unknown, 1);
}

int pol_geo_metrics(char *buf, size_t cap) {
    if (!cap)
        return 0;
    buf[0] = 0;
    if (!pol_geo_configured())
        return 0;
    size_t n = 0;
    int w =
        snprintf(buf, cap,
                 "# TYPE policy_geo_lookups_total counter\npolicy_geo_lookups_total %lu\n"
                 "# TYPE policy_geo_unknown_total counter\npolicy_geo_unknown_total %lu\n"
                 "# TYPE policy_geo_lookup_failures_total counter\n"
                 "policy_geo_lookup_failures_total %lu\n"
                 "# TYPE policy_geo_database_age_seconds gauge\n",
                 atomic_load(&geo.lookups), atomic_load(&geo.unknown), atomic_load(&geo.failures));
    if (w < 0 || (size_t) w >= cap) {
        buf[0] = 0;
        return 0;
    }
    n = (size_t) w;
    for (int i = 0; i < GEO_DBS; i++) {
        geo_db_t *d = db_get(i);
        if (!d)
            continue;
        long long age = (long long) time(NULL) - (long long) d->mmdb.metadata.build_epoch;
        w = snprintf(buf + n, cap - n, "policy_geo_database_age_seconds{db=\"%s\"} %lld\n",
                     geo_name[i], age);
        db_put(d);
        if (w < 0 || (size_t) w >= cap - n) {
            buf[n] = 0;
            break;
        }
        n += (size_t) w;
    }
    return (int) n;
}

#endif
