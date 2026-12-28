/* policy_geo.c — see policy_geo.h. */
#include "policy_geo.h"

#include <string.h>
#include <stdlib.h>

const char *const pol_geo_keys[POL_GEO_KEYS] = {
    "config:policy_geo_country_db",
    "config:policy_geo_asn_db",
    "config:policy_bgp_dir",
    "config:policy_asn_priority",
    "config:policy_bgp_live_max_age",
    "config:policy_bgp_online_max_age",
    "config:policy_bgp_offline_max_age",
};

void pol_geo_cfg_init(pol_geo_cfg_t *c) {
    memset(c, 0, sizeof(*c));
    c->priority.n = 1;
    c->priority.src[0] = POL_SRC_DB;
    c->max_age[POL_SRC_LIVE] = POL_BGP_LIVE_MAX_AGE;
    c->max_age[POL_SRC_ONLINE] = POL_BGP_ONLINE_MAX_AGE;
}

/* Seconds, or a number with s, m, h or d. */
static int parse_age(const char *v, long *out) {
    char *end = NULL;
    if (*v < '0' || *v > '9')
        return -1;
    long n = strtol(v, &end, 10);
    long unit = !*end || !strcmp(end, "s") ? 1
                : !strcmp(end, "m")        ? 60
                : !strcmp(end, "h")        ? 3600
                : !strcmp(end, "d")        ? 86400
                                           : 0;
    if (!unit || n > 315360000L / unit)
        return -1;
    *out = n * unit;
    return 0;
}

int pol_geo_cfg_set(pol_geo_cfg_t *c, int key, const char *value) {
    char *paths[] = {c->country_path, c->asn_path, c->bgp_dir};
    if (key >= 0 && key < 3) {
        if (strlen(value) >= POL_GEO_PATH_MAX)
            return -1;
        safe_strcpy(paths[key], value, POL_GEO_PATH_MAX);
        return 0;
    }
    if (key == 3) {
        pol_srclist_t list;
        if (!value[0]) {
            list.n = 1;
            list.src[0] = POL_SRC_DB;
        } else if (policy_srclist_parse(value, &list) != 0) {
            return -1;
        }
        c->priority = list;
        return 0;
    }
    if (key < 4 || key >= POL_GEO_KEYS)
        return -1;
    int src = POL_SRC_LIVE + key - 4;
    long age = src == POL_SRC_LIVE     ? POL_BGP_LIVE_MAX_AGE
               : src == POL_SRC_ONLINE ? POL_BGP_ONLINE_MAX_AGE
                                       : 0;
    if (value[0] && parse_age(value, &age) != 0)
        return -1;
    c->max_age[src] = age;
    return 0;
}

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

int pol_geo_public(const client_addr_t *a) {
    (void) a;
    return 0; /* no database can be asked about it */
}

void pol_geo_configure_sources(const pol_geo_cfg_t *c, pol_geo_log_fn log) {
    pol_geo_configure(c->country_path, c->asn_path[0] ? c->asn_path : c->bgp_dir, log);
}

void pol_geo_lookup(const client_addr_t *a, pol_geo_t *out) {
    (void) a;
    memset(out, 0, sizeof(*out));
}

void pol_geo_place(const client_addr_t *a, pol_geo_t *out) {
    pol_geo_lookup(a, out);
}

void pol_geo_client_init(pol_geo_client_t *c, const client_addr_t *addr) {
    memset(c, 0, sizeof(*c));
    c->addr = addr;
}

void pol_geo_count(int known) {
    (void) known;
}

void pol_geo_route(void *ctx, const pol_srclist_t *list, pol_route_t *out) {
    (void) ctx;
    (void) list;
    memset(out, 0, sizeof(*out));
    out->source = -1;
}

int pol_geo_source(void) {
    return -1;
}

long pol_geo_source_age(int source, int *expired) {
    (void) source;
    *expired = 0;
    return -1;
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
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>

#define HALF_CHECK_FACTOR 2
#define STALE_WARN_SECS (30L * 86400)

/* GEO_LIVE.. follow the order of pol_source_t; GEO_ASN is "db". */
enum { GEO_COUNTRY, GEO_ASN, GEO_LIVE, GEO_ONLINE, GEO_OFFLINE, GEO_DBS };

static const char *const geo_name[GEO_DBS] = {"country", "asn", "live", "online", "offline"};

static int db_of(int source) {
    return source == POL_SRC_DB ? GEO_ASN : GEO_LIVE + source;
}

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
    pthread_mutex_t lock; /* db[], refs, priority and max_age */
    geo_db_t *db[GEO_DBS];
    pol_srclist_t priority;
    long max_age[POL_SRCS];
    /* the rest belongs to the configuring thread */
    char path[GEO_DBS][POL_GEO_PATH_MAX];
    time_t bgp_checked;
    int in_use; /* the source last logged, -1 none */
    time_t stale_warned;
    file_id_t seen[GEO_DBS]; /* the file last tried, good or not */
    int unseen_logged[GEO_DBS];
    time_t checked;
    atomic_int configured;
    atomic_ulong lookups;
    atomic_ulong failures;
    atomic_ulong unknown;
} geo = {.lock = PTHREAD_MUTEX_INITIALIZER, .in_use = -1};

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
        if (which >= GEO_LIVE) {
            /* "no file" is normal for a BGP source, and removing one switches
             * it off. A directory that cannot be seen says nothing. */
            char dir[POL_GEO_PATH_MAX];
            safe_strcpy(dir, path, sizeof(dir));
            char *slash = strrchr(dir, '/');
            if (slash)
                *slash = 0;
            struct stat ds;
            if (errno == ENOENT && slash && stat(dir, &ds) == 0) {
                db_swap(which, NULL);
                memset(&geo.seen[which], 0, sizeof(geo.seen[which]));
            }
            return;
        }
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

/* Whether the file of `source` is too old to use. Call with geo.lock held. */
static int expired_locked(int source, const geo_db_t *d, time_t now) {
    if (source == POL_SRC_DB || !geo.max_age[source])
        return 0;
    return (long long) now - (long long) d->mmdb.metadata.build_epoch > geo.max_age[source];
}

static unsigned list_mask(const pol_srclist_t *l) {
    unsigned m = 0;
    for (int i = 0; i < l->n; i++)
        m |= 1u << l->src[i];
    return m;
}

/* The first source of `list` (NULL: the priority list) that can be used and,
 * in *d, its file, held for the caller. -1 if none. */
static int pick(const pol_srclist_t *list, geo_db_t **d, int *db_last) {
    time_t now = time(NULL);
    int use = -1;
    *d = NULL;
    pthread_mutex_lock(&geo.lock);
    unsigned on = list_mask(&geo.priority);
    if (!list)
        list = &geo.priority;
    for (int i = 0; i < list->n && use < 0; i++) {
        int src = list->src[i];
        geo_db_t *db = geo.db[db_of(src)];
        if (!(on & (1u << src)) || !db || expired_locked(src, db, now))
            continue;
        use = src;
        *d = db;
        db->refs++;
    }
    if (db_last)
        *db_last = list->n && list->src[list->n - 1] == POL_SRC_DB && (on & (1u << POL_SRC_DB));
    pthread_mutex_unlock(&geo.lock);
    return use;
}

int pol_geo_source(void) {
    geo_db_t *d;
    int use = pick(NULL, &d, NULL);
    db_put(d);
    return use;
}

long pol_geo_source_age(int source, int *expired) {
    long age = -1;
    *expired = 0;
    if (source < 0 || source >= POL_SRCS)
        return -1;
    time_t now = time(NULL);
    pthread_mutex_lock(&geo.lock);
    geo_db_t *d = geo.db[db_of(source)];
    if (d) {
        age = (long) ((long long) now - (long long) d->mmdb.metadata.build_epoch);
        if (age < 0)
            age = 0;
        *expired = expired_locked(source, d, now);
    }
    pthread_mutex_unlock(&geo.lock);
    return age;
}

/* Sources that a change of the list leaves unused, or that can never be. */
static void check_list(const pol_srclist_t *old, pol_geo_log_fn log) {
    unsigned now = list_mask(&geo.priority);
    for (int i = 0; i < old->n; i++)
        if (!(now & (1u << old->src[i])))
            log(LOG_NOTICE, "[policy] ASN source %s is no longer listed and is ignored\n",
                policy_source_name(old->src[i]));
    for (int i = 0; i + 1 < geo.priority.n; i++) {
        int src = geo.priority.src[i];
        /* db last answers what the others do not list, it hides nothing */
        if (src == POL_SRC_DB || !geo.max_age[src]) {
            log(LOG_WARNING,
                "[policy] ASN sources after %s are used only while it has no file: it never "
                "expires\n",
                policy_source_name(src));
            break;
        }
    }
}

/* A hand-made file of a few lines placed first would hide all other data. */
static void check_shorter(int use, pol_geo_log_fn log) {
    int after = 0;
    for (int i = 0; i < geo.priority.n; i++) {
        int src = geo.priority.src[i];
        if (src == use) {
            after = 1;
            continue;
        }
        if (!after || src == POL_SRC_DB || use == POL_SRC_DB)
            continue;
        geo_db_t *a = db_get(db_of(use));
        geo_db_t *b = db_get(db_of(src));
        /* the tree grows with the number of prefixes */
        if (a && b &&
            (uint64_t) a->mmdb.metadata.node_count * HALF_CHECK_FACTOR <
                b->mmdb.metadata.node_count)
            log(LOG_WARNING,
                "[policy] the %s file lists fewer than half the prefixes of the %s "
                "one\n",
                policy_source_name(use), policy_source_name(src));
        int found = b != NULL;
        db_put(a);
        db_put(b);
        if (found)
            break;
    }
}

/* Log a switch of the source in use and what is worth knowing about it. */
static void check_switch(pol_geo_log_fn log) {
    int use = pol_geo_source();
    int was = geo.in_use;
    if (use != was) {
        const char *why = "a better source has a file";
        if (was >= 0) {
            int expired = 0;
            long age = pol_geo_source_age(was, &expired);
            if (!(list_mask(&geo.priority) & (1u << was)))
                why = "it is no longer listed";
            else if (age < 0)
                why = "its file is gone";
            else if (expired)
                why = "it expired";
        }
        log(was >= 0 ? LOG_WARNING : LOG_NOTICE, "[policy] ASN source: %s -> %s (%s)\n",
            was < 0 ? "none" : policy_source_name(was), use < 0 ? "none" : policy_source_name(use),
            use < 0 ? "no listed source has a usable file" : why);
        geo.in_use = use;
        if (use >= 0)
            check_shorter(use, log);
    }
    int expired = 0;
    time_t now = time(NULL);
    if (use == POL_SRC_OFFLINE && pol_geo_source_age(use, &expired) > STALE_WARN_SECS &&
        now - geo.stale_warned >= 86400) {
        geo.stale_warned = now;
        log(LOG_WARNING, "[policy] the offline ASN file is more than 30 days old\n");
    }
}

static void no_log(int level, const char *fmt, ...) {
    (void) level;
    (void) fmt;
}

void pol_geo_configure_sources(const pol_geo_cfg_t *c, pol_geo_log_fn log) {
    static const char *const file[] = {"live", "online", "offline"};
    char want[GEO_DBS][POL_GEO_PATH_MAX];
    if (!log)
        log = no_log;
    pol_srclist_t priority = c->priority;
    if (!priority.n) {
        priority.n = 1;
        priority.src[0] = POL_SRC_DB;
    }
    unsigned on = list_mask(&priority);
    memset(want, 0, sizeof(want));
    safe_strcpy(want[GEO_COUNTRY], c->country_path, POL_GEO_PATH_MAX);
    if (on & (1u << POL_SRC_DB))
        safe_strcpy(want[GEO_ASN], c->asn_path, POL_GEO_PATH_MAX);
    for (int src = POL_SRC_LIVE; src <= POL_SRC_OFFLINE; src++) {
        if ((on & (1u << src)) && c->bgp_dir[0]) {
            int n =
                snprintf(want[db_of(src)], POL_GEO_PATH_MAX, "%s/%s.mmdb", c->bgp_dir, file[src]);
            if (n < 0 || n >= POL_GEO_PATH_MAX)
                want[db_of(src)][0] = 0;
        }
    }

    pthread_mutex_lock(&geo.lock);
    pol_srclist_t old = geo.priority;
    int changed = old.n != priority.n || memcmp(old.src, priority.src, (size_t) priority.n);
    geo.priority = priority;
    for (int src = POL_SRC_LIVE; src <= POL_SRC_OFFLINE; src++) {
        changed |= geo.max_age[src] != c->max_age[src];
        geo.max_age[src] = c->max_age[src];
    }
    pthread_mutex_unlock(&geo.lock);

    time_t now = time(NULL);
    int due = now - geo.checked >= check_interval();
    if (due)
        geo.checked = now;
    int bgp_due = now != geo.bgp_checked;
    geo.bgp_checked = now;
    int any = 0;
    for (int i = 0; i < GEO_DBS; i++) {
        int new_path = strcmp(geo.path[i], want[i]) != 0;
        if (new_path) {
            safe_strcpy(geo.path[i], want[i], POL_GEO_PATH_MAX);
            geo.unseen_logged[i] = 0;
            memset(&geo.seen[i], 0, sizeof(geo.seen[i]));
            if (i >= GEO_LIVE)
                db_swap(i, NULL);
        }
        if (new_path || (geo.path[i][0] && (i >= GEO_LIVE ? bgp_due : due)))
            check_file(i, new_path, log);
        any |= geo.path[i][0] != 0;
    }
    atomic_store(&geo.configured, any);
    if (changed && old.n)
        check_list(&old, log);
    else if (changed)
        check_list(&priority, log);
    if (any || geo.in_use >= 0)
        check_switch(log);
}

void pol_geo_configure(const char *country_path, const char *asn_path, pol_geo_log_fn log) {
    pol_geo_cfg_t *c = malloc(sizeof(*c));
    if (!c)
        return;
    pol_geo_cfg_init(c);
    /* an over-long path names no file */
    (void) pol_geo_cfg_set(c, 0, country_path);
    (void) pol_geo_cfg_set(c, 1, asn_path);
    pol_geo_configure_sources(c, log);
    free(c);
}

int pol_geo_configured(void) {
    return atomic_load(&geo.configured);
}

int pol_geo_missing(void) {
    int missing = 0;
    pthread_mutex_lock(&geo.lock);
    /* a BGP source with no file is normal */
    for (int i = 0; i < GEO_LIVE; i++)
        missing |= geo.path[i][0] && !geo.db[i];
    pthread_mutex_unlock(&geo.lock);
    return missing;
}

int pol_geo_open(void) {
    pthread_mutex_lock(&geo.lock);
    int open = geo.db[GEO_COUNTRY] ? POL_GEO_COUNTRY : 0;
    pthread_mutex_unlock(&geo.lock);
    return open | (pol_geo_source() >= 0 ? POL_GEO_ASN : 0);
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

int pol_geo_public(const client_addr_t *a) {
    struct sockaddr_storage ss;
    return lookup_addr(a, &ss);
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

/* 1 and *out if there is a value at the path; a wrong type counts as none and
 * as a failure. */
static int read_value(MMDB_lookup_result_s *res, const char *const *path, MMDB_entry_data_s *v) {
    int rc = MMDB_aget_value(&res->entry, v, path);
    if (rc != MMDB_SUCCESS) {
        if (rc != MMDB_LOOKUP_PATH_DOES_NOT_MATCH_DATA_ERROR)
            atomic_fetch_add(&geo.failures, 1);
        return 0;
    }
    return v->has_data;
}

static uint32_t read_uint(MMDB_lookup_result_s *res, const char *const *path) {
    MMDB_entry_data_s v;
    if (!read_value(res, path, &v))
        return 0;
    /* read the member the type names: the files use either width */
    if (v.type == MMDB_DATA_TYPE_UINT32)
        return v.uint32;
    if (v.type == MMDB_DATA_TYPE_UINT16)
        return v.uint16;
    atomic_fetch_add(&geo.failures, 1);
    return 0;
}

static pol_rpki_t read_rpki(MMDB_lookup_result_s *res, const char *const *path) {
    static const struct {
        const char *name;
        pol_rpki_t state;
    } states[] = {{"valid", POL_RPKI_VALID},
                  {"invalid", POL_RPKI_INVALID},
                  {"not-found", POL_RPKI_NOT_FOUND}};
    MMDB_entry_data_s v;
    if (!read_value(res, path, &v) || v.type != MMDB_DATA_TYPE_UTF8_STRING)
        return POL_RPKI_UNKNOWN;
    for (size_t i = 0; i < sizeof(states) / sizeof(states[0]); i++)
        if (strlen(states[i].name) == v.data_size &&
            !memcmp(states[i].name, v.utf8_string, v.data_size))
            return states[i].state;
    return POL_RPKI_UNKNOWN;
}

/* The origins and upstreams of one record. A database without them (the
 * supplied one) gives its one AS, with an unknown RPKI state. */
static void read_route(MMDB_lookup_result_s *res, pol_route_t *out) {
    for (int i = 0; i < POL_MAX_ORIGINS; i++) {
        char idx[2] = {(char) ('0' + i), 0};
        const char *asn_path[] = {"origins", idx, "asn", NULL};
        uint32_t asn = read_uint(res, asn_path);
        if (!asn)
            break;
        const char *rpki_path[] = {"origins", idx, "rpki", NULL};
        out->origin[out->norigins].asn = asn;
        out->origin[out->norigins].rpki = read_rpki(res, rpki_path);
        out->norigins++;
    }
    if (!out->norigins) {
        const char *path[] = {"autonomous_system_number", NULL};
        uint32_t asn = read_uint(res, path);
        if (asn) {
            out->origin[0].asn = asn;
            out->origin[0].rpki = POL_RPKI_UNKNOWN;
            out->norigins = 1;
        }
    }
    for (int i = 0; i < POL_MAX_UPSTREAMS; i++) {
        char idx[2] = {(char) ('0' + i), 0};
        const char *path[] = {"upstreams", idx, NULL};
        uint32_t asn = read_uint(res, path);
        if (!asn)
            break;
        out->upstream[out->nupstreams++] = asn;
    }
}

/* What one source says of the client, from the file d. */
static const pol_route_t *source_route(pol_geo_client_t *c, int source, geo_db_t *d) {
    pol_route_t *r = &c->found[source];
    if (c->looked & (1u << source))
        return r;
    c->looked |= 1u << source;
    memset(r, 0, sizeof(*r));
    r->source = source;
    struct sockaddr_storage ss;
    MMDB_lookup_result_s res;
    if (!lookup_addr(c->addr, &ss) || !db_find(d, &ss, &res))
        return r;
    c->listed |= 1u << source;
    read_route(&res, r);
    const char *len_path[] = {"prefix_len", NULL};
    uint32_t len = read_uint(&res, len_path);
    int v4 = ss.ss_family == AF_INET;
    if (!len) {
        len = res.netmask;
        if (v4 && len > 32 && d->mmdb.metadata.ip_version == 6)
            len -= 96;
    }
    r->bits = len <= (v4 ? 32u : 128u) ? (int) len : 0;
    return r;
}

void pol_geo_client_init(pol_geo_client_t *c, const client_addr_t *addr) {
    c->addr = addr;
    c->looked = 0;
    c->listed = 0;
}

void pol_geo_route(void *ctx, const pol_srclist_t *list, pol_route_t *out) {
    pol_geo_client_t *c = ctx;
    memset(out, 0, sizeof(*out));
    out->source = -1;
    geo_db_t *d;
    int db_last = 0;
    int use = pick(list, &d, &db_last);
    if (use >= 0) {
        *out = *source_route(c, use, d);
        db_put(d);
        /* db, last in the list, also answers what the one in use does not list */
        if (!(c->listed & (1u << use)) && db_last && use != POL_SRC_DB) {
            d = db_get(GEO_ASN);
            if (d)
                *out = *source_route(c, POL_SRC_DB, d);
            db_put(d);
        }
    }
}

static void place(const client_addr_t *a, pol_geo_t *out) {
    memset(out, 0, sizeof(*out));
    struct sockaddr_storage ss;
    MMDB_lookup_result_s res;
    geo_db_t *d = db_get(GEO_COUNTRY);
    if (d && lookup_addr(a, &ss) && db_find(d, &ss, &res)) {
        read_code(&res, "country", "iso_code", out->country);
        read_code(&res, "continent", "code", out->continent);
    }
    db_put(d);
}

void pol_geo_place(const client_addr_t *a, pol_geo_t *out) {
    place(a, out);
}

void pol_geo_count(int known) {
    atomic_fetch_add(&geo.lookups, 1);
    if (!known)
        atomic_fetch_add(&geo.unknown, 1);
}

void pol_geo_lookup(const client_addr_t *a, pol_geo_t *out) {
    place(a, out);
    pol_geo_client_t c;
    pol_geo_client_init(&c, a);
    pol_route_t r;
    pol_geo_route(&c, NULL, &r);
    out->asn = r.norigins ? r.origin[0].asn : 0;
    pol_geo_count(out->asn || out->country[0] || out->continent[0]);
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
    int use = pol_geo_source();
    if (use >= 0) {
        w = snprintf(buf + n, cap - n,
                     "# TYPE policy_bgp_source gauge\npolicy_bgp_source{source=\"%s\"} 1\n",
                     policy_source_name(use));
        if (w < 0 || (size_t) w >= cap - n)
            buf[n] = 0;
        else
            n += (size_t) w;
    }
    return (int) n;
}

#endif
