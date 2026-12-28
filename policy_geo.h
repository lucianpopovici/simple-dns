/* policy_geo.h — where a client's address is (CLAUDE-policy.md Add 5): the
 * AS number, country and continent from MaxMind DB files. Needs libmaxminddb
 * at build time (HAVE_MAXMINDDB); without it nothing is ever configured and
 * every address is unknown.
 *
 * The ASN can also come from BGP routing data (Add 8): live.mmdb, online.mmdb
 * and offline.mmdb in one directory, built by tools/bgp-asn-build. One source
 * answers everything: the first of the list whose file is present, readable
 * and not older than its maximum age (by the time its data was taken). "db",
 * the supplied ASN database, also answers for addresses the source in use does
 * not list when it is last in the list.
 *
 * The files are memory-mapped. Replace one by writing a new file and renaming
 * it over the old: a file shortened in place crashes the daemon. */
#ifndef POLICY_GEO_H
#define POLICY_GEO_H

#include <stddef.h>
#include <syslog.h>

#include "dns_wire.h"
#include "policy.h"

#define POL_GEO_CHECK_SECS 60 /* POLICY_GEO_CHECK_SECS overrides */
#define POL_GEO_PATH_MAX 1024
#define POL_BGP_LIVE_MAX_AGE (6 * 3600)
#define POL_BGP_ONLINE_MAX_AGE (48 * 3600)

typedef void (*pol_geo_log_fn)(int level, const char *fmt, ...);

/* 1 if this build can read location databases. */
int pol_geo_built(void);

/* The two database paths, "" for none. A new path is opened at once; a path
 * already in use is checked for a new file once a minute. A file that does not
 * open and answer a lookup never replaces a good one. Call it before the
 * sandbox for the first time, then from one thread at a time. */
void pol_geo_configure(const char *country_path, const char *asn_path, pol_geo_log_fn log);

typedef struct {
    char country_path[POL_GEO_PATH_MAX];
    char asn_path[POL_GEO_PATH_MAX]; /* "db" */
    char bgp_dir[POL_GEO_PATH_MAX];
    pol_srclist_t priority;            /* n 0: db alone */
    long max_age[POL_SRC_OFFLINE + 1]; /* seconds, 0 = never expires */
} pol_geo_cfg_t;

/* The settings, under config:, in the order of pol_geo_cfg_set's `key`. */
#define POL_GEO_KEYS 7
extern const char *const pol_geo_keys[POL_GEO_KEYS];
void pol_geo_cfg_init(pol_geo_cfg_t *c);
/* Apply one value ("" for unset). -1 for a value that is not usable: *c is
 * then unchanged. */
int pol_geo_cfg_set(pol_geo_cfg_t *c, int key, const char *value);
/* As pol_geo_configure, with BGP sources. */
void pol_geo_configure_sources(const pol_geo_cfg_t *c, pol_geo_log_fn log);

/* 1 if a database path is set in a build that can read it. */
int pol_geo_configured(void);
/* 1 if a configured database has never opened. */
int pol_geo_missing(void);
/* The databases that are open, as a POL_GEO_* mask; POL_GEO_ASN means that a
 * source of the list is usable. */
int pol_geo_open(void);
/* 1 for a public unicast address: one that can say something about a place. */
int pol_geo_public(const client_addr_t *a);

/* Fill *out. Private, loopback and unlisted addresses are unknown. Safe from
 * any thread. */
void pol_geo_lookup(const client_addr_t *a, pol_geo_t *out);
/* The same without the ASN, which pol_geo_route gives. */
void pol_geo_place(const client_addr_t *a, pol_geo_t *out);

/* What the sources say of one client, each looked up at most once. */
typedef struct {
    const client_addr_t *addr;
    unsigned looked; /* bit per source */
    unsigned listed;
    pol_route_t found[POL_SRCS];
} pol_geo_client_t;

/* Count one client for the metrics; pol_geo_lookup does it itself. */
void pol_geo_count(int known);
void pol_geo_client_init(pol_geo_client_t *c, const client_addr_t *addr);
/* A pol_route_fn; ctx is a pol_geo_client_t. */
void pol_geo_route(void *ctx, const pol_srclist_t *list, pol_route_t *out);

/* The source in use by the priority list, or -1. */
int pol_geo_source(void);
/* Seconds since the data of `source` was taken, or -1 if it has no file open.
 * *expired is set where the source is no longer used. */
long pol_geo_source_age(int source, int *expired);

/* Prometheus text. Returns the length written. */
int pol_geo_metrics(char *buf, size_t cap);

#endif
