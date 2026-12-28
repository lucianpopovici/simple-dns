/* policy_store.h — policy versions in Valkey (CLAUDE-policy.md Add 2), the one
 * place that knows the key layout:
 *
 *   policy:<ver>:rules[:<n>]        rule text, in chunks of POL_CHUNK octets
 *   policy:<ver>:list:<name>[:<n>]  a CIDR list, likewise
 *   policy:<ver>:manifest           "rules <chunks> <octets> <sha256>" and one
 *                                   "list <name> <chunks> <octets> <sha256>" each
 *   policy:active                   the version in use
 *   policy:seq                      the last version number given out
 *
 * A version is written completely before policy:active may name it.
 *
 * People and tools hand a policy over as one text, the bundle: the rules,
 * then for each list a line "%list <name>" followed by its entries. */
#ifndef POLICY_STORE_H
#define POLICY_STORE_H

#include <stddef.h>

#include "dns_wire.h"
#include "policy.h"

#define POL_CHUNK 61440                  /* fits a VKC_BUF reply */
#define POL_MAX_BUNDLE (2 * 1024 * 1024) /* rules and lists together */
#define POL_MAX_LISTS 64
#define POL_KEEP_VERSIONS 10

typedef struct {
    vkc_conn_t *c; /* not shared between threads without the caller's lock */
    const char *host;
    int port;
    const char *pass;
} pol_store_t;

/* What compiling needs from the daemon; see pol_opts_t. */
typedef struct {
    const char *const *apexes;
    int napexes;
    int have_geo;
    /* filled by the writing functions from the configuration */
    int check_sources;
    pol_srclist_t priority;
    unsigned sources;
    char *warnings;
    size_t warnlen;
    /* config:policy_instance, filled by pol_store_fill_env if "" */
    char instance[POL_INSTANCE_LEN + 2];
    int dnsd_deny; /* pol_bundle_check adds the warnings of a deny default */
} pol_env_t;

#define POL_MAX_APEXES 64

/* For whoever writes or checks a version: the priority list and the sources
 * with a database, so that asn-source, asn=, rpki= and upstream= are checked
 * against them. Left unchecked if Valkey cannot be asked. */
void pol_store_fill_env(const pol_store_t *s, pol_env_t *env);

/* The zones dnsd serves (zone_table:* and config:zone_name) and whether its
 * default is deny, read before compiling. */
typedef struct {
    char names[POL_MAX_APEXES][256];
    const char *ptrs[POL_MAX_APEXES];
    int n;
    int dnsd_deny;
} pol_served_t;
int pol_store_served(const pol_store_t *s, pol_served_t *out);

/* Compile a bundle. 0 and *out, or -1 with err. */
int pol_bundle_compile(const char *bundle, const pol_env_t *env, policy_t **out, char *err,
                       size_t errlen);

/* What a writer checks: compile as env->instance and, if the text uses
 * only-on, once as each instance it declares. 0 and *out (as env->instance),
 * with the warnings of every instance, each prefixed with its name; or -1. */
int pol_bundle_check(const char *bundle, const pol_env_t *env, policy_t **out, char *err,
                     size_t errlen);

/* 1 if config:policy_geo_country_db or _asn_db is set. put and activate then
 * accept asn=, country= and continent= whatever env->have_geo says. */
int pol_store_geo_configured(const pol_store_t *s);

/* Compile the bundle and store it as a new version, not yet active.
 * Returns the version, or -1 with err. */
long pol_store_put(const pol_store_t *s, const char *bundle, const pol_env_t *env, char *err,
                   size_t errlen);
/* Read a version back as a bundle (malloc'd), checking every chunk against the
 * manifest: a missing or cut chunk is an error, never a shorter policy. */
char *pol_store_bundle(const pol_store_t *s, long ver, char *err, size_t errlen);
/* Read and compile a version. */
int pol_store_load(const pol_store_t *s, long ver, const pol_env_t *env, policy_t **out, char *err,
                   size_t errlen);
/* Compile a stored version and, only if that works, make it the active one.
 * Then drop versions older than the last POL_KEEP_VERSIONS. 0 / -1. */
int pol_store_activate(const pol_store_t *s, long ver, const pol_env_t *env, char *err,
                       size_t errlen);
/* The active version, 0 if none is set, -1 if Valkey cannot be asked. */
long pol_store_active(const pol_store_t *s);
/* The newest version number given out, 0 if none, -1 on error. */
long pol_store_latest(const pol_store_t *s);

/* For a daemon whose default is deny: warnings, appended to env->warnings,
 * about what p leaves nobody able to do (D4). */
void pol_deny_warnings(const policy_t *p, const pol_env_t *env);

#endif
