/* policy.h — response policy: which answers a client gets (CLAUDE-policy.md
 * Add 1). A policy text is compiled into an immutable structure; evaluation
 * takes a client and a question and returns a verdict. No I/O, no packets, no
 * allocation during evaluation.
 *
 *   policy <name> [mode=log]
 *     identify <condition> [<condition>...] [as=<user>/<device>]
 *     allow|refuse|nxdomain|nodata|drop|tcp|filter [zone=] [name=] [type=]
 *             [keep=|remove=] [ttl=] [reason=] [mode=log]
 *     default allow|deny
 *     view <name>                       (dnsd: CLAUDE-views.md)
 *
 *   asn-source <source>[,<source>...]   (live, online, offline, db)
 *     only-on <instance>[,<instance>...]
 *
 * "instances <name>[,<name>...]" before the first policy lists every instance
 * that shares the text; a policy whose only-on does not name the one it is
 * compiled for is left out (CLAUDE-policy.md Add 9).
 *
 * '#' starts a comment at the start of a line or after a space. Conditions of
 * one identify line must all match; any line is enough. A client gets the first
 * policy that identifies it, and in it the first rule that matches. */
#ifndef POLICY_H
#define POLICY_H

#include <stddef.h>
#include <stdint.h>

#include "dns_wire.h"

#define POL_MAX_POLICIES 256
#define POL_MAX_RULES 4096
#define POL_MAX_IDENTIFY 16384
#define POL_MAX_CREDENTIALS 10000 /* tokens and certificates */
#define POL_MAX_PREFIXES 200000
#define POL_HASH_LEN 32 /* SHA-256 */
#define POL_MAX_INSTANCES 32
#define POL_INSTANCE_LEN 32 /* a-z, 0-9 and '-' */
#define POL_VIEW_LEN 32     /* the same */
/* A view of a zone is stored as a zone of its own: <view>._view.<zone> */
#define POL_VIEW_LABEL "._view."

typedef struct policy policy_t;
typedef struct pol_filter pol_filter_t;

typedef enum {
    POL_UNDECIDED, /* nothing matched: config:policy_default applies */
    POL_ALLOW,
    POL_REFUSE,
    POL_NXDOMAIN,
    POL_NODATA,
    POL_DROP,
    POL_TCP,
    POL_FILTER
} pol_action_t;

/* Who holds a bound address (CLAUDE-policy.md Add 6). Any field may be "". */
typedef struct {
    char user[64];
    char device[64];
    char role[64];
} pol_binding_t;

/* Where the ASN of an address can come from (CLAUDE-policy.md Add 8). */
typedef enum { POL_SRC_LIVE, POL_SRC_ONLINE, POL_SRC_OFFLINE, POL_SRC_DB, POL_SRCS } pol_source_t;
#define POL_SRC_BGP ((1u << POL_SRC_LIVE) | (1u << POL_SRC_ONLINE) | (1u << POL_SRC_OFFLINE))

typedef struct {
    int n;
    uint8_t src[POL_SRCS]; /* best first */
} pol_srclist_t;

/* "live,online": 0 and *out, or -1 for an empty list, an unknown name or a
 * name given twice. */
int policy_srclist_parse(const char *text, pol_srclist_t *out);
const char *policy_source_name(int source); /* "?" if out of range */

#define POL_MAX_ORIGINS 8
#define POL_MAX_UPSTREAMS 8

typedef enum { POL_RPKI_UNKNOWN, POL_RPKI_VALID, POL_RPKI_INVALID, POL_RPKI_NOT_FOUND } pol_rpki_t;

/* What one source says of an address. norigins 0: the ASN is unknown. */
typedef struct {
    int source; /* that answered, or -1 */
    int norigins;
    struct {
        uint32_t asn;
        pol_rpki_t rpki;
    } origin[POL_MAX_ORIGINS]; /* most seen first */
    int nupstreams;
    uint32_t upstream[POL_MAX_UPSTREAMS];
    int bits; /* length of the matched prefix, or 0 */
} pol_route_t;

/* What the sources in `list` (NULL: config:policy_asn_priority) say. */
typedef void (*pol_route_fn)(void *ctx, const pol_srclist_t *list, pol_route_t *out);

/* Where an address is. asn 0 and "" mean unknown. */
typedef struct {
    uint32_t asn;
    char country[3];
    char continent[3];
} pol_geo_t;

typedef struct {
    client_addr_t addr;           /* family 0 = unknown: matches no net= condition */
    client_addr_t geo_addr;       /* where asn=, country= and continent= look; family 0: addr */
    int verified;                 /* the address is proven */
    const uint8_t *token;         /* SHA-256 of a proven token, or NULL */
    const uint8_t *cert;          /* SHA-256 of a verified certificate's key, or NULL */
    const pol_binding_t *binding; /* for addr, or NULL */
    const pol_geo_t *geo;         /* for addr, or NULL (all unknown) */
    pol_route_fn route;           /* NULL: the ASN is geo->asn, from no source */
    void *route_ctx;
} pol_client_t;

typedef struct {
    pol_action_t action;
    int ede;          /* reason= as an EDE code, or -1 */
    uint32_t ttl_max; /* 0 = no cap */
    const pol_filter_t *filter;
    const char *policy; /* NULL if no policy identified the client */
    const char *as;     /* the identify line's as= label, or NULL */
    const char *view;   /* the policy's view line, or NULL */
    uint32_t line;      /* of the rule or default that decided, 0 if none */
    uint32_t log_line;  /* a mode=log rule that matched on the way, or 0 */
    pol_action_t log_action;
} pol_verdict_t;

/* The identity found for a client; independent of the question, so a
 * connection may keep it while the policy and binding stay the same. */
typedef struct {
    int policy;    /* index, or -1 */
    uint32_t line; /* of the identify line that matched */
    const char *as;
} pol_identity_t;

typedef struct {
    /* The text of CIDR list `name`, or NULL if there is none. */
    const char *(*list)(void *ctx, const char *name);
    void *ctx;
    const char *const *apexes; /* served zones: nxdomain on one is rejected */
    int napexes;
    int have_geo; /* asn=/country=/continent= can be answered */
    /* For whoever writes a version: config:policy_asn_priority and the sources
     * that have a database set. NULL (a daemon loading): not checked, a source
     * no longer listed is merely ignored. */
    const pol_srclist_t *priority;
    unsigned sources; /* bit per pol_source_t, with priority */
    /* The instance to compile for; NULL, "" or a name not in `instances`
     * leaves out every policy that has only-on. */
    const char *instance;
    char *warnings;
    size_t warnlen; /* warnings are appended, one per line */
} pol_opts_t;

/* 0 and *out, or -1 with "line N: ..." in err. opts may be NULL. One bad line
 * rejects the whole text. */
int policy_compile(const char *text, const pol_opts_t *opts, policy_t **out, char *err,
                   size_t errlen);
void policy_free(policy_t *p);

void policy_identify(const policy_t *p, const pol_client_t *c, pol_identity_t *out);
void policy_decide(const policy_t *p, const pol_identity_t *id, const char *qname, uint16_t qtype,
                   pol_verdict_t *out);
/* Both steps. */
void policy_eval(const policy_t *p, const pol_client_t *c, const char *qname, uint16_t qtype,
                 pol_verdict_t *out);

/* 1 if an A/AAAA address stays under a filter verdict. family AF_INET or
 * AF_INET6; addr 4 or 16 octets. */
int policy_filter_keeps(const pol_filter_t *f, int family, const uint8_t *addr);

/* What a policy set needs from the caller, so lookups are made only when used. */
/* The location databases it looks at: 0 or a mask. */
#define POL_GEO_COUNTRY 1 /* country=, continent= */
#define POL_GEO_ASN 2     /* asn= */
int policy_uses_geo(const policy_t *p);
int policy_uses_bindings(const policy_t *p);
/* 1 if any identify line names this token hash (a revoked token does not). */
int policy_has_token(const policy_t *p, const uint8_t hash[POL_HASH_LEN]);
/* 1 if anything in it can allow a query; with policy_default=deny and 0,
 * every client is refused. */
int policy_allows_something(const policy_t *p);
/* The name of policy `index` if it allows something and finds its clients by
 * asn= without rpki=valid, where `priority` offers BGP data; else NULL. */
const char *policy_trusts_asn(const policy_t *p, int index, const pol_srclist_t *priority);

/* The highest line number in the text: rule and default lines are below it. */
uint32_t policy_max_line(const policy_t *p);
int policy_count(const policy_t *p);
const char *policy_name(const policy_t *p, int index);
const char *policy_action_name(pol_action_t a);

/* The `instances` line, and whether any policy has only-on. */
int policy_instance_count(const policy_t *p);
const char *policy_instance_name(const policy_t *p, int index);
int policy_instance_listed(const policy_t *p, const char *name);
int policy_uses_only_on(const policy_t *p);
/* Policies left out because their only-on does not name the instance. */
int policy_skipped_count(const policy_t *p);
const char *policy_skipped_name(const policy_t *p, int index);

#endif
