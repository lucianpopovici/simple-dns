/* policy_live.h — the policy a running daemon enforces (CLAUDE-policy.md Adds 3
 * and 4): which version is active, the defaults of D4, hit counters, and what
 * to do with an answer. Shared by dnsd and resolverd.
 *
 * A thread of its own re-reads config:policy_* and policy:active twice a
 * second, so a switch is seen within a second and after any Valkey restart.
 * It also reports what is really in force, as stats:policy:<daemon>, a key
 * that expires when the daemon stops.
 * A query uses one version from start to finish: pol_live_eval takes a
 * reference that pol_live_release gives back. */
#ifndef POLICY_LIVE_H
#define POLICY_LIVE_H

#include <stddef.h>
#include <stdint.h>

#include "dns_wire.h"
#include "policy.h"

#define POL_LIVE_POLL_MS 500
#define POL_EDE_BLOCKED 15
#define POL_EDE_PROHIBITED 18
#define POL_EDE_NOT_READY 14

typedef void (*pol_log_fn)(int level, const char *fmt, ...);

typedef struct {
    const char *daemon; /* "dnsd" or "resolverd": names the override key */
    const char *host;
    int port;
    const char *pass;
    pol_log_fn log;
    int lookup_only; /* asks about tokens, never answers queries (apid) */
} pol_live_cfg_t;

struct pol_snapshot;

typedef struct {
    pol_action_t action; /* never POL_UNDECIDED */
    int not_ready;       /* action is REFUSE and must be SERVFAIL, EDE 14 */
    int ede;             /* reason= of the rule, or -1 */
    uint32_t ttl_max;    /* 0 = no cap */
    const pol_filter_t *filter;
    const char *view; /* of the policy (CLAUDE-views.md), or NULL; valid like filter */
    pol_identity_t id;
    pol_binding_t binding; /* of the client's address, all empty if none */
    struct pol_snapshot *snap;
} pol_decision_t;

/* Open the location databases config:policy_geo_* names. Call it before the
 * sandbox; the polling thread then picks up new files. */
void pol_live_geo_preload(const char *country_path, const char *asn_path, pol_log_fn log);

/* Load once, then start the polling thread. */
void pol_live_start(const pol_live_cfg_t *cfg);
/* Read the settings and the active version now. */
void pol_live_reload(void);

int pol_live_enabled(void);
/* Is a policy in force that puts its clients in this view (CLAUDE-views.md)? */
int pol_live_gives_view(const char *view);
/* 0 if policy is off (nothing to release). */
int pol_live_eval(const pol_client_t *c, const char *qname, uint16_t qtype, int count,
                  pol_decision_t *d);
/* 1 if the version the decision came from has location or ASN conditions. */
int pol_live_places(const pol_decision_t *d);
/* What the same client would get for another name or type, not counted. */
pol_action_t pol_live_peek(const pol_decision_t *d, const char *qname, uint16_t qtype);
void pol_live_release(pol_decision_t *d);

/* 1 while enabled and the loaded version names this token hash. */
int pol_live_has_token(const uint8_t hash[POL_HASH_LEN]);
/* config:policy_token_key (hex, 32 to 64 octets) into out, which holds
 * PROXY_ID_KEY_MAX. Its length, or 0 if unset or malformed. */
int pol_live_token_key(uint8_t *out);

/* The identity to vouch for a DoH token (CLAUDE-policy.md Add 6), for the DoH
 * front ends. 200 and *id filled; 404 for an unknown token or while policy is
 * off; 503 if config:policy_token_key is unset; 500 on failure. */
int pol_live_identify(const char *token, proxy_identity_t *id);

/* 1 if the verdict needs the answer looked at: a filter, a TTL cap, or CNAME
 * targets to check. */
int pol_live_wants_answer(const pol_decision_t *d);
/* Apply the decision to a finished response of *len octets: a CNAME target
 * with a blocking rule changes d->action; otherwise addresses are filtered
 * and TTLs capped in place. -1 if the response cannot be processed: the
 * caller must not send it. */
int pol_live_answer(pol_decision_t *d, uint8_t *msg, int *len, int cap);

/* Prometheus text for policy_loaded, the active version and the hit counters.
 * Returns the length written. */
int pol_live_metrics(char *buf, size_t cap);

#endif
