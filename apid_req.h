/* apid_req.h — apid's requests and responses, independent of the HTTP version
 * that carries them (CLAUDE-apid-http2.md Adds 1 and 5): the types, the DoH
 * request rules and the assembly of one HTTP/2 request from its header fields
 * and data chunks. No sockets, no Valkey: everything here is fuzzed
 * (make fuzz-apid-h2). */
#ifndef APID_REQ_H
#define APID_REQ_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define APID_MAX_DNS 65535
#define APID_MAX_DNS_B64 87380                    /* unpadded base64url of APID_MAX_DNS octets */
#define APID_MAX_TARGET (APID_MAX_DNS_B64 + 1024) /* path + query */
#define APID_MAX_MGMT_BODY 16383
/* a policy bundle (POL_MAX_BUNDLE), management connections only */
#define APID_MAX_POLICY_BODY (2 * 1024 * 1024)
#define APID_MAX_HEADER_LIST (96 * 1024)
#define APID_HDR_OVERHEAD 32 /* RFC 9113 §6.5.2, per field */

/* A front end fills api_req_t and writes the api_resp_t out; every
 * authorisation test stays in apid.c's api_handle. path carries no query
 * string. body is NUL-terminated at body[blen], or NULL when the request had
 * no body section. */
typedef struct {
    const char *method;
    const char *path;
    const char *qs;
    const char *ctype;
    const uint8_t *body;
    int blen;
    int is_mgmt;
    int have_peer;
    struct sockaddr_storage peer;
} api_req_t;

typedef struct {
    int code;
    char ctype[96];
    uint8_t *body; /* owned; free with api_resp_free */
    int blen;
} api_resp_t;

void api_resp_free(api_resp_t *rs);
void api_reply(api_resp_t *rs, int code, const char *ctype, const void *body, int blen);
/* A text/plain reply. */
void api_send(api_resp_t *rs, int code, const char *body);

/* Find `key` in an application/x-www-form-urlencoded string and decode its
 * value into out. 0 if absent. */
int qs_get(const char *qs, const char *key, char *out, int olen);
int qs_get_nth(const char *qs, const char *key, int n, char *out, int olen);

/* 1 for /dns-query and /dns-query/<token>. */
int api_doh_path(const char *path);
/* The token of /dns-query/<token> (base64url, 128 bits or more), else NULL. */
const char *api_doh_token(const char *path);
/* Does an :authority value name `host`? A port and a trailing dot are
 * ignored. An IPv6 literal never matches. */
int api_authority_is(const char *authority, const char *host);

/* The DNS message a DoH request carries (RFC 8484), at most cap octets.
 * Returns its length, or -1 with `rs` holding the refusal. Each front end then
 * relays it its own way. */
int doh_extract(const api_req_t *rq, uint8_t *out, int cap, api_resp_t *rs);

/* ── One HTTP/2 request being received ──────────────────────────────────── */
typedef struct {
    char *method;
    char *target; /* :path */
    char *authority;
    char *ctype;
    char *qs; /* points into target once apid_h2req_finish ran */
    uint8_t *body;
    int blen;
    int bcap;
    size_t header_bytes;
    size_t held; /* octets allocated, for the per-connection cap */
    int status;  /* non-zero: refused while receiving (413, 414, 431, 500) */
    int mgmt;    /* a verified management connection */
} apid_h2req_t;

void apid_h2req_header(apid_h2req_t *r, const uint8_t *name, size_t nlen, const uint8_t *value,
                       size_t vlen);
void apid_h2req_data(apid_h2req_t *r, const uint8_t *data, size_t len);
/* Fill rq (all but is_mgmt and the peer) from a complete request. -1 if it
 * lacks a method or a path. */
int apid_h2req_finish(apid_h2req_t *r, api_req_t *rq);
void apid_h2req_free(apid_h2req_t *r);

#endif
