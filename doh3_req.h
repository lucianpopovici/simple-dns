/* doh3_req.h — doh3d's request rules (CLAUDE-DoH3.md Add 3), without sockets,
 * QUIC or Valkey: fuzzed by make fuzz-doh3. They are apid's DoH rules
 * (apid_req.h) under doh3d's smaller limits. */
#ifndef DOH3_REQ_H
#define DOH3_REQ_H

#include "apid_req.h"

#define DOH3_MAX_DNS 8192      /* resolverd's DNS_BUF: it takes no larger query */
#define DOH3_MAX_HEADERS 16384 /* enough for a maximum-size GET */
#define DOH3_MAX_PATH 11200    /* base64url of DOH3_MAX_DNS, a token, "?dns=" */

/* One header field and one piece of body. r->status becomes non-zero (413,
 * 414, 431, 500) once the request is refused; later input is ignored. */
void doh3_req_header(apid_h2req_t *r, const uint8_t *name, size_t nlen, const uint8_t *value,
                     size_t vlen);
void doh3_req_data(apid_h2req_t *r, const uint8_t *data, size_t len);

/* A complete or refused request: the DNS message into out (DOH3_MAX_DNS
 * octets) and its length, *token set to the path's token or NULL; or -1 with
 * the refusal in rs. *token points into r. */
int doh3_req_dns(apid_h2req_t *r, uint8_t *out, const char **token, api_resp_t *rs);

#endif
