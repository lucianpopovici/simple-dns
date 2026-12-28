/* doh3_req.c — see doh3_req.h. */
#include "doh3_req.h"

#include <string.h>

void doh3_req_header(apid_h2req_t *r, const uint8_t *name, size_t nlen, const uint8_t *value,
                     size_t vlen) {
    if (r->status)
        return;
    if (r->header_bytes + nlen + vlen + APID_HDR_OVERHEAD > DOH3_MAX_HEADERS) {
        /* a :path too long is its own answer */
        r->status = nlen == 5 && !memcmp(name, ":path", 5) && vlen > DOH3_MAX_PATH ? 414 : 431;
        return;
    }
    if (nlen == 5 && !memcmp(name, ":path", 5) && vlen > DOH3_MAX_PATH) {
        r->status = 414;
        return;
    }
    apid_h2req_header(r, name, nlen, value, vlen);
}

void doh3_req_data(apid_h2req_t *r, const uint8_t *data, size_t len) {
    if (r->status)
        return;
    if (len > (size_t) (DOH3_MAX_DNS - r->blen)) {
        r->status = 413;
        return;
    }
    apid_h2req_data(r, data, len);
}

int doh3_req_dns(apid_h2req_t *r, uint8_t *out, const char **token, api_resp_t *rs) {
    *token = NULL;
    if (r->status) {
        api_send(rs, r->status, "request refused\n");
        return -1;
    }
    api_req_t rq = {0};
    if (apid_h2req_finish(r, &rq) < 0) {
        api_send(rs, 400, "bad request\n");
        return -1;
    }
    /* DoH and nothing else: no health, metrics or management path */
    if (!api_doh_path(rq.path)) {
        api_send(rs, 404, "unknown endpoint\n");
        return -1;
    }
    *token = api_doh_token(rq.path);
    return doh_extract(&rq, out, DOH3_MAX_DNS, rs);
}
