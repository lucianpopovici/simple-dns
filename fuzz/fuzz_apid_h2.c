/* libFuzzer over apid's HTTP/2 request assembly and DoH request rules
 * (make fuzz-apid-h2). The input is a list of records: one tag octet, a two
 * octet length, then that many octets. Tags pick a header name, or a DATA
 * chunk. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "apid_req.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char *names[] = {":method", ":path", ":authority", "content-type", "x-other"};
    apid_h2req_t r = {0};
    size_t off = 0;
    while (off + 3 <= size) {
        unsigned tag = data[off] % 6u;
        size_t len = (size_t) data[off + 1] << 8 | data[off + 2];
        off += 3;
        if (len > size - off)
            len = size - off;
        if (tag == 5)
            apid_h2req_data(&r, data + off, len);
        else
            apid_h2req_header(&r, (const uint8_t *) names[tag], strlen(names[tag]), data + off,
                              len);
        off += len;
    }
    api_req_t rq = {0};
    if (!r.status && apid_h2req_finish(&r, &rq) == 0 && api_doh_path(rq.path)) {
        api_resp_t rs = {0};
        static uint8_t out[APID_MAX_DNS];
        int cap = size && (data[size - 1] & 1) ? 8192 : APID_MAX_DNS;
        int n = doh_extract(&rq, out, cap, &rs);
        if (n > cap || (n < 0 && rs.code == 0))
            abort();
        api_resp_free(&rs);
    }
    apid_h2req_free(&r);
    return 0;
}
