/* fuzz_doh3.c — libFuzzer over doh3d's request rules (doh3_req.h): header
 * fields and body pieces in any order and size, then the DNS message taken from
 * them. Input: records of [kind][len16][octets]; kind 0 is body, 1.. a field. */
#include "doh3_req.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char *names[] = {":method", ":path", ":authority", "content-type", "x-other"};
    apid_h2req_t r = {0};
    size_t off = 0;
    while (size - off >= 3) {
        unsigned kind = data[off] % 6;
        size_t len = (size_t) data[off + 1] << 8 | data[off + 2];
        off += 3;
        if (len > size - off)
            len = size - off;
        if (kind == 0)
            doh3_req_data(&r, data + off, len);
        else
            doh3_req_header(&r, (const uint8_t *) names[kind - 1], strlen(names[kind - 1]),
                            data + off, len);
        off += len;
    }
    uint8_t out[DOH3_MAX_DNS];
    const char *token = NULL;
    api_resp_t rs = {0};
    int n = doh3_req_dns(&r, out, &token, &rs);
    if (n >= 0 && (n < 12 || n > DOH3_MAX_DNS))
        abort();
    if (token && strlen(token) > 128)
        abort();
    api_resp_free(&rs);
    apid_h2req_free(&r);
    return 0;
}
