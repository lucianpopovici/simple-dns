/* libFuzzer harness for the MRT record parser (tools/mrt.c). The first octet
 * picks the subtype, the rest is the record body. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "mrt.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const uint16_t subtypes[] = {1, 2, 4, 8, 10};
    static mrt_parser_t *p;
    static mrt_route_t route;
    if (!p)
        p = mrt_parser_new(3320);
    if (!p || size < 1)
        return 0;
    /* a copy of exactly the body, so a read past it is seen */
    size_t len = size - 1;
    uint8_t *body = malloc(len ? len : 1);
    if (!body)
        return 0;
    for (size_t i = 0; i < len; i++)
        body[i] = data[1 + i];
    if (mrt_parse_record(p, subtypes[data[0] % 5], body, len, &route) == 1) {
        if (route.norigins > MRT_MAX_ORIGINS || route.plen > 128)
            abort();
        for (int i = 0; i < route.norigins; i++)
            if (route.origin[i].nup > MRT_MAX_UPSTREAMS || !route.origin[i].asn)
                abort();
    }
    free(body);
    return 0;
}
