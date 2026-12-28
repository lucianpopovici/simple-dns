/* libFuzzer harness for the policy compiler and evaluator (make fuzz-policy).
 * The input is the policy text; the same bytes pick the client and question. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "policy.h"

static const char *lists(void *ctx, const char *name) {
    return strcmp(name, "l") ? NULL : (const char *) ctx;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *text = malloc(size + 1);
    if (!text)
        return 0;
    memcpy(text, data, size);
    text[size] = 0;
    static const char *const apexes[] = {"example.com"};
    char warnings[512];
    pol_opts_t o = {.list = lists,
                    .ctx = text, /* a list is as untrusted as the rules */
                    .apexes = apexes,
                    .napexes = 1,
                    .have_geo = 1,
                    .instance = (size & 2) ? "a" : NULL,
                    .warnings = warnings,
                    .warnlen = sizeof(warnings)};
    policy_t *p = NULL;
    char err[160];
    if (policy_compile(text, &o, &p, err, sizeof(err)) == 0) {
        uint8_t hash[POL_HASH_LEN] = {0};
        if (size >= POL_HASH_LEN)
            memcpy(hash, data + size - POL_HASH_LEN, POL_HASH_LEN);
        pol_binding_t b = {.user = "alice", .device = "x", .role = "staff"};
        pol_geo_t g = {.asn = 64500, .country = "RO", .continent = "EU"};
        pol_client_t c = {.verified = size & 1,
                          .token = hash,
                          .cert = hash,
                          .binding = &b,
                          .geo = &g};
        c.addr.family = size & 2 ? AF_INET6 : AF_INET;
        memcpy(&c.addr.u, hash, sizeof(c.addr.u));
        const char *tail = size > 40 ? text + size - 40 : text;
        pol_verdict_t v;
        policy_eval(p, &c, tail, (uint16_t) (size % 70), &v);
        policy_filter_keeps(v.filter, c.addr.family, hash);
        (void) policy_has_token(p, hash);
        (void) policy_allows_something(p);
        policy_free(p);
    }
    free(text);
    return 0;
}
