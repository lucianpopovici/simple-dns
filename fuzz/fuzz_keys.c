/* fuzz/fuzz_keys.c — libFuzzer over dns_keyset_add(), the parser of dns_served_keys():
 * it reads the DNSKEY and SOA answers of a secondary, which is not trusted; and over
 * dns_dsset_parse(), for the DS answers of a parent.
 *
 *     make fuzz-keys
 */
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "dns_wire.h"

static void answers(const uint8_t *msg, int n) {
    dns_keyset_t ks, same;
    memset(&ks, 0, sizeof(ks));
    int rc = dns_keyset_add(msg, n, 48, &ks);
    assert(rc == 0 || rc == -1);
    rc = dns_keyset_add(msg, n, 6, &ks);
    assert(rc == 0 || rc == -1);
    assert(ks.nkey >= 0 && ks.nkey <= KEYSET_MAX && ks.nsig >= 0 && ks.nsig <= KEYSET_MAX);
    for (int i = 0; i < ks.nkey; i++)
        assert(ks.len[i] >= 0 && ks.len[i] <= (int) sizeof(ks.key[0]));
    same = ks;
    dns_keyset_same(&ks, &same);
    dns_dsset_t ds;
    rc = dns_dsset_parse(msg, n, "a", &ds);
    assert(rc == 0 || rc == -1);
    assert(ds.n >= 0 && ds.n <= DSSET_MAX);
    for (int i = 0; i < ds.n; i++)
        assert(ds.ds[i].len > 0 && ds.ds[i].len <= DS_DIGEST_MAX);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 65535)
        return 0;
    /* a copy of exactly this size, so that ASan sees any read past the end */
    uint8_t *msg = malloc(size ? size : 1);
    if (!msg)
        return 0;
    if (size)
        memcpy(msg, data, size);
    answers(msg, (int) size);
    if (size >= 12) { /* again as an authoritative answer, to get past the header */
        msg[2] |= 0x84;
        msg[3] &= 0xF0;
        msg[4] = 0;
        msg[5] = 1;
        answers(msg, (int) size);
    }
    free(msg);
    return 0;
}
