/* Reads "<name> <type number> <response in hex>" lines and prints what resolverd makes of each
 * denial: secure, insecure or bogus. For tests/test_resolver_validate.py. */
#define UNIT_TEST 1
#include "resolverd.c"

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++)
        dnssec_add_trust_anchor(argv[i]);
    static char line[140000], hex[131072];
    static uint8_t pkt[65536];
    char name[300];
    unsigned type;
    while (fgets(line, sizeof(line), stdin)) {
        if (sscanf(line, "%299s %u %131071s", name, &type, hex) != 3)
            return 1;
        nsec_proof_t proofs[MAX_NEG_PROOFS];
        int n = 0, len = hex_dec(hex, pkt, sizeof(pkt));
        uint32_t cap = UINT32_MAX;
        dnssec_status_t st = dnssec_validate_negative(pkt, len, name, (uint16_t) type, proofs,
                                                      MAX_NEG_PROOFS, &n, &cap);
        puts(st == DNSSEC_SECURE ? "secure" : st == DNSSEC_BOGUS ? "bogus" : "insecure");
    }
    return 0;
}
