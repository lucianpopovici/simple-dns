/* libFuzzer harness for sealed values and the key file (make fuzz-secret).
 * Input: a selector byte, then either a stored value or a key-file text. */
#include "../secret.c"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char *const names[] = {"dnssec:ex.test:zsk", "cert:current", "config:zone_name"};
    static char out[256];
    if (size < 1)
        return 0;
    char *s = malloc(size);
    if (!s)
        return 0;
    memcpy(s, data + 1, size - 1);
    s[size - 1] = 0;
    if (data[0] & 1) {
        sec_ring_t r;
        memset(&r, 0, sizeof(r));
        for (char *p = s, *nl; p; p = nl) {
            nl = strchr(p, '\n');
            if (nl)
                *nl++ = 0;
            if (ring_line(&r, p))
                break;
        }
        if (r.n < 0 || r.n > SEC_KEYS_MAX)
            abort();
        free(s);
        return 0;
    }
    if (!g_ring.n) {
        char k1[] = "dnssec k1 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        if (ring_line(&g_ring, k1))
            abort();
    }
    const char *name = names[(data[0] >> 1) % 3];
    size_t outsz = data[0] & 8 ? 8 : sizeof(out);
    int rc = sec_open(name, s, out, outsz);
    if (strlen(out) >= outsz || (rc <= 0 && out[0]) ||
        (rc == SEC_OK && strncmp(s, SEC_PREFIX, strlen(SEC_PREFIX)) != 0))
        abort();
    /* what we seal, we open */
    char sealed[1024];
    if (size < 200 && sec_seal(names[0], s, sealed, sizeof(sealed)) == SEC_OK) {
        if (sec_open(names[0], sealed, out, sizeof(out)) != SEC_OK || strcmp(out, s) != 0)
            abort();
    }
    free(s);
    return 0;
}
