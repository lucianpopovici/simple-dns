/* Connects to Valkey 1000 times, and fails to 1000 times, under AddressSanitizer: nothing
 * may leak. Run by tests/test_valkey_tls.py: vkc_tls_leak PORT WRONG_PORT */
#include "dns_wire.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

#define PW "pw-for-check-valkey-tls" /* as in test_valkey_tls.py */

int main(int argc, char **argv) {
    static vkc_conn_t c = {.fd = -1};
    static vkc_reply_t r;
    int ok = 0, bad = 0;
    signal(SIGPIPE, SIG_IGN);
    if (argc != 3)
        return 2;
    for (int i = 0; i < 1000; i++) {
        c.retry_after_ms = 0;
        if (vkc_connect_to(&c, "127.0.0.1", atoi(argv[1]), PW) == 0 &&
            vkc_cmd(&c, &r, 1, "PING") == 0)
            ok++;
        if (i % 2)
            vkc_drop(&c); /* else the next connect drops it */
    }
    for (int i = 0; i < 1000; i++) {
        c.retry_after_ms = 0;
        bad += vkc_connect_to(&c, "127.0.0.1", atoi(argv[2]), PW) < 0;
    }
    vkc_drop(&c);
    SSL_CTX_free(vkc_tls_ctx());
    printf("%d %d\n", ok, bad);
    return ok != 1000 || bad != 1000;
}
