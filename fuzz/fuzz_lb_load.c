/* libFuzzer harness for lb_load.c: answers of an SNMP agent (version 2c, and version 3
 * with and without a valid MAC) and pages of metrics. */
#include "../lb_load.c"

static void walk(reply_t *r) {
    dec_t vb, o, v;
    double d;
    oid_t root;
    oid_parse(OID_CPU, &root);
    while (want(&r->binds, 0x30, &vb) && want(&vb, 0x06, &o)) {
        (void) oid_under(&o, &root);
        int tag = take(&vb, &v);
        (void) snmp_number(tag, v, &d);
    }
    (void) snmp_report(r);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n) {
    if (n < 1 || n > 60000)
        return 0;
    const int mode = *data++ % 4;
    n--;
    if (mode < 3) {
        lbl_result_t res = {0};
        snmp_t s = {.v3 = mode > 0,
                    .priv = mode == 2,
                    .md = EVP_sha256(),
                    .key_len = 32,
                    .mac_len = mode == 2 ? 0 : 24,
                    .engine_len = 5,
                    .res = &res,
                    .user = "u"};
        uint8_t *buf = malloc(n ? n : 1), *plain = malloc(n ? n : 1);
        reply_t r;
        memcpy(buf, data, n);
        /* the id it has to carry: whatever a version 2c or 3 message has in that place */
        if (snmp_open(&s, buf, n, 0x11223344, plain, &r))
            walk(&r);
        free(buf);
        free(plain);
        return 0;
    }
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0)
        return 0;
    (void) !write(fd[1], data, n);
    close(fd[1]);
    conn_t c = {.fd = fd[0], .until = now_ms() + 1000};
    series_t w[2] = {{.on = 1}, {.on = 1}};
    selector_parse("a", &w[0].sel);
    selector_parse("b{c=\"d\",e=\"\\\"\"}", &w[1].sel);
    page_read(&c, w, 2);
    close(fd[0]);
    char *t = strndup((const char *) data, n);
    selector_t sel;
    oid_t o;
    selector_parse(t, &sel);
    oid_parse(t, &o);
    lbl_target_t tg = {.kind = LBL_PROMETHEUS, .profile = t};
    lbl_result_t res;
    profile_t p;
    profile_read(&tg, &p, &res);
    free(t);
    return 0;
}
