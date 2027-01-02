/* Secrets at rest: sealed format, key file, classes (make check-secret).
 * Includes secret.c for the fixed-nonce known-answer test. */
#include "../secret.c"

#include "dns_wire.h"

static int fails;
#define CHECK(c, ...)                                                                              \
    do {                                                                                           \
        int ok_ = (c);                                                                             \
        printf("  %s  ", ok_ ? "PASS" : "FAIL");                                                   \
        printf(__VA_ARGS__);                                                                       \
        putchar('\n');                                                                             \
        fails += !ok_;                                                                             \
    } while (0)

#define K1 "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
#define K2 "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
#define K3 "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
#define ZSK "dnssec:ex.test:zsk"

static char g_dir[] = "/tmp/secret-test-XXXXXX", g_path[64], g_err[256];

static int load_bytes(const char *text, size_t len, mode_t mode) {
    unlink(g_path);
    int fd = open(g_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || write(fd, text, len) != (ssize_t) len || fchmod(fd, mode) != 0)
        exit(2);
    close(fd);
    g_err[0] = 0;
    return sec_load_file(g_path, g_err, sizeof(g_err));
}
static int load(const char *text) {
    return load_bytes(text, strlen(text), 0600);
}

static void test_format(void) {
    static char out[SEC_SEALED_MAX + 1], s[SEC_SEALED_MAX + 1], s2[SEC_SEALED_MAX + 1];
    /* CLAUDE-key-custody.md; the same bytes come from Python's cryptography */
    static const char kat[] = "enc:v1:k1:JCQkJCQkJCQkJCQkbpTVo4iGX8dQdBxhjaU7KOZF1Pgk";
    uint8_t nonce[SEC_NONCE_LEN];
    memset(nonce, 0x24, sizeof(nonce));
    CHECK(load("dnssec k1 " K1 "\nauth k1 " K2 "\n") == 2, "key file loads");
    CHECK(seal_with(ZSK, "hello", nonce, s, sizeof(s)) == SEC_OK && !strcmp(s, kat),
          "known answer, sealing");
    CHECK(sec_open(ZSK, kat, out, sizeof(out)) == SEC_OK && !strcmp(out, "hello"),
          "known answer, opening");

    static const char *const other[] = {"dnssec:ex.test:zsk_next", "dnssec:other.test:zsk",
                                        "dnssec:zsk"};
    for (int i = 0; i < 3; i++)
        CHECK(sec_open(other[i], kat, out, sizeof(out)) == SEC_E_AUTH && !out[0],
              "moved to %s: refused", other[i]);
    CHECK(sec_open("config:ddns_secret", kat, out, sizeof(out)) == SEC_E_AUTH,
          "moved to another class with the same key id: refused");
    CHECK(sec_seal(ZSK, "hello", s, sizeof(s)) == SEC_OK &&
              sec_seal(ZSK, "hello", s2, sizeof(s2)) == SEC_OK && strcmp(s, s2),
          "sealing twice gives different values");

    /* three lengths, so all base64 paddings; every other byte in every position */
    static const char *const plain[] = {"hello", "hello1", "hello12", ""};
    int bad = 0, tried = 0;
    for (int p = 0; p < 4; p++) {
        sec_seal(ZSK, plain[p], s, sizeof(s));
        if (sec_open(ZSK, s, out, sizeof(out)) != SEC_OK || strcmp(out, plain[p]))
            bad++;
        size_t n = strlen(s);
        for (size_t i = 0; i < n; i++) {
            char keep = s[i];
            for (int b = 1; b < 256; b++) {
                if ((char) b == keep)
                    continue;
                s[i] = (char) b;
                int rc = sec_open(ZSK, s, out, sizeof(out));
                /* a change to "enc:" itself makes it plaintext, which is reported */
                if (i < 4 ? rc != SEC_PLAIN : (rc > 0 || out[0]))
                    bad++;
                tried++;
            }
            s[i] = keep;
        }
        for (size_t i = 4; i < n; i++) {
            snprintf(s2, i + 1, "%s", s);
            bad += sec_open(ZSK, s2, out, sizeof(out)) > 0;
        }
        snprintf(s2, sizeof(s2), "%.200sA", s);
        bad += sec_open(ZSK, s2, out, sizeof(out)) > 0;
        snprintf(s2, sizeof(s2), "%.200s\n", s);
        bad += sec_open(ZSK, s2, out, sizeof(out)) > 0;
    }
    CHECK(!bad, "%d altered values, all truncations and extensions: refused", tried);

    CHECK(sec_open(ZSK, "enc:v2:k1:AAAA", out, sizeof(out)) == SEC_E_FORMAT, "unknown version");
    CHECK(sec_open(ZSK, "enc:v1:kX:AAAA", out, sizeof(out)) == SEC_E_NOKEY, "unknown key id");
    CHECK(sec_open(ZSK, "-----BEGIN", out, sizeof(out)) == SEC_PLAIN && !strcmp(out, "-----BEGIN"),
          "plaintext passes through, and is reported as such");
    CHECK(sec_seal(ZSK, "enc:x", s, sizeof(s)) == SEC_E_FORMAT, "sealing \"enc:...\" refused");
    CHECK(sec_seal(ZSK, kat, s, sizeof(s)) == SEC_E_FORMAT, "sealing twice over refused");
    CHECK(sec_seal("cert:current", "x", s, sizeof(s)) == SEC_E_NOKEY && !s[0],
          "no key for the class: not sealed, nothing returned");
    CHECK(sec_seal("config:zone_name", "x", s, sizeof(s)) == SEC_E_FORMAT, "not a secret");
    sec_seal(ZSK, "hello", s, sizeof(s));
    char small[6] = "";
    CHECK(sec_open(ZSK, s, small, 5) == SEC_E_SPACE && sec_open(ZSK, s, small, 6) == SEC_OK,
          "output size respected when opening");
    CHECK(sec_seal(ZSK, "hello", s2, strlen(s)) == SEC_E_SPACE &&
              sec_seal(ZSK, "hello", s2, strlen(s) + 1) == SEC_OK,
          "and when sealing");

    CHECK(SEC_SEALED_MAX == VKC_BUF - 1, "size limit matches the Valkey client");
    static char big[SEC_SEALED_MAX + 1];
    size_t most = 0;
    for (size_t n = 48900; n < 49200; n++) {
        memset(big, 'x', n);
        big[n] = 0;
        if (sec_seal(ZSK, big, s, sizeof(s)) == SEC_OK)
            most = n;
    }
    memset(big, 'x', most);
    big[most] = 0;
    CHECK(most > 49000 && sec_seal(ZSK, big, s, sizeof(s)) == SEC_OK &&
              sec_open(ZSK, s, out, sizeof(out)) == SEC_OK && !strcmp(out, big),
          "largest value (%zu bytes) round-trips, larger ones are refused", most);
    char zone[300], name[360];
    memset(zone, 'z', 255);
    zone[255] = 0;
    snprintf(name, sizeof(name), "dnssec:%s:ksk_ed25519_next", zone);
    CHECK(sec_seal(name, "x", s, sizeof(s)) == SEC_OK &&
              sec_open(name, s, out, sizeof(out)) == SEC_OK,
          "longest zone name");
}

static void test_file(void) {
    static char out[1000], old[1000], s[1000];
    load("dnssec k1 " K1 "\n");
    sec_seal(ZSK, "hello", old, sizeof(old));
    CHECK(load("# rotated\n\n  dnssec\tk2  " K2 "\r\ndnssec k1 " K1) == 2,
          "comments, blanks, tabs, CR, no final newline");
    CHECK(sec_open(ZSK, old, out, sizeof(out)) == SEC_OK, "rotation: the old key still opens");
    CHECK(sec_seal(ZSK, "hello", s, sizeof(s)) == SEC_OK && !strncmp(s, "enc:v1:k2:", 10),
          "rotation: the first key seals");
    CHECK(sec_can_seal(ZSK) && !sec_can_seal("cert:current") && !sec_can_seal("config:zone_name"),
          "sec_can_seal");

    CHECK(load("dnssec k1 " K1 "\nrequire dnssec\n") == 1 && sec_required(ZSK) &&
              !sec_required("cert:current") && !sec_required("config:zone_name"),
          "require loads");
    CHECK(sec_open(ZSK, "-----BEGIN", out, sizeof(out)) == SEC_E_PLAIN_REFUSED && !out[0] &&
              sec_open(ZSK, "", out, sizeof(out)) == SEC_PLAIN &&
              sec_open("cert:current", "x", out, sizeof(out)) == SEC_PLAIN,
          "it refuses plaintext, for its class only");

    static const struct {
        const char *what, *text;
    } bad[] = {
        {"empty file", ""},
        {"no keys", "# none\n"},
        {"unknown class", "dnsec k1 " K1 "\n"},
        {"class in capitals", "DNSSEC k1 " K1 "\n"},
        {"no key", "dnssec k1\n"},
        {"extra field", "dnssec k1 " K1 " x\n"},
        {"short key", "dnssec k1 00\n"},
        {"long key", "dnssec k1 " K1 "00\n"},
        {"key in capitals", "dnssec k1 000102030405060708090A0B0C0D0E0F"
                            "101112131415161718191A1B1C1D1E1F\n"},
        {"colon in key id", "dnssec k:1 " K1 "\n"},
        {"key id of 33", "dnssec 123456789012345678901234567890123 " K1 "\n"},
        {"key id twice", "dnssec k1 " K1 "\ndnssec k1 " K2 "\n"},
        {"one key for two classes", "dnssec k1 " K1 "\ntls k1 " K1 "\n"},
        {"require an unknown class", "dnssec k1 " K1 "\nrequire x\n"},
        {"require without its key", "dnssec k1 " K1 "\nrequire tls\n"},
        {"good line, then a bad one", "dnssec k3 " K3 "\nx\n"},
    };
    load("dnssec k1 " K1 "\n");
    int leaked = 0;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK(load(bad[i].text) == -1 && g_err[0], "refused: %s  (%s)", bad[i].what,
              strstr(g_err, "keys") ? strstr(g_err, "keys") + 4 : g_err);
        leaked |= strstr(g_err, "00010203") != NULL || strstr(g_err, "40414243") != NULL;
    }
    CHECK(!leaked, "no key material in the messages");
    CHECK(load_bytes("dnssec k1 " K1 "\n\0", 76, 0600) == -1, "refused: NUL byte");
    static char huge[SEC_FILE_MAX + 100];
    memset(huge, '#', sizeof(huge));
    CHECK(load_bytes(huge, sizeof(huge), 0600) == -1, "refused: too large");
    static const mode_t modes[] = {0644, 0604, 0620, 0601, 0660};
    for (int i = 0; i < 5; i++)
        CHECK(load_bytes("dnssec k3 " K3 "\n", 75, modes[i]) == -1, "refused: mode %04o",
              (unsigned) modes[i]);
    int gr = load_bytes("dnssec k3 " K3 "\n", 75, 0440);
    CHECK(geteuid() == 0 ? gr == 1 : gr == -1, "mode 0440 only if it belongs to root");
    CHECK(load_bytes("dnssec k1 " K1 "\n", 75, 0400) == 1, "mode 0400");

    char ln[80], fifo[80];
    snprintf(ln, sizeof(ln), "%s/link", g_dir);
    snprintf(fifo, sizeof(fifo), "%s/fifo", g_dir);
    CHECK(symlink("keys", ln) == 0 && sec_load_file(ln, g_err, sizeof(g_err)) == 1,
          "symlink to a good file (Kubernetes)");
    chmod(g_path, 0644);
    CHECK(sec_load_file(ln, g_err, sizeof(g_err)) == -1, "refused: symlink to an open one");
    CHECK(mkfifo(fifo, 0600) == 0 && sec_load_file(fifo, g_err, sizeof(g_err)) == -1 &&
              sec_load_file(g_dir, g_err, sizeof(g_err)) == -1,
          "refused: FIFO (without blocking), directory");
    if (geteuid() == 0) {
        chmod(g_path, 0600);
        CHECK(chown(g_path, 12345, 0) == 0 && sec_load_file(g_path, g_err, sizeof(g_err)) == -1,
              "refused: owned by someone else");
    }
    CHECK(sec_open(ZSK, old, out, sizeof(out)) == SEC_OK,
          "after all that, the old keys still work");
    unlink(ln);
    unlink(fifo);

    unsetenv("DNS_SECRETS_FILE");
    CHECK(sec_load_env(g_err, sizeof(g_err)) == 0, "DNS_SECRETS_FILE unset: nothing to load");
    setenv("DNS_SECRETS_FILE", "/nonexistent/keys", 1);
    CHECK(sec_load_env(g_err, sizeof(g_err)) == -1, "DNS_SECRETS_FILE unusable: an error");
    unlink(g_path);
}

static void test_classes(void) {
    static const struct {
        const char *key;
        sec_class_t cls;
    } t[] = {
        {"dnssec:ex.test:ksk", SEC_DNSSEC},
        {"dnssec:ksk", SEC_DNSSEC},
        {"dnssec:ex.test:zsk_ed25519_next", SEC_DNSSEC},
        {"dnssec:ex.test:zsk_created", SEC_NONE},
        {"dnssec:ex.test:ksk_rollover", SEC_NONE},
        {"dnssec:zsk:zsk_created", SEC_NONE}, /* a zone called "zsk" */
        {"dnssec:", SEC_NONE},
        {"cert:current", SEC_TLS},
        {"config:tls_key_pem", SEC_TLS},
        {"config:tls_cert_pem", SEC_NONE},
        {"acme:account_key", SEC_ACME},
        {"config:tsig_secret_b64", SEC_AUTH},
        {"config:tsig_key_name", SEC_NONE},
        {"config:lb_radius_secret", SEC_AUTH},
        {"config:lb_probe_secret:edge", SEC_AUTH},
        {"config:lb_probe:edge", SEC_NONE},
        {"config:policy_token_key", SEC_TOKEN},
        {"", SEC_NONE},
    };
    int bad = 0;
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++)
        if (sec_class_of(t[i].key) != t[i].cls) {
            printf("  %s -> %s\n", t[i].key, sec_class_name(sec_class_of(t[i].key)));
            bad++;
        }
    CHECK(!bad && sec_class_of(NULL) == SEC_NONE, "classes of Valkey keys");
}

static void test_key_tags(void) {
    char a[SEC_KEYTAG_MAX], b[SEC_KEYTAG_MAX], s[256], want[256];
    load("dnssec k2 " K1 "\ndnssec k1 " K2 "\ntls k1 " K3 "\nrequire tls\n");
    CHECK(sec_key_tag(SEC_DNSSEC, 0, a) && sec_key_tag(SEC_DNSSEC, 1, b) && !strncmp(a, "k2/", 3) &&
              !strncmp(b, "k1/", 3) && strcmp(a + 3, b + 3) != 0 &&
              !sec_key_tag(SEC_DNSSEC, 2, s) && !sec_key_tag(SEC_AUTH, 0, s),
          "key tags in file order");
    snprintf(want, sizeof(want), "dnssec=%s+%s,!tls=k1/", a, b);
    sec_key_summary(s, sizeof(s));
    CHECK(!strncmp(s, want, strlen(want)) && !strstr(s, "0123") && strlen(s) == strlen(want) + 8,
          "summary: %s", s);
    sec_key_summary(s, 8);
    CHECK(strlen(s) < 8, "a short buffer is not overrun");
    int n = 0;
    for (; sec_fixed_name(n); n++)
        if (sec_class_of(sec_fixed_name(n)) == SEC_NONE)
            break;
    CHECK(n == 13 && !sec_fixed_name(n) && !sec_fixed_name(-1), "fixed names");
}

int main(void) {
    if (!mkdtemp(g_dir))
        return 2;
    snprintf(g_path, sizeof(g_path), "%s/keys", g_dir);
    test_classes();
    test_format();
    test_file();
    test_key_tags();
    rmdir(g_dir);
    printf(fails ? "  %d FAILED\n" : "  OK\n", fails);
    return fails != 0;
}
