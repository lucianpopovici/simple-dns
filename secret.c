/* secret.c — see secret.h */
#include "secret.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define SEC_KEY_LEN 32
#define SEC_NONCE_LEN 12
#define SEC_TAG_LEN 16
#define SEC_AAD_MAX 600 /* prefix + kid + the longest Valkey key (a 255-char zone) */

typedef struct {
    sec_class_t cls;
    char kid[SEC_KID_MAX + 1];
    uint8_t key[SEC_KEY_LEN];
} sec_key_t;

typedef struct {
    sec_key_t key[SEC_KEYS_MAX];
    int n;
    unsigned require; /* bit per sec_class_t */
} sec_ring_t;

static sec_ring_t g_ring;

static const char *const g_class_names[] = {
    [SEC_NONE] = "none", [SEC_DNSSEC] = "dnssec", [SEC_TLS] = "tls",         [SEC_ACME] = "acme",
    [SEC_AUTH] = "auth", [SEC_TOKEN] = "token",   [SEC_KSKSIGN] = "ksksign",
};
#define SEC_NCLASS ((int) (sizeof(g_class_names) / sizeof(g_class_names[0])))

const char *sec_class_name(sec_class_t c) {
    return (int) c >= 0 && (int) c < SEC_NCLASS ? g_class_names[c] : "none";
}

static const struct {
    const char *name;
    sec_class_t cls;
} g_fixed[] = {
    {"cert:current", SEC_TLS},
    {"config:tls_key_pem", SEC_TLS},
    {"config:eppd_tls_key_pem", SEC_TLS},
    {"config:xfr_client_key_pem", SEC_TLS},
    {"acme:account_key", SEC_ACME},
    {"acme:star_key_pem", SEC_ACME},
    {"config:acme_client_key_pem", SEC_ACME},
    {"config:est_client_key_pem", SEC_ACME},
    {"config:tsig_secret_b64", SEC_AUTH},
    {"config:ddns_secret", SEC_AUTH},
    {"config:cookie_secret", SEC_AUTH},
    {"config:lb_radius_secret", SEC_AUTH},
    {"config:policy_token_key", SEC_TOKEN},
};

sec_class_t sec_class_of(const char *vk_key) {
    /* dnssec:[<zone>:]<name>; its other members (rollover state, dates) are public */
    static const char *const dnssec[] = {
        "zsk",         "zsk_ed25519",        "ksk",      "ksk_ed25519",
        "zsk_next",    "zsk_ed25519_next",   "ksk_next", "ksk_ed25519_next",
        "ksk_revoked", "ksk_ed25519_revoked"};
    if (!vk_key)
        return SEC_NONE;
    if (strncmp(vk_key, "dnssec:", 7) == 0) {
        const char *last = strrchr(vk_key, ':') + 1;
        for (size_t i = 0; i < sizeof(dnssec) / sizeof(dnssec[0]); i++)
            if (strcmp(last, dnssec[i]) == 0)
                return SEC_DNSSEC;
        /* not secret, but what the HSM signs: sealed so that only dnsd and ksk-signer can
         * write it (ksksig.h) */
        static const char *const ksk[] = {"ksk_pub", "ksk_ed25519_pub", "ksk_next_pub",
                                          "ksk_ed25519_next_pub"};
        for (size_t i = 0; i < sizeof(ksk) / sizeof(ksk[0]); i++)
            if (strcmp(last, ksk[i]) == 0)
                return SEC_KSKSIGN;
        if (last - vk_key > 15 && strncmp(last - 8, ":sigreq:", 8) == 0)
            return SEC_KSKSIGN;
        return SEC_NONE;
    }
    if (strncmp(vk_key, SEC_PROBE_PREFIX, sizeof(SEC_PROBE_PREFIX) - 1) == 0)
        return SEC_AUTH;
    for (size_t i = 0; i < sizeof(g_fixed) / sizeof(g_fixed[0]); i++)
        if (strcmp(vk_key, g_fixed[i].name) == 0)
            return g_fixed[i].cls;
    return SEC_NONE;
}

const char *sec_fixed_name(int i) {
    return i >= 0 && (size_t) i < sizeof(g_fixed) / sizeof(g_fixed[0]) ? g_fixed[i].name : NULL;
}

const char *sec_strerror(int rc) {
    switch (rc) {
        case SEC_OK:
            return "sealed";
        case SEC_PLAIN:
            return "plaintext";
        case SEC_E_FORMAT:
            return "not a valid sealed value";
        case SEC_E_NOKEY:
            return "no key for it in the key file";
        case SEC_E_AUTH:
            return "altered, moved from another name, or sealed with a different key";
        case SEC_E_SPACE:
            return "too long";
        case SEC_E_PLAIN_REFUSED:
            return "plaintext refused by \"require\" in the key file";
        default:
            return "internal error";
    }
}

/* ── Key file ─────────────────────────────────────────────────────────────── */

sec_class_t sec_class_by_name(const char *s) {
    for (int i = 1; i < SEC_NCLASS; i++)
        if (strcmp(s, g_class_names[i]) == 0)
            return (sec_class_t) i;
    return SEC_NONE;
}

static int kid_valid(const char *s, size_t n) {
    static const char ok[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-";
    return n >= 1 && n <= SEC_KID_MAX && strspn(s, ok) >= n;
}

static int hex_key(const char *s, uint8_t out[SEC_KEY_LEN]) {
    static const char digits[] = "0123456789abcdef";
    if (strlen(s) != 2 * SEC_KEY_LEN || strspn(s, digits) != 2 * SEC_KEY_LEN)
        return -1;
    for (int i = 0; i < SEC_KEY_LEN; i++)
        out[i] = (uint8_t) ((strchr(digits, s[2 * i]) - digits) << 4 |
                            (strchr(digits, s[2 * i + 1]) - digits));
    return 0;
}

/* One line into the ring. Returns NULL, or what is wrong with it. */
static const char *ring_line(sec_ring_t *r, char *line) {
    char *f[4], *save = NULL;
    int n = 0;
    for (char *t = strtok_r(line, " \t\r", &save); t && n < 4; t = strtok_r(NULL, " \t\r", &save))
        f[n++] = t;
    if (n == 0 || f[0][0] == '#')
        return NULL;
    if (n == 2 && strcmp(f[0], "require") == 0) {
        sec_class_t c = sec_class_by_name(f[1]);
        if (c == SEC_NONE)
            return "unknown class";
        r->require |= 1u << c;
        return NULL;
    }
    sec_class_t c = sec_class_by_name(f[0]);
    if (c == SEC_NONE)
        return "unknown class";
    if (n != 3)
        return "expected: <class> <kid> <key>";
    if (!kid_valid(f[1], strlen(f[1])))
        return "bad key id (1-32 of A-Z a-z 0-9 . _ -)";
    if (r->n == SEC_KEYS_MAX)
        return "too many keys";
    sec_key_t *k = &r->key[r->n];
    if (hex_key(f[2], k->key) != 0)
        return "the key must be 64 lowercase hex digits";
    k->cls = c;
    snprintf(k->kid, sizeof(k->kid), "%s", f[1]);
    for (int i = 0; i < r->n; i++) {
        if (r->key[i].cls == c && strcmp(r->key[i].kid, k->kid) == 0)
            return "key id used twice in this class";
        if (CRYPTO_memcmp(r->key[i].key, k->key, SEC_KEY_LEN) == 0)
            return "the same key is used twice; every class needs its own";
    }
    r->n++;
    return NULL;
}

/* Read the whole file. The checks are on the open file, so a symlink is fine
 * (Kubernetes mounts secrets that way): what it points at must qualify. */
static int read_key_file(const char *path, char *buf, size_t bufsz, char *err, size_t errsz) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (fd < 0) {
        snprintf(err, errsz, "%s: %s", path, strerror(errno));
        return -1;
    }
    struct stat st;
    const char *bad = NULL;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
        bad = "not a regular file";
    else if (st.st_uid != 0 && st.st_uid != geteuid())
        bad = "must belong to root or to the user the daemon starts as";
    /* Group read is accepted on root's files only: systemd credentials for a
     * User= service carry an ACL, which shows up as mode 0440. */
    else if ((st.st_mode & 037) != 0 || ((st.st_mode & 040) != 0 && st.st_uid != 0))
        bad = "others can access it; use mode 0400 or 0600";
    size_t len = 0;
    while (!bad && len < bufsz) {
        ssize_t r = read(fd, buf + len, bufsz - len);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            bad = strerror(errno);
        if (r <= 0)
            break;
        len += (size_t) r;
    }
    close(fd);
    if (!bad && len == bufsz)
        bad = "too large";
    if (!bad && memchr(buf, 0, len))
        bad = "not a text file";
    if (bad) {
        snprintf(err, errsz, "%s: %s", path, bad);
        return -1;
    }
    buf[len] = 0;
    return 0;
}

int sec_load_file(const char *path, char *err, size_t errsz) {
    char buf[SEC_FILE_MAX + 1];
    sec_ring_t r;
    int rc = -1, ln = 0;
    const char *bad = NULL;
    memset(&r, 0, sizeof(r));
    if (read_key_file(path, buf, sizeof(buf), err, errsz) != 0)
        goto out;
    for (char *p = buf, *nl; p && !bad; p = nl) {
        nl = strchr(p, '\n');
        if (nl)
            *nl++ = 0;
        ln++;
        bad = ring_line(&r, p);
    }
    if (bad) {
        snprintf(err, errsz, "%s line %d: %s", path, ln, bad);
        goto out;
    }
    for (int c = 1; c < SEC_NCLASS; c++) {
        int have = 0;
        for (int i = 0; i < r.n; i++)
            have |= (int) r.key[i].cls == c;
        if ((r.require & (1u << c)) && !have) {
            snprintf(err, errsz, "%s: \"require %s\" without a %s key", path, g_class_names[c],
                     g_class_names[c]);
            goto out;
        }
    }
    if (r.n == 0) {
        snprintf(err, errsz, "%s: no keys in it", path);
        goto out;
    }
    g_ring = r;
    rc = r.n;
out:
    OPENSSL_cleanse(buf, sizeof(buf));
    OPENSSL_cleanse(&r, sizeof(r));
    return rc;
}

int sec_load_env(char *err, size_t errsz) {
    const char *path = getenv("DNS_SECRETS_FILE");
    return path && path[0] ? sec_load_file(path, err, errsz) : 0;
}

/* ── Seal and open ────────────────────────────────────────────────────────── */

/* The key with this id, or the class's first one (which seals) if kid is NULL. */
static const sec_key_t *ring_find(sec_class_t c, const char *kid) {
    for (int i = 0; i < g_ring.n; i++)
        if (g_ring.key[i].cls == c && (!kid || strcmp(g_ring.key[i].kid, kid) == 0))
            return &g_ring.key[i];
    return NULL;
}

int sec_can_seal(const char *vk_key) {
    sec_class_t c = sec_class_of(vk_key);
    return c != SEC_NONE && ring_find(c, NULL) != NULL;
}

int sec_required(const char *vk_key) {
    return (g_ring.require & (1u << sec_class_of(vk_key))) != 0;
}

int sec_key_tag(sec_class_t c, int i, char out[SEC_KEYTAG_MAX]) {
    for (int k = 0; k < g_ring.n; k++) {
        if (g_ring.key[k].cls != c || i-- > 0)
            continue;
        static const char label[] = "simple-dns key check";
        uint8_t in[sizeof(label) + SEC_KEY_LEN], md[EVP_MAX_MD_SIZE] = {0};
        memcpy(in, label, sizeof(label));
        memcpy(in + sizeof(label), g_ring.key[k].key, SEC_KEY_LEN);
        int ok = EVP_Digest(in, sizeof(in), md, NULL, EVP_sha256(), NULL) == 1;
        OPENSSL_cleanse(in, sizeof(in));
        snprintf(out, SEC_KEYTAG_MAX, "%s/%02x%02x%02x%02x", g_ring.key[k].kid, md[0], md[1], md[2],
                 md[3]);
        return ok;
    }
    return 0;
}

void sec_key_summary(char *out, size_t outsz) {
    char tag[SEC_KEYTAG_MAX];
    size_t n = 0;
    if (outsz)
        out[0] = 0;
    for (int c = 1; c < SEC_NCLASS; c++)
        for (int i = 0; sec_key_tag((sec_class_t) c, i, tag); i++) {
            int w = i ? snprintf(out + n, outsz - n, "+%s", tag)
                      : snprintf(out + n, outsz - n, "%s%s%s=%s", n ? "," : "",
                                 g_ring.require & (1u << c) ? "!" : "", g_class_names[c], tag);
            if (w < 0 || (size_t) w >= outsz - n) {
                out[n] = 0;
                return;
            }
            n += (size_t) w;
        }
}

static int make_aad(const char *kid, const char *vk_key, char out[SEC_AAD_MAX]) {
    int n = snprintf(out, SEC_AAD_MAX, SEC_PREFIX "%s:%s", kid, vk_key);
    return n > 0 && n < SEC_AAD_MAX ? n : -1;
}

/* box = nonce || ciphertext || tag; the nonce is already in place. */
static int gcm_seal(const sec_key_t *k, const char *aad, int aadlen, const char *plain, int plen,
                    uint8_t *box) {
    int n = 0, ok = 0;
    uint8_t *ct = box + SEC_NONCE_LEN;
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    if (x && EVP_EncryptInit_ex(x, EVP_aes_256_gcm(), NULL, k->key, box) == 1 &&
        EVP_EncryptUpdate(x, NULL, &n, (const uint8_t *) aad, aadlen) == 1 &&
        EVP_EncryptUpdate(x, ct, &n, (const uint8_t *) plain, plen) == 1 && n == plen &&
        EVP_EncryptFinal_ex(x, ct + plen, &n) == 1 &&
        EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_GET_TAG, SEC_TAG_LEN, ct + plen) == 1)
        ok = 1;
    EVP_CIPHER_CTX_free(x);
    return ok;
}

static int gcm_open(const sec_key_t *k, const char *aad, int aadlen, uint8_t *box, int plen,
                    char *plain) {
    int n = 0, ok = 0;
    uint8_t *ct = box + SEC_NONCE_LEN;
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    if (x && EVP_DecryptInit_ex(x, EVP_aes_256_gcm(), NULL, k->key, box) == 1 &&
        EVP_DecryptUpdate(x, NULL, &n, (const uint8_t *) aad, aadlen) == 1 &&
        EVP_DecryptUpdate(x, (uint8_t *) plain, &n, ct, plen) == 1 && n == plen &&
        EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_SET_TAG, SEC_TAG_LEN, ct + plen) == 1 &&
        EVP_DecryptFinal_ex(x, (uint8_t *) plain + plen, &n) == 1)
        ok = 1;
    EVP_CIPHER_CTX_free(x);
    return ok;
}

/* nonce: NULL = random. Anything else is for the known-answer test only: a nonce
 * used twice with one key breaks GCM. */
static int seal_with(const char *vk_key, const char *plain, const uint8_t *nonce, char *out,
                     size_t outsz) {
    if (outsz)
        out[0] = 0;
    sec_class_t c = sec_class_of(vk_key);
    if (c == SEC_NONE || strncmp(plain, "enc:", 4) == 0)
        return SEC_E_FORMAT; /* the second would not be told from a sealed value */
    const sec_key_t *k = ring_find(c, NULL);
    if (!k)
        return SEC_E_NOKEY;
    size_t plen = strlen(plain);
    if (plen > SEC_SEALED_MAX)
        return SEC_E_SPACE;
    size_t boxlen = SEC_NONCE_LEN + plen + SEC_TAG_LEN;
    size_t head = strlen(SEC_PREFIX) + strlen(k->kid) + 1;
    size_t total = head + 4 * ((boxlen + 2) / 3);
    if (total > SEC_SEALED_MAX || total >= outsz)
        return SEC_E_SPACE;
    char aad[SEC_AAD_MAX];
    int aadlen = make_aad(k->kid, vk_key, aad);
    if (aadlen < 0)
        return SEC_E_FORMAT;
    uint8_t *box = malloc(boxlen);
    if (!box)
        return SEC_E_CRYPTO;
    int rc = SEC_E_CRYPTO;
    if (nonce)
        memcpy(box, nonce, SEC_NONCE_LEN);
    if ((nonce || RAND_bytes(box, SEC_NONCE_LEN) == 1) &&
        gcm_seal(k, aad, aadlen, plain, (int) plen, box)) {
        snprintf(out, outsz, SEC_PREFIX "%s:", k->kid);
        EVP_EncodeBlock((uint8_t *) out + head, box, (int) boxlen);
        rc = SEC_OK;
    }
    free(box);
    return rc;
}

int sec_seal(const char *vk_key, const char *plain, char *out, size_t outsz) {
    return seal_with(vk_key, plain, NULL, out, outsz);
}

/* Strict base64: only the one spelling EVP_EncodeBlock gives. EVP_DecodeBlock alone
 * skips white space and ignores stray bits before the padding. Returns the decoded
 * length, or -1. out needs 3 * inlen / 4 + 1 bytes, tmp inlen + 1. */
static int b64_strict(const char *in, size_t inlen, uint8_t *out, char *tmp) {
    if (inlen < 4 || inlen % 4 != 0 || inlen > SEC_SEALED_MAX)
        return -1;
    int n = EVP_DecodeBlock(out, (const uint8_t *) in, (int) inlen);
    if (n < 0)
        return -1;
    n -= (in[inlen - 1] == '=') + (in[inlen - 2] == '=');
    if (n <= 0 || EVP_EncodeBlock((uint8_t *) tmp, out, n) != (int) inlen ||
        memcmp(tmp, in, inlen) != 0)
        return -1;
    return n;
}

int sec_kid(const char *stored, char *out, size_t outsz) {
    size_t head = strlen(SEC_PREFIX);
    if (strncmp(stored, SEC_PREFIX, head) != 0)
        return 0;
    const char *id = stored + head, *end = strchr(id, ':');
    if (!end || !kid_valid(id, (size_t) (end - id)) || (size_t) (end - id) >= outsz)
        return 0;
    memcpy(out, id, (size_t) (end - id));
    out[end - id] = 0;
    return 1;
}

int sec_open(const char *vk_key, const char *stored, char *out, size_t outsz) {
    if (outsz == 0)
        return SEC_E_SPACE;
    out[0] = 0;
    sec_class_t c = sec_class_of(vk_key);
    if (c == SEC_NONE)
        return SEC_E_FORMAT;
    size_t len = strlen(stored);
    if (strncmp(stored, "enc:", 4) != 0) {
        /* an empty value is "not set", not a secret */
        if (len > 0 && sec_required(vk_key))
            return SEC_E_PLAIN_REFUSED;
        if (len >= outsz)
            return SEC_E_SPACE;
        memcpy(out, stored, len + 1);
        return SEC_PLAIN;
    }
    if (strncmp(stored, SEC_PREFIX, strlen(SEC_PREFIX)) != 0 || len > SEC_SEALED_MAX)
        return SEC_E_FORMAT;
    char kid[SEC_KID_MAX + 1], aad[SEC_AAD_MAX];
    if (!sec_kid(stored, kid, sizeof(kid)))
        return SEC_E_FORMAT;
    const char *b64 = stored + strlen(SEC_PREFIX) + strlen(kid) + 1;
    const sec_key_t *k = ring_find(c, kid);
    if (!k)
        return SEC_E_NOKEY;
    int aadlen = make_aad(kid, vk_key, aad);
    size_t blen = strlen(b64);
    uint8_t *box = malloc(blen + 4);
    char *tmp = malloc(blen + 4);
    int rc = SEC_E_FORMAT, n = -1;
    if (!box || !tmp)
        rc = SEC_E_CRYPTO;
    else if (aadlen > 0)
        n = b64_strict(b64, blen, box, tmp);
    int plen = n - SEC_NONCE_LEN - SEC_TAG_LEN;
    if (n >= 0 && plen >= 0) {
        if ((size_t) plen >= outsz)
            rc = SEC_E_SPACE;
        else if (!gcm_open(k, aad, aadlen, box, plen, out))
            rc = SEC_E_AUTH;
        else if (memchr(out, 0, (size_t) plen))
            rc = SEC_E_FORMAT; /* callers handle C strings */
        else {
            out[plen] = 0;
            rc = SEC_OK;
        }
        if (rc != SEC_OK && (size_t) plen < outsz)
            OPENSSL_cleanse(out, (size_t) plen + 1);
    }
    free(box);
    free(tmp);
    return rc;
}
