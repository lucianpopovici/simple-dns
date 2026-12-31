/* ksk-signer — the KSKs of zones, in an HSM (CLAUDE-ksk-hsm.md, Add 2).
 *
 * Run by a timer, as a user of its own. dnsd never talks to the HSM: it stores what it wants
 * signed, sealed (ksksig.h), and this program signs it with PKCS#11 if it is what a zone may
 * publish. A set with a KSK that is neither in the
 * HSM nor known from a rollover started here is refused.
 *
 * Settings, from the environment:
 *   KSK_PKCS11_MODULE   the PKCS#11 library, e.g. /usr/lib/softhsm/libsofthsm2.so
 *   KSK_TOKEN           the label of the token
 *   KSK_PIN_FILE        a file with its PIN (or "pin" in $CREDENTIALS_DIRECTORY)
 *   KSK_STATE_DIR       default $STATE_DIRECTORY, else /var/lib/ksk-signer
 *   DNS_SECRETS_FILE    a key file with the ksksign key, and best no other
 *   DNS_VALKEY_HOST, _PORT, _PASSWORD
 * Exit status: 0 done, 1 a problem, 2 usage. */
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <p11-kit/pkcs11.h>

#include "dns_wire.h"
#include "ksksig.h"
#include "secret.h"

#define P256 13
#define ED25519 15
#define WARN_LEFT (5 * 86400)
#define LABEL "dnssec:" /* and the zone: CKA_LABEL of its keys */

static void usage(void) {
    fputs("usage: ksk-signer create ZONE            make a KSK pair in the HSM\n"
          "       ksk-signer start [--replace] ZONE begin a rollover of the zone to that pair\n"
          "                                         --replace: the HSM with the old one is lost\n"
          "       ksk-signer run                    sign what dnsd asks for (from a timer)\n"
          "       ksk-signer status                 keys, signatures and days left\n"
          "       ksk-signer retire-key ZONE TAG    delete an old key from the HSM\n"
          "Settings: KSK_PKCS11_MODULE, KSK_TOKEN, KSK_PIN_FILE, KSK_STATE_DIR,\n"
          "DNS_SECRETS_FILE (class ksksign), DNS_VALKEY_HOST, _PORT, _PASSWORD.\n",
          stderr);
    exit(2);
}

static void die(const char *fmt, ...) __attribute__((format(printf, 1, 2), noreturn));
static void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("ksk-signer: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    exit(1);
}

/* ── The HSM ──────────────────────────────────────────────────────────────── */

typedef struct {
    char zone[256];
    uint8_t rd[KSIG_RD_MAX]; /* its DNSKEY rdata */
    int len;
    uint16_t tag;
    CK_OBJECT_HANDLE priv, pub;
} hkey_t;

static CK_FUNCTION_LIST *p11;
static CK_SESSION_HANDLE g_ses;
static hkey_t *g_key;
static int g_nkey;

static void ck(CK_RV rv, const char *what) {
    if (rv != CKR_OK)
        die("the HSM: %s: error 0x%lx", what, (unsigned long) rv);
}

static void read_pin(char *pin, size_t cap) {
    char path[600];
    const char *f = getenv("KSK_PIN_FILE"), *cd = getenv("CREDENTIALS_DIRECTORY");
    if (f && f[0])
        snprintf(path, sizeof(path), "%s", f);
    else if (cd && cd[0])
        snprintf(path, sizeof(path), "%s/pin", cd);
    else
        die("KSK_PIN_FILE is not set");
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read(fd, pin, cap - 1);
    if (fd >= 0)
        close(fd);
    if (n <= 0)
        die("%s: %s", path, n < 0 ? strerror(errno) : "empty");
    pin[n] = 0;
    pin[strcspn(pin, "\r\n")] = 0;
}

static CK_SLOT_ID find_token(const char *label) {
    CK_SLOT_ID slot[64], found = 0;
    CK_ULONG n = 64;
    int hits = 0;
    char want[33];
    snprintf(want, sizeof(want), "%-32.32s", label);
    ck(p11->C_GetSlotList(CK_TRUE, slot, &n), "list of slots");
    for (CK_ULONG i = 0; i < n; i++) {
        CK_TOKEN_INFO t;
        if (p11->C_GetTokenInfo(slot[i], &t) == CKR_OK && memcmp(t.label, want, 32) == 0) {
            found = slot[i];
            hits++;
        }
    }
    if (hits != 1)
        die("the HSM: %s token is called '%s'", hits ? "more than one" : "no", label);
    return found;
}

/* The DNSKEY rdata of a public key object. Length, or 0. */
static int read_public(CK_OBJECT_HANDLE o, uint8_t rd[KSIG_RD_MAX]) {
    CK_KEY_TYPE kt = 0;
    CK_BYTE pt[128];
    CK_ATTRIBUTE a[] = {{CKA_KEY_TYPE, &kt, sizeof(kt)}, {CKA_EC_POINT, pt, sizeof(pt)}};
    if (p11->C_GetAttributeValue(g_ses, o, a, 2) != CKR_OK)
        return 0;
    const uint8_t *p = pt;
    CK_ULONG n = a[1].ulValueLen;
    /* a DER octet string; some HSMs leave that out */
    if (n > 2 && p[0] == 4 && p[1] == n - 2) {
        p += 2;
        n -= 2;
    }
    put16(rd, 0, 257);
    rd[2] = 3;
    if (kt == CKK_EC && n == 65 && p[0] == 4) {
        rd[3] = P256;
        memcpy(rd + 4, p + 1, 64);
        return 68;
    }
    if (kt == CKK_EC_EDWARDS && n == 32) {
        rd[3] = ED25519;
        memcpy(rd + 4, p, 32);
        return 36;
    }
    return 0;
}

/* All of our keys: the private ones with a label of ours, each with the public object of the
 * same id. */
static void load_keys(void) {
    static CK_OBJECT_HANDLE obj[4096];
    CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY, pcls = CKO_PUBLIC_KEY;
    CK_ATTRIBUTE t = {CKA_CLASS, &cls, sizeof(cls)};
    CK_ULONG n = 0, got = 0;
    ck(p11->C_FindObjectsInit(g_ses, &t, 1), "search");
    do {
        ck(p11->C_FindObjects(g_ses, obj + n, 4096 - n, &got), "search");
        n += got;
    } while (got && n < 4096);
    p11->C_FindObjectsFinal(g_ses);
    free(g_key);
    g_nkey = 0;
    if (!(g_key = calloc(n + 1, sizeof(*g_key))))
        die("out of memory");
    for (CK_ULONG i = 0; i < n; i++) {
        char label[sizeof(((hkey_t *) 0)->zone) + 6] = "";
        CK_BYTE id[64];
        CK_ATTRIBUTE a[] = {{CKA_LABEL, label, sizeof(label) - 1}, {CKA_ID, id, sizeof(id)}};
        if (p11->C_GetAttributeValue(g_ses, obj[i], a, 2) != CKR_OK ||
            strncmp(label, LABEL, strlen(LABEL)) != 0)
            continue;
        CK_ATTRIBUTE pt[] = {{CKA_CLASS, &pcls, sizeof(pcls)},
                             {CKA_LABEL, label, strlen(label)},
                             {CKA_ID, id, a[1].ulValueLen}};
        CK_OBJECT_HANDLE pub[2];
        CK_ULONG np = 0;
        ck(p11->C_FindObjectsInit(g_ses, pt, 3), "search");
        ck(p11->C_FindObjects(g_ses, pub, 2, &np), "search");
        p11->C_FindObjectsFinal(g_ses);
        hkey_t *k = &g_key[g_nkey];
        if (np != 1 || (k->len = read_public(pub[0], k->rd)) == 0) {
            fprintf(stderr, "ksk-signer: a key labelled %s is not usable: ignored\n", label);
            continue;
        }
        snprintf(k->zone, sizeof(k->zone), "%s", label + strlen(LABEL));
        k->tag = dnskey_keytag(k->rd, k->len);
        k->priv = obj[i];
        k->pub = pub[0];
        g_nkey++;
    }
}

static void hsm_open(void) {
    const char *mod = getenv("KSK_PKCS11_MODULE"), *token = getenv("KSK_TOKEN");
    if (!mod || !mod[0] || !token || !token[0])
        die("KSK_PKCS11_MODULE and KSK_TOKEN must be set");
    void *h = dlopen(mod, RTLD_NOW | RTLD_LOCAL);
    CK_C_GetFunctionList get = NULL;
    if (h)
        *(void **) &get = dlsym(h, "C_GetFunctionList");
    if (!get)
        die("%s: %s", mod, dlerror());
    ck(get(&p11), "function list");
    ck(p11->C_Initialize(NULL), "start");
    CK_SLOT_ID slot = find_token(token);
    ck(p11->C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &g_ses),
       "session");
    char pin[256];
    read_pin(pin, sizeof(pin));
    CK_RV rv = p11->C_Login(g_ses, CKU_USER, (CK_UTF8CHAR *) pin, strlen(pin));
    OPENSSL_cleanse(pin, sizeof(pin));
    if (rv == CKR_PIN_INCORRECT) /* never again on its own: a few wrong ones lock the token */
        die("the HSM: the PIN is wrong. Stop the timer until it is right");
    ck(rv, "login");
    load_keys();
}

static void hsm_close(void) {
    if (p11) {
        p11->C_CloseSession(g_ses);
        p11->C_Finalize(NULL);
    }
}

static const hkey_t *key_by(const char *zone, uint8_t alg, uint16_t tag) {
    for (int i = 0; i < g_nkey; i++)
        if (strcasecmp(g_key[i].zone, zone) == 0 && g_key[i].rd[3] == alg && g_key[i].tag == tag)
            return &g_key[i];
    return NULL;
}

static const hkey_t *key_rd(const char *zone, const uint8_t *rd, int len) {
    for (int i = 0; i < g_nkey; i++)
        if (strcasecmp(g_key[i].zone, zone) == 0 && g_key[i].len == len &&
            memcmp(g_key[i].rd, rd, (size_t) len) == 0)
            return &g_key[i];
    return NULL;
}

/* The signature, checked. 0, or -1. */
static int sign(const hkey_t *k, const char *zone, const ksig_set_t *s, uint8_t out[KSIG_RRSIG_MAX],
                int *len) {
    uint8_t tbs[KSIG_TBS_MAX], md[EVP_MAX_MD_SIZE];
    uint32_t now = (uint32_t) time(NULL);
    int hlen, n = ksig_tbs(zone, s, k->rd[3], k->tag, now - 3600, now + KSIG_VALIDITY, tbs, &hlen);
    CK_BYTE sig[128];
    CK_ULONG sl = sizeof(sig);
    CK_MECHANISM m = {k->rd[3] == P256 ? CKM_ECDSA : CKM_EDDSA, NULL, 0};
    if (n < 0 || EVP_Digest(tbs, (size_t) n, md, NULL, EVP_sha256(), NULL) != 1)
        return -1;
    CK_RV rv = p11->C_SignInit(g_ses, &m, k->priv);
    if (rv == CKR_OK)
        rv = k->rd[3] == P256 ? p11->C_Sign(g_ses, md, 32, sig, &sl)
                              : p11->C_Sign(g_ses, tbs, (CK_ULONG) n, sig, &sl);
    if (rv != CKR_OK || sl != 64) {
        fprintf(stderr, "ksk-signer: %s: the HSM does not sign with key %u: error 0x%lx\n", zone,
                k->tag, (unsigned long) rv);
        return -1;
    }
    memcpy(out, tbs, (size_t) hlen);
    memcpy(out + hlen, sig, 64);
    *len = hlen + 64;
    if (!ksig_verify(zone, s, k->rd, k->len, out, *len)) {
        fprintf(stderr, "ksk-signer: %s: a signature by key %u is wrong: not used\n", zone, k->tag);
        return -1;
    }
    return 0;
}

/* ── Valkey ───────────────────────────────────────────────────────────────── */

static struct {
    vkc_conn_t c;
    const char *host, *pass;
    int port;
} g;

static void vk_open(void) {
    char err[256];
    const char *port = getenv("DNS_VALKEY_PORT");
    signal(SIGPIPE, SIG_IGN); /* SSL_write() raises it */
    if (vkc_tls_init() < 0)
        exit(1);
    if (sec_load_env(err, sizeof(err)) < 0)
        die("%s", err);
    if (!sec_can_seal("dnssec:x:ksk_pub"))
        die("DNS_SECRETS_FILE has no ksksign key (dns-secret keygen ksksign)");
    char keys[1024];
    sec_key_summary(keys, sizeof(keys));
    snprintf(vkc_client_name, sizeof(vkc_client_name), VKC_CLIENT_NAME ":ksk-signer:%.700s", keys);
    g.host = getenv("DNS_VALKEY_HOST");
    g.pass = getenv("DNS_VALKEY_PASSWORD");
    g.host = g.host && g.host[0] ? g.host : "127.0.0.1";
    g.pass = g.pass ? g.pass : "";
    g.port = port && port[0] ? atoi(port) : 6379;
    g.c.fd = -1;
    if (vkc_connect_to(&g.c, g.host, g.port, g.pass) < 0)
        die("cannot connect to Valkey");
    char want[VKC_STORE_IDLEN] = "";
    snprintf(want, sizeof(want), "%s", getenv("DNS_STORE_ID") ? getenv("DNS_STORE_ID") : "");
    if (vkc_store_check(want, &g.c, g.host, g.port, g.pass) != 1)
        die("this Valkey does not have the expected data");
}

/* 1 = in out, 0 = absent. Exits if Valkey does not say. */
static int get(const char *key, char *out, size_t cap) {
    static vkc_reply_t r;
    if (vkc_cmd(&g.c, &r, 2, "GET", key) < 0 || (r.type != 2 && r.type != 4))
        die("GET %s: %s", key, r.type == 1 ? r.str : "no answer from Valkey");
    snprintf(out, cap, "%s", r.type == 2 ? r.str : "");
    return r.type == 2;
}

static int zget(const char *zone, const char *what, char *out, size_t cap) {
    char k[400];
    snprintf(k, sizeof(k), "dnssec:%.255s:%s", zone, what);
    return get(k, out, cap);
}

/* What is sealed under dnssec:<zone>:<what>: 1, 0 absent, -1 not usable. */
static int zopen(const char *zone, const char *what, char *out, size_t cap) {
    static char v[VKC_BUF];
    char k[400];
    snprintf(k, sizeof(k), "dnssec:%.255s:%s", zone, what);
    if (!get(k, v, sizeof(v)))
        return 0;
    return sec_open(k, v, out, cap) == SEC_OK ? 1 : -1; /* SEC_PLAIN: anyone wrote it */
}

typedef struct {
    char **name;
    int n;
} names_t;

static int by_name(const void *a, const void *b) {
    return strcmp(*(char *const *) a, *(char *const *) b);
}

static names_t scan(const char *pattern) {
    static vkc_reply_t r;
    char cursor[32] = "0";
    names_t l = {0};
    do {
        if (vkc_cmd(&g.c, &r, 6, "SCAN", cursor, "MATCH", pattern, "COUNT", "500") < 0 ||
            r.type != 5 || r.count != 2 || vkc_parse(&g.c, &r) < 0 || r.type != 2)
            die("Valkey refuses SCAN");
        snprintf(cursor, sizeof(cursor), "%.31s", r.str);
        if (vkc_parse(&g.c, &r) < 0 || r.type != 5)
            die("unexpected reply to SCAN");
        for (int left = r.count; left > 0; left--) {
            if (vkc_parse(&g.c, &r) < 0)
                die("lost the connection to Valkey");
            char **p = realloc(l.name, (size_t) (l.n + 1) * sizeof(*p));
            if (!p || !(p[l.n] = strdup(r.str)))
                die("out of memory");
            l.name = p;
            l.n++;
        }
    } while (strcmp(cursor, "0") != 0);
    if (l.n)
        qsort(l.name, (size_t) l.n, sizeof(*l.name), by_name);
    int n = 0;
    for (int i = 0; i < l.n; i++) {
        if (n && strcmp(l.name[n - 1], l.name[i]) == 0)
            free(l.name[i]);
        else
            l.name[n++] = l.name[i];
    }
    l.n = n;
    return l;
}

static void free_names(names_t *l) {
    for (int i = 0; i < l->n; i++)
        free(l->name[i]);
    free(l->name);
}

/* ── State of our own ─────────────────────────────────────────────────────────
 * What Valkey must not be asked about, one line each: <zone> <kind> <DNSKEY rdata, or ->
 *   used      this HSM key has signed for the zone: it is not a new one
 *   software  the old KSK that dnsd has itself, in a rollover to the HSM
 *   learn     such a rollover was started; the first set that dnsd asks for tells the keys */

typedef struct {
    char zone[256], kind[16], rd[2 * KSIG_RD_MAX + 1];
} note_t;
static struct {
    note_t *l;
    int n, changed, fd;
    char path[600];
} st = {.fd = -1};

static void st_load(void) {
    const char *d = getenv("KSK_STATE_DIR"), *sd = getenv("STATE_DIRECTORY");
    d = d && d[0] ? d : sd && sd[0] ? sd : "/var/lib/ksk-signer";
    char lock[640];
    snprintf(st.path, sizeof(st.path), "%.500s/state", d);
    snprintf(lock, sizeof(lock), "%.500s/lock", d);
    st.fd = open(lock, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (st.fd < 0 || flock(st.fd, LOCK_EX) != 0) /* the timer and a person at the same time */
        die("%s: %s", lock, strerror(errno));
    FILE *f = fopen(st.path, "re");
    if (!f && errno != ENOENT)
        die("%s: %s", st.path, strerror(errno));
    note_t x;
    char line[600];
    while (f && fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%255s %15s %136s", x.zone, x.kind, x.rd) != 3)
            die("%s is damaged", st.path);
        note_t *p = realloc(st.l, (size_t) (st.n + 1) * sizeof(*p));
        if (!p)
            die("out of memory");
        st.l = p;
        st.l[st.n++] = x;
    }
    if (f)
        fclose(f);
}

static int st_has(const char *zone, const char *kind, const char *rd) {
    int n = 0;
    for (int i = 0; i < st.n; i++)
        n += strcasecmp(st.l[i].zone, zone) == 0 && strcmp(st.l[i].kind, kind) == 0 &&
             (!rd || strcmp(st.l[i].rd, rd) == 0);
    return n;
}

static void st_add(const char *zone, const char *kind, const char *rd) {
    if (st_has(zone, kind, rd))
        return;
    note_t *p = realloc(st.l, (size_t) (st.n + 1) * sizeof(*p));
    if (!p)
        die("out of memory");
    st.l = p;
    snprintf(p[st.n].zone, sizeof(p->zone), "%s", zone);
    snprintf(p[st.n].kind, sizeof(p->kind), "%s", kind);
    snprintf(p[st.n++].rd, sizeof(p->rd), "%s", rd);
    st.changed = 1;
}

static void st_drop(const char *zone, const char *kind, const char *rd) {
    int n = 0;
    for (int i = 0; i < st.n; i++) {
        if (strcasecmp(st.l[i].zone, zone) == 0 && strcmp(st.l[i].kind, kind) == 0 &&
            (!rd || strcmp(st.l[i].rd, rd) == 0))
            continue;
        if (n != i)
            st.l[n] = st.l[i];
        n++;
    }
    st.changed |= n != st.n;
    st.n = n;
}

static void st_save(void) {
    char tmp[640];
    if (!st.changed)
        return;
    snprintf(tmp, sizeof(tmp), "%s.new", st.path);
    FILE *f = fopen(tmp, "we");
    if (!f)
        die("%s: %s", tmp, strerror(errno));
    for (int i = 0; i < st.n; i++)
        fprintf(f, "%s %s %s\n", st.l[i].zone, st.l[i].kind, st.l[i].rd);
    if (fflush(f) != 0 || fsync(fileno(f)) != 0 || fclose(f) != 0 || rename(tmp, st.path) != 0)
        die("%s: %s", st.path, strerror(errno));
    st.changed = 0;
}

/* ── run ──────────────────────────────────────────────────────────────────── */

typedef struct {
    char key[400], hash[65], zone[256];
    ksig_set_t s;
    time_t at;
    int bad;
} req_t;

/* May this key be a KSK of the zone? */
static int known_ksk(const char *zone, const uint8_t *rd, int len) {
    char hex[2 * KSIG_RD_MAX + 1];
    if (key_rd(zone, rd, len))
        return 1;
    hex_enc(rd, len, hex);
    return st_has(zone, "software", hex);
}

/* NULL, or why nobody may have this set signed. A signature over a ZSK of somebody else would
 * let him forge the zone, without us, until it ends. */
static const char *unfit(const char *zone, const ksig_set_t *s) {
    static char why[200];
    if (s->type != DNS_TYPE_DNSKEY && s->type != DNS_TYPE_CDS && s->type != DNS_TYPE_CDNSKEY)
        return "not a type that a KSK signs";
    int zsk[2] = {0, 0}, unknown = 0;
    for (int i = 0; i < s->n; i++) {
        const uint8_t *rd = s->rd[i];
        int len = s->len[i], ok = 0;
        if (s->type == DNS_TYPE_CDS) {
            uint8_t ds[36];
            for (int k = 0; k < g_nkey && !ok; k++)
                ok = strcasecmp(g_key[k].zone, zone) == 0 &&
                     ksig_cds(zone, g_key[k].rd, g_key[k].len, ds) == 0 && len == 36 &&
                     memcmp(ds, rd, 36) == 0;
            for (int k = 0; k < st.n && !ok; k++) {
                uint8_t sw[KSIG_RD_MAX];
                if (strcasecmp(st.l[k].zone, zone) != 0 || strcmp(st.l[k].kind, "software") != 0)
                    continue;
                int n = hex_dec(st.l[k].rd, sw, sizeof(sw));
                ok = ksig_cds(zone, sw, n, ds) == 0 && len == 36 && memcmp(ds, rd, 36) == 0;
            }
            if (!ok)
                return "a CDS for a key that is not a KSK of the zone";
            continue;
        }
        int ed = len > 3 && rd[3] == ED25519;
        if (len != (ed ? 36 : 68) || rd[2] != 3 || (rd[3] != ED25519 && rd[3] != P256))
            return "a key that dnsd does not make";
        unsigned flags = get16(rd, 0);
        if (flags == 256 && s->type == DNS_TYPE_DNSKEY) {
            if (++zsk[ed] > 2)
                return "too many ZSKs";
        } else if (flags != 257) {
            return "a key with unknown flags";
        } else if (!known_ksk(zone, rd, len)) {
            unknown++;
            snprintf(why, sizeof(why), "KSK %u is not one of the zone's", dnskey_keytag(rd, len));
        }
    }
    return unknown ? why : NULL;
}

/* The first set of a rollover from a software KSK, with our new keys in it: who that is. dnsd
 * vouches for it with the seal; from now on it is only this one. */
static void learn(const char *zone, const ksig_set_t *s) {
    int per[2] = {0, 0}, ours = 0;
    if (s->type != DNS_TYPE_DNSKEY || !st_has(zone, "learn", NULL))
        return;
    for (int i = 0; i < s->n; i++)
        if (key_rd(zone, s->rd[i], s->len[i]))
            ours++;
        else if (get16(s->rd[i], 0) == 257)
            per[s->rd[i][3] == ED25519]++;
    if (per[0] != 1 || per[1] != 1 || ours != 2)
        return;
    for (int i = 0; i < s->n; i++) {
        char hex[2 * KSIG_RD_MAX + 1];
        if (get16(s->rd[i], 0) != 257 || key_rd(zone, s->rd[i], s->len[i]))
            continue;
        hex_enc(s->rd[i], s->len[i], hex);
        st_add(zone, "software", hex);
        printf("%s: the old KSK in dnsd is %u\n", zone, dnskey_keytag(s->rd[i], s->len[i]));
    }
    st_drop(zone, "learn", NULL);
}

/* How long the stored signatures last that every signer in s->by has to have made. */
static long left(const char *zone, const ksig_set_t *s, const char *hash) {
    char what[80];
    static char v[VKC_BUF];
    long min = KSIG_VALIDITY + 86400;
    snprintf(what, sizeof(what), "sig:%s", hash);
    if (!zget(zone, what, v, sizeof(v)))
        return -1;
    for (int b = 0; b < s->nby; b++) {
        const hkey_t *k = key_by(zone, s->by[b].alg, s->by[b].tag);
        const char *p = v;
        uint8_t sig[KSIG_RRSIG_MAX];
        long best = -1;
        for (int n; k && (n = ksig_stored_next(&p, sig)) > 0;)
            if (ksig_verify(zone, s, k->rd, k->len, sig, n))
                best = (long) (int32_t) (ksig_expiry(sig) - (uint32_t) time(NULL));
        min = best < min ? best : min;
    }
    return min;
}

static const char *type_name(uint16_t t) {
    return t == DNS_TYPE_DNSKEY ? "DNSKEY" : t == DNS_TYPE_CDS ? "CDS" : "CDNSKEY";
}

/* 1 signed, 0 nothing to do, -1 failed. */
static int serve(const req_t *q) {
    static vkc_reply_t r;
    char val[KSIG_STORED_MAX], key[400];
    size_t o = 0;
    if (left(q->zone, &q->s, q->hash) > KSIG_RENEW)
        return 0;
    for (int b = 0; b < q->s.nby; b++) {
        const hkey_t *k = key_by(q->zone, q->s.by[b].alg, q->s.by[b].tag);
        uint8_t sig[KSIG_RRSIG_MAX];
        char hex[2 * KSIG_RD_MAX + 1];
        int n;
        if (!k) {
            fprintf(stderr, "ksk-signer: %s: this HSM does not have KSK %u\n", q->zone,
                    q->s.by[b].tag);
            return -1;
        }
        if (sign(k, q->zone, &q->s, sig, &n) != 0)
            return -1;
        if (b)
            val[o++] = ',';
        hex_enc(sig, n, val + o);
        o += 2 * (size_t) n;
        hex_enc(k->rd, k->len, hex);
        st_add(q->zone, "used", hex);
    }
    st_save();
    snprintf(key, sizeof(key), "dnssec:%.255s:sig:%s", q->zone, q->hash);
    if (vkc_cmd(&g.c, &r, 3, "SET", key, val) < 0 || r.type != 0)
        die("%s: not stored: %s", q->zone, r.type == 1 ? r.str : "no answer from Valkey");
    printf("%s: signed %s", q->zone, type_name(q->s.type));
    for (int i = 0; i < q->s.n; i++)
        printf("%s%u", i ? "," : " with keys ",
               q->s.type == DNS_TYPE_CDS ? get16(q->s.rd[i], 0)
                                         : dnskey_keytag(q->s.rd[i], q->s.len[i]));
    printf(" by");
    for (int b = 0; b < q->s.nby; b++)
        printf(" %u", q->s.by[b].tag);
    putchar('\n');
    return 1;
}

/* Every request, DNSKEY first: learn() needs that. */
static req_t *requests(int *n) {
    names_t l = scan("dnssec:*:sigreq:*");
    req_t *q = calloc((size_t) l.n + 1, sizeof(*q));
    if (!q)
        die("out of memory");
    *n = 0;
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < l.n; i++) {
            char text[KSIG_REQ_MAX], what[80], hash[65];
            req_t *x = &q[*n];
            const char *h = strrchr(l.name[i], ':') + 1;
            int zl = (int) (h - l.name[i]) - 15;
            if (strlen(h) != 64 || zl < 1 || zl > 255)
                continue;
            snprintf(x->zone, sizeof(x->zone), "%.*s", zl, l.name[i] + 7);
            snprintf(x->hash, sizeof(x->hash), "%s", h);
            snprintf(what, sizeof(what), "sigreq:%s", h);
            char zone[256];
            int rc = zopen(x->zone, what, text, sizeof(text));
            if (rc == 0)
                continue; /* gone meanwhile */
            x->bad = rc < 0 || ksig_req_read(text, zone, &x->s, &x->at) != 0 ||
                     strcasecmp(zone, x->zone) != 0 || ksig_hash(x->zone, &x->s, hash) != 0 ||
                     strcmp(hash, h) != 0;
            if ((!x->bad && x->s.type == DNS_TYPE_DNSKEY) != (pass == 0))
                continue;
            (*n)++;
        }
    free_names(&l);
    return q;
}

static int run(void) {
    int n, bad = 0;
    time_t now = time(NULL);
    req_t *q = requests(&n);
    for (int i = 0; i < n; i++) {
        const char *why = NULL;
        if (q[i].bad)
            why = "it is not sealed by dnsd, or was altered";
        else if (q[i].at > now + 300 || now - q[i].at > KSIG_REQ_MAX_AGE)
            why = "its date is not of today: does dnsd run?";
        else {
            learn(q[i].zone, &q[i].s);
            why = unfit(q[i].zone, &q[i].s);
        }
        if (why)
            fprintf(stderr, "ksk-signer: %s: request %.12s refused: %s\n", q[i].zone, q[i].hash,
                    why);
        bad += why || serve(&q[i]) < 0;
    }
    /* A software KSK is known only while its rollover asks for it. */
    for (int i = 0; i < st.n; i++) {
        uint8_t rd[KSIG_RD_MAX];
        int len = strcmp(st.l[i].kind, "software") == 0 ? hex_dec(st.l[i].rd, rd, sizeof(rd)) : 0;
        int asked = 0;
        if (len < 1)
            continue;
        for (int k = 0; k < n; k++)
            for (int r = 0; r < q[k].s.n && !q[k].bad && strcasecmp(q[k].zone, st.l[i].zone) == 0;
                 r++)
                asked |= q[k].s.len[r] == len && memcmp(q[k].s.rd[r], rd, (size_t) len) == 0;
        if (!asked && !bad) {
            note_t gone = st.l[i];
            st_drop(gone.zone, gone.kind, gone.rd);
            i--;
        }
    }
    free(q);
    st_save();
    if (vkc_confirm(&g.c) != 1)
        fputs("ksk-signer: no replica of Valkey has confirmed the signatures yet\n", stderr);
    return bad != 0;
}

/* ── create, start, retire-key, status ────────────────────────────────────── */

static void zone_name(const char *arg, char out[256]) {
    uint8_t w[256];
    size_t n = strlen(arg);
    if (n && arg[n - 1] == '.')
        n--;
    if (n < 1 || n > 253)
        usage();
    for (size_t i = 0; i < n; i++)
        out[i] = (char) (arg[i] >= 'A' && arg[i] <= 'Z' ? arg[i] + 32 : arg[i]);
    out[n] = 0;
    if (strpbrk(out, " :*?[]\\|") || name_to_wire(out, w, sizeof(w)) <= 0)
        die("'%s' is not the name of a zone", arg);
}

/* The keys of the zone that no set has had yet, one per algorithm: their number. */
static int unused(const char *zone, const hkey_t *pair[2]) {
    int n = 0;
    pair[0] = pair[1] = NULL;
    for (int i = 0; i < g_nkey; i++) {
        char hex[2 * KSIG_RD_MAX + 1];
        if (strcasecmp(g_key[i].zone, zone) != 0)
            continue;
        hex_enc(g_key[i].rd, g_key[i].len, hex);
        if (st_has(zone, "used", hex))
            continue;
        pair[g_key[i].rd[3] == ED25519] = &g_key[i];
        n++;
    }
    return n;
}

static void generate(const char *zone, int ed) {
    static CK_BYTE p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
    /* PKCS#11 3.0 allows the OID and the name; not every HSM takes both */
    static CK_BYTE oid[] = {0x06, 0x03, 0x2b, 0x65, 0x70};
    static CK_BYTE curve[] = {0x13, 0x0c, 'e', 'd', 'w', 'a', 'r',
                              'd',  's',  '2', '5', '5', '1', '9'};
    CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
    char label[300];
    CK_BYTE id[16];
    snprintf(label, sizeof(label), LABEL "%s", zone);
    if (RAND_bytes(id, sizeof(id)) != 1)
        die("no random numbers");
    CK_ATTRIBUTE pub[] = {{CKA_EC_PARAMS, ed ? oid : p256, ed ? sizeof(oid) : sizeof(p256)},
                          {CKA_TOKEN, &yes, sizeof(yes)},
                          {CKA_VERIFY, &yes, sizeof(yes)},
                          {CKA_LABEL, label, strlen(label)},
                          {CKA_ID, id, sizeof(id)}};
    CK_ATTRIBUTE prv[] = {{CKA_TOKEN, &yes, sizeof(yes)},
                          {CKA_PRIVATE, &yes, sizeof(yes)},
                          {CKA_SENSITIVE, &yes, sizeof(yes)},
                          {CKA_EXTRACTABLE, &no, sizeof(no)},
                          {CKA_SIGN, &yes, sizeof(yes)},
                          {CKA_DECRYPT, &no, sizeof(no)},
                          {CKA_UNWRAP, &no, sizeof(no)},
                          {CKA_LABEL, label, strlen(label)},
                          {CKA_ID, id, sizeof(id)}};
    CK_MECHANISM m = {ed ? CKM_EC_EDWARDS_KEY_PAIR_GEN : CKM_EC_KEY_PAIR_GEN, NULL, 0};
    CK_OBJECT_HANDLE a, b;
    CK_RV rv = p11->C_GenerateKeyPair(g_ses, &m, pub, 5, prv, 9, &a, &b);
    if (ed && rv != CKR_OK && rv != CKR_MECHANISM_INVALID) {
        pub[0].pValue = curve;
        pub[0].ulValueLen = sizeof(curve);
        rv = p11->C_GenerateKeyPair(g_ses, &m, pub, 5, prv, 9, &a, &b);
    }
    if (ed && rv == CKR_MECHANISM_INVALID)
        die("this HSM has no Ed25519 keys; a zone needs one (CLAUDE-ksk-hsm.md, P1)");
    ck(rv, "making a key");
}

static int create(const char *zone) {
    const hkey_t *pair[2];
    if (unused(zone, pair))
        die("%s has a KSK in the HSM that was never used (ksk-signer status): start with it, or "
            "delete it with retire-key",
            zone);
    generate(zone, 1); /* first the one that an HSM may not have */
    generate(zone, 0);
    load_keys();
    if (unused(zone, pair) != 2 || !pair[0] || !pair[1])
        die("the HSM does not show the new keys");
    printf("%s: made KSK %u (P-256) and %u (Ed25519). Back up the HSM now, then: ksk-signer start "
           "%s\n",
           zone, pair[0]->tag, pair[1]->tag, zone);
    return 0;
}

/* The key in PEM, sealed for its place in Valkey. */
static void sealed_pem(const hkey_t *k, const char *name, char *out, size_t cap) {
    /* SubjectPublicKeyInfo: a fixed head for each kind */
    static const uint8_t h_ec[] = {0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
                                   0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
                                   0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04};
    static const uint8_t h_ed[] = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03,
                                   0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
    int ec = k->rd[3] == P256;
    uint8_t der[128];
    size_t hl = ec ? sizeof(h_ec) : sizeof(h_ed), kl = (size_t) k->len - 4;
    memcpy(der, ec ? h_ec : h_ed, hl);
    memcpy(der + hl, k->rd + 4, kl);
    const uint8_t *p = der;
    EVP_PKEY *key = d2i_PUBKEY(NULL, &p, (long) (hl + kl));
    BIO *b = BIO_new(BIO_s_mem());
    char *pem = NULL, text[1024];
    long n = key && b && PEM_write_bio_PUBKEY(b, key) == 1 ? BIO_get_mem_data(b, &pem) : 0;
    if (n <= 0 || n >= (long) sizeof(text))
        die("the HSM gives a public key that is none");
    memcpy(text, pem, (size_t) n);
    text[n] = 0;
    BIO_free(b);
    EVP_PKEY_free(key);
    int rc = sec_seal(name, text, out, cap);
    if (rc != SEC_OK)
        die("%s: %s", name, sec_strerror(rc));
}

/* Every connected dnsd must know what it is about to find, and have the ksksign key. */
static void check_dnsd(void) {
    char head[512], tag[SEC_KEYTAG_MAX], want[SEC_KEYTAG_MAX + 20];
    if (vkc_send_cmd(&g.c, 2, "CLIENT", "LIST") < 0 || vkc_readline(&g.c, head, sizeof(head)) < 0 ||
        head[0] != '$')
        die("Valkey does not list its clients: this user needs CLIENT LIST for start");
    long n = strtol(head + 1, NULL, 10);
    char *list = n >= 0 && n < 64L * 1024 * 1024 ? malloc((size_t) n + 1) : NULL;
    if (!list || vkc_readbytes(&g.c, list, (int) n) < 0 || !sec_key_tag(SEC_KSKSIGN, 0, tag))
        die("cannot read the list of Valkey's clients");
    int seen = 0;
    char *sp = NULL;
    snprintf(want, sizeof(want), "ksksign=%s", tag);
    for (char *l = strtok_r(list, "\n", &sp); l; l = strtok_r(NULL, "\n", &sp)) {
        const char *d = strstr(l, " name=" VKC_CLIENT_NAME ":dnsd:");
        if (!d)
            continue;
        seen++;
        const char *end = strchr(d + 1, ' '), *k = strstr(d, want);
        if (!k || (end && k > end))
            die("a connected dnsd does not have the ksksign key %s, or is too old: give it the "
                "key, and restart it",
                tag);
    }
    free(list);
    if (!seen)
        die("no dnsd is connected to this Valkey: start it first");
}

static int start(const char *zone, int replace) {
    const hkey_t *pair[2];
    char v[64], k[400], box[2][2048];
    static char old[VKC_BUF];
    static vkc_reply_t r, out[8];
    int major = SCHEMA_VERSION_MAJOR, minor = SCHEMA_VERSION_MINOR;
    if (get("config:zone_role", v, sizeof(v)) && strcasecmp(v, "secondary") == 0)
        die("this is a secondary: its keys come from the primary");
    if (get("schema:version", v, sizeof(v)) && sscanf(v, "%d.%d", &major, &minor) != 2)
        die("schema:version is '%s'", v);
    if (major < SCHEMA_MAJOR_SEALED)
        die("encryption is off: run dns-secret enable first");
    if (!zget(zone, "zsk", old, sizeof(old)))
        die("dnsd has no keys for %s: is that a zone here?", zone);
    OPENSSL_cleanse(old, sizeof(old));
    check_dnsd();
    if (unused(zone, pair) != 2 || !pair[0] || !pair[1])
        die("%s has no new pair of KSKs in the HSM: ksk-signer create %s", zone, zone);
    snprintf(k, sizeof(k), "dnssec:%.255s:ksk_rollover", zone);
    if (vkc_cmd(&g.c, &r, 2, "WATCH", k) < 0 || r.type != 0)
        die("Valkey refuses WATCH");
    if (get(k, v, sizeof(v)) && !(replace && strncmp(v, "prepare", 7) == 0))
        die("a KSK rollover of %s is under way (%s)", zone, v);
    int hsm = zget(zone, "ksk_source", v, sizeof(v)) && strcmp(v, "hsm") == 0;
    if (replace && !hsm)
        die("--replace is for a zone that has its KSK in a lost HSM");
    static const char *const name[2] = {"ksk_next_pub", "ksk_ed25519_next_pub"};
    vkc_txn_t t;
    char sv[32], ph[64];
    for (int i = 0; i < 2; i++) {
        snprintf(k, sizeof(k), "dnssec:%.255s:%s", zone, name[i]);
        sealed_pem(pair[i], k, box[i], sizeof(box[i]));
    }
    st_drop(zone, "learn", NULL);
    st_drop(zone, "software", NULL);
    if (!hsm)
        st_add(zone, "learn", "-");
    st_save();
    vkc_txn_begin(&t, &g.c);
    for (int i = 0; i < 2; i++) {
        snprintf(k, sizeof(k), "dnssec:%.255s:%s", zone, name[i]);
        vkc_txn_queue(&t, 3, "SET", k, box[i]);
    }
    snprintf(k, sizeof(k), "dnssec:%.255s:ksk_next_source", zone);
    vkc_txn_queue(&t, 3, "SET", k, "hsm");
    snprintf(k, sizeof(k), "dnssec:%.255s:ksk_rollover", zone);
    snprintf(ph, sizeof(ph), "%s|%lld", replace ? "replace" : "prepare", (long long) time(NULL));
    vkc_txn_queue(&t, 3, "SET", k, ph);
    int n = 4;
    if (major < SCHEMA_MAJOR_HSM) { /* a dnsd that does not know this must not start */
        snprintf(sv, sizeof(sv), "%d.%d", SCHEMA_MAJOR_HSM, minor);
        vkc_txn_queue(&t, 3, "SET", "schema:version", sv);
        n++;
    }
    if (vkc_txn_commit(&t, out) != n)
        die("not started: Valkey refuses it, or the zone changed meanwhile. Run it again");
    printf("%s: rollover to KSK %u and %u started%s\n", zone, pair[0]->tag, pair[1]->tag,
           major < SCHEMA_MAJOR_HSM ? "; schema:version is now 3" : "");
    if (replace) {
        puts("Now ADD these DS at the parent, and leave the old ones there:");
        for (int i = 0; i < 2; i++) {
            uint8_t ds[36];
            char hex[65];
            ksig_cds(zone, pair[i]->rd, pair[i]->len, ds);
            hex_enc(ds + 4, 32, hex);
            printf("  %s. DS %u %u 2 %s\n", zone, pair[i]->tag, pair[i]->rd[3], hex);
        }
    }
    return 0;
}

/* NULL, or why the key cannot go yet. */
static const char *in_use(const hkey_t *k) {
    static const char *const name[2][2] = {{"ksk_pub", "ksk_ed25519_pub"},
                                           {"ksk_next_pub", "ksk_ed25519_next_pub"}};
    static char v[VKC_BUF];
    char key[400];
    int n, ed = k->rd[3] == ED25519;
    for (int i = 0; i < 2; i++) {
        int rc = zopen(k->zone, name[i][ed], v, sizeof(v));
        if (rc < 0)
            return "what the zone uses cannot be read";
        if (rc == 0)
            continue;
        BIO *b = BIO_new_mem_buf(v, -1);
        EVP_PKEY *p = b ? PEM_read_bio_PUBKEY(b, NULL, NULL, NULL) : NULL;
        uint8_t raw[65];
        size_t rl = sizeof(raw);
        int ok = p && (ed ? EVP_PKEY_get_raw_public_key(p, raw, &rl)
                          : EVP_PKEY_get_octet_string_param(p, "pub", raw, sizeof(raw), &rl)) == 1;
        BIO_free(b);
        EVP_PKEY_free(p);
        if (!ok || memcmp(raw + (ed ? 0 : 1), k->rd + 4, ed ? 32 : 64) == 0)
            return i ? "a rollover to it is under way" : "it is the zone's KSK";
    }
    const char *why = NULL;
    req_t *q = requests(&n);
    for (int i = 0; i < n; i++)
        for (int b = 0; b < q[i].s.nby && strcasecmp(q[i].zone, k->zone) == 0; b++)
            if (q[i].s.by[b].tag == k->tag && q[i].s.by[b].alg == k->rd[3])
                why = "the zone still needs its signatures";
    free(q);
    snprintf(key, sizeof(key), "parent_ds:%.255s", k->zone);
    if (!why && get(key, v, sizeof(v))) {
        char ds[32];
        const char *any = strrchr(v, '|');
        snprintf(ds, sizeof(ds), "%u/%u/", k->tag, k->rd[3]);
        for (const char *p = any ? any + 1 : ""; *p; p += strcspn(p, ","), p += *p == ',')
            if (strncmp(p, ds, strlen(ds)) == 0)
                why = "the parent still has a DS for it";
    }
    return why;
}

static int retire(const char *zone, const char *tagtext) {
    char *end;
    long tag = strtol(tagtext, &end, 10);
    int hits = 0;
    if (!tagtext[0] || *end || tag < 0 || tag > 65535)
        usage();
    for (int i = 0; i < g_nkey; i++) {
        hkey_t *k = &g_key[i];
        char hex[2 * KSIG_RD_MAX + 1];
        if (strcasecmp(k->zone, zone) != 0 || k->tag != tag)
            continue;
        const char *why = in_use(k);
        if (why)
            die("%s: KSK %ld stays: %s", zone, tag, why);
        ck(p11->C_DestroyObject(g_ses, k->priv), "deleting the key");
        p11->C_DestroyObject(g_ses, k->pub);
        hex_enc(k->rd, k->len, hex);
        st_drop(zone, "used", hex);
        printf("%s: KSK %ld deleted from the HSM\n", zone, tag);
        hits++;
    }
    st_save();
    if (!hits)
        die("%s has no KSK %ld in the HSM", zone, tag);
    return 0;
}

static int status(void) {
    int n, bad = 0;
    time_t now = time(NULL);
    for (int i = 0; i < g_nkey; i++) {
        char hex[2 * KSIG_RD_MAX + 1];
        const char *why = in_use(&g_key[i]);
        hex_enc(g_key[i].rd, g_key[i].len, hex);
        printf("%s\tKSK %u\t%s\t%s\n", g_key[i].zone, g_key[i].tag,
               g_key[i].rd[3] == P256 ? "P-256" : "Ed25519",
               why                                  ? why
               : st_has(g_key[i].zone, "used", hex) ? "old: retire-key can delete it"
                                                    : "never used");
    }
    req_t *q = requests(&n);
    for (int i = 0; i < n; i++) {
        long l = q[i].bad ? -1 : left(q[i].zone, &q[i].s, q[i].hash);
        printf("%s\t%s %.12s\t", q[i].zone, q[i].bad ? "request" : type_name(q[i].s.type),
               q[i].hash);
        if (q[i].bad)
            puts("not from dnsd, or altered");
        else if (l < 0)
            puts(now - q[i].at > 300 ? "NOT SIGNED" : "not signed yet");
        else
            printf("%ld days left%s\n", l / 86400, l < WARN_LEFT ? ": NOT RENEWED" : "");
        bad += q[i].bad || (l >= 0 && l < WARN_LEFT) || (l < 0 && now - q[i].at > 300);
    }
    free(q);
    return bad != 0;
}

int main(int argc, char **argv) {
    const char *cmd = argc > 1 ? argv[1] : "";
    int replace = argc == 4 && !strcmp(cmd, "start") && !strcmp(argv[2], "--replace");
    char zone[256] = "";
    int is_run = !strcmp(cmd, "run"), is_status = !strcmp(cmd, "status"),
        is_create = !strcmp(cmd, "create"), is_start = !strcmp(cmd, "start"),
        is_retire = !strcmp(cmd, "retire-key");
    if (!((is_run || is_status) && argc == 2) &&
        !((is_create || is_start) && argc == 3 + replace) && !(is_retire && argc == 4))
        usage();
    if (!is_run && !is_status)
        zone_name(argv[2 + replace], zone);
    setvbuf(stdout, NULL, _IOLBF, 0);
    vk_open();
    st_load();
    hsm_open();
    int rc = is_run      ? run()
             : is_create ? create(zone)
             : is_start  ? start(zone, replace)
             : is_retire ? retire(zone, argv[3])
                         : status();
    hsm_close();
    return rc;
}
