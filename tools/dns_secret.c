/* dns-secret — manage the encrypted secrets in Valkey (CLAUDE-key-custody.md, Add 4).
 *
 * Reads the key file named by DNS_SECRETS_FILE, which must hold the keys of every
 * class it is to work on. Valkey: DNS_VALKEY_HOST, _PORT, _PASSWORD.
 * No secret is ever taken from or shown in an argument.
 * Exit status: 0 done, 1 not done or a problem found, 2 usage. */
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <resolv.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#include "dns_wire.h"
#include "secret.h"
#include "secret_vk.h"

/* Which classes each daemon opens. The dashboard goes through this tool. */
static const struct {
    const char *daemon;
    unsigned classes;
} g_readers[] = {
    {"dnsd", 1u << SEC_DNSSEC | 1u << SEC_TLS | 1u << SEC_AUTH | 1u << SEC_TOKEN},
    {"certd", 1u << SEC_TLS | 1u << SEC_ACME},
    {"apid", 1u << SEC_TLS | 1u << SEC_AUTH | 1u << SEC_TOKEN},
    {"doqd", 1u << SEC_TLS},
    {"doh3d", 1u << SEC_TLS | 1u << SEC_TOKEN},
    {"eppd", 1u << SEC_TLS},
    {"mdnsd", 1u << SEC_TLS},
    {"resolverd", 1u << SEC_TOKEN},
};

static struct {
    vkc_conn_t c;
    const char *host, *pass;
    int port;
} g;
static char g_plain[VKC_BUF], g_box[VKC_BUF], g_again[VKC_BUF];

static void usage(void) {
    fputs(
        "usage: dns-secret keygen CLASS [KEYID]   print a line for a key file\n"
        "       dns-secret status                 list the secrets, never a value\n"
        "       dns-secret check                  the same, and is each DNSSEC key a key? With\n"
        "                                         algorithm, key tag and SHA-256 DS digest\n"
        "       dns-secret enable [--force]       encrypt everything; older daemons then stop\n"
        "       dns-secret reseal [--force] [CLASS]\n"
        "                                         encrypt again with the first key of the class\n"
        "       dns-secret set NAME               store the value read from standard input\n"
        "       dns-secret get NAME               print a shared secret (not a private key)\n"
        "       dns-secret disable [--force] [--yes]\n"
        "                                         back to plaintext, before a downgrade\n"
        "       dns-secret copy [--plain] SECONDARY...\n"
        "                                         give it the DNSSEC keys of the zones it serves\n"
        "       dns-secret ds-check               look up the DS of every signed zone at its\n"
        "                                         parent; a KSK rollover waits for that\n"
        "SECONDARY: HOST[:PORT] of its Valkey, and ,HOST:PORT of its DNS if not HOST:53.\n"
        "DNS_VALKEY_PEER_PASSWORD is the password there, if it is another one.\n"
        "Classes: dnssec tls acme auth token.\n"
        "DNS_SECRETS_FILE names the key file; DNS_VALKEY_HOST, _PORT and _PASSWORD the server.\n"
        "--force goes on although a connected client could not cope.\n",
        stderr);
    exit(2);
}

static void say(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void say(int level, const char *fmt, ...) {
    va_list ap;
    if (level > LOG_WARNING)
        return;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

static void die(const char *what) {
    fprintf(stderr, "dns-secret: %s\n", what);
    exit(1);
}

/* ── Valkey ───────────────────────────────────────────────────────────────── */

/* 1 = value in r, 0 = no such key. Exits when Valkey does not say: every caller would
 * otherwise act on half the picture. */
static int get(const char *key, vkc_reply_t *r) {
    if (vkc_cmd(&g.c, r, 2, "GET", key) < 0)
        die("lost the connection to Valkey; run the command again");
    if (r->type == 4)
        return 0;
    if (r->type != 2) {
        fprintf(stderr, "dns-secret: GET %s: %s\n", key, r->type == 1 ? r->str : "not a string");
        exit(1);
    }
    return 1;
}

typedef struct {
    char **name;
    int n;
} names_t;

static void add_name(names_t *l, const char *s) {
    char **p = realloc(l->name, (size_t) (l->n + 1) * sizeof(*p));
    if (!p || !(p[l->n] = strdup(s)))
        die("out of memory");
    l->name = p;
    l->n++;
}

static int by_name(const void *a, const void *b) {
    return strcmp(*(char *const *) a, *(char *const *) b);
}

/* Every secret that exists now. Own SCAN loop: vkc_scan_keys cuts names at 255. */
static names_t all_secrets(void) {
    static vkc_reply_t r;
    names_t l = {0};
    for (int i = 0; sec_fixed_name(i); i++)
        if (get(sec_fixed_name(i), &r))
            add_name(&l, sec_fixed_name(i));
    char cursor[32] = "0";
    do {
        if (vkc_cmd(&g.c, &r, 6, "SCAN", cursor, "MATCH", "dnssec:*", "COUNT", "500") < 0 ||
            r.type != 5 || r.count != 2 || vkc_parse(&g.c, &r) < 0 || r.type != 2 ||
            strlen(r.str) >= sizeof(cursor))
            die("Valkey refuses SCAN");
        memcpy(cursor, r.str, strlen(r.str) + 1);
        if (vkc_parse(&g.c, &r) < 0 || r.type != 5)
            die("unexpected reply to SCAN");
        for (int left = r.count; left > 0; left--) {
            if (vkc_parse(&g.c, &r) < 0)
                die("lost the connection to Valkey; run the command again");
            if (sec_class_of(r.str) != SEC_NONE)
                add_name(&l, r.str);
        }
    } while (strcmp(cursor, "0") != 0);
    if (l.n)
        qsort(l.name, (size_t) l.n, sizeof(*l.name), by_name);
    int n = 0; /* SCAN may return a key twice */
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

/* major.minor of the store; 1.<ours> if it is not set. Exits on one we do not know. */
static int schema(int *minor) {
    static vkc_reply_t r;
    int major = SCHEMA_VERSION_MAJOR;
    *minor = SCHEMA_VERSION_MINOR;
    if (get("schema:version", &r) &&
        (schema_version_check(r.str) < 0 || sscanf(r.str, "%d.%d", &major, minor) != 2)) {
        fprintf(stderr, "dns-secret: schema:version is '%.40s': use the tool of that release\n",
                r.str);
        exit(1);
    }
    return major;
}

/* Replace the value of key if it is still the one seen under WATCH.
 * 1 done, 0 changed meanwhile, -1 refused (reported). */
static int swap(const char *key, const char *val) {
    static vkc_reply_t r;
    if (vkc_cmd(&g.c, &r, 1, "MULTI") < 0 || vkc_cmd(&g.c, &r, 3, "SET", key, val) < 0)
        die("lost the connection to Valkey; run the command again");
    int queued = r.type == 0;
    if (!queued)
        fprintf(stderr, "dns-secret: SET %s: %s\n", key, r.str);
    if (vkc_cmd(&g.c, &r, 1, queued ? "EXEC" : "DISCARD") < 0)
        die("lost the connection to Valkey; run the command again");
    if (!queued)
        return -1;
    if (r.type == 4 || (r.type == 5 && r.count < 0))
        return 0;
    if (r.type != 5 || r.count != 1 || vkc_parse(&g.c, &r) < 0 || r.type != 0) {
        fprintf(stderr, "dns-secret: %s was not stored: %s\n", key,
                r.type == 1 ? r.str : "unexpected reply");
        return -1;
    }
    return 1;
}

static void watch(const char *key) {
    static vkc_reply_t r;
    if (vkc_cmd(&g.c, &r, 2, "WATCH", key) < 0 || r.type != 0)
        die("Valkey refuses WATCH");
}

static void unwatch(void) {
    static vkc_reply_t r;
    if (vkc_cmd(&g.c, &r, 1, "UNWATCH") < 0)
        die("lost the connection to Valkey; run the command again");
}

#define TRIES 20

static void set_schema(int major) {
    for (int i = 0; i < TRIES; i++) {
        int minor;
        char v[32];
        watch("schema:version");
        if (schema(&minor) == major) {
            unwatch();
            return;
        }
        snprintf(v, sizeof(v), "%d.%d", major, minor);
        int rc = swap("schema:version", v);
        if (rc > 0) {
            printf("schema:version is now %s\n", v);
            return;
        }
        if (rc < 0)
            break;
    }
    die("schema:version could not be changed");
}

/* ── Values ───────────────────────────────────────────────────────────────── */

typedef enum { V_ABSENT, V_EMPTY, V_PLAIN, V_SEALED, V_BAD } vstate_t;

/* What is stored under key: the plaintext goes to g_plain. sec_open is not asked about
 * plaintext, since "require" makes it refuse that. *why explains V_BAD. */
static vstate_t look(const char *key, char kid[SEC_KID_MAX + 1], const char **why) {
    static vkc_reply_t r;
    kid[0] = 0;
    *why = "";
    g_plain[0] = 0;
    if (!get(key, &r))
        return V_ABSENT;
    if (!r.str[0])
        return V_EMPTY;
    vstate_t st;
    if (strncmp(r.str, "enc:", 4) != 0) {
        st = V_PLAIN;
        memcpy(g_plain, r.str, strlen(r.str) + 1);
    } else {
        sec_kid(r.str, kid, SEC_KID_MAX + 1);
        int rc = sec_open(key, r.str, g_plain, sizeof(g_plain));
        st = rc == SEC_OK ? V_SEALED : V_BAD;
        *why = rc == SEC_OK ? "" : sec_strerror(rc);
    }
    if (strlen(r.str) >= VKC_BUF - 1) { /* cut by vkc_parse */
        st = V_BAD;
        *why = sec_strerror(SEC_E_SPACE);
    }
    OPENSSL_cleanse(r.str, sizeof(r.str));
    return st;
}

/* Is this the key that seals the class now? By id: look() has opened the value. */
static int sealing_kid(const char *key, const char *kid) {
    char tag[SEC_KEYTAG_MAX];
    if (!sec_key_tag(sec_class_of(key), 0, tag))
        return 0;
    size_t n = strlen(kid);
    return strncmp(tag, kid, n) == 0 && tag[n] == '/';
}

/* Seal g_plain into g_box and make sure that it opens again: this may be the only copy
 * of a KSK. */
static int seal_checked(const char *key) {
    int rc = sec_seal(key, g_plain, g_box, sizeof(g_box));
    if (rc == SEC_OK &&
        (sec_open(key, g_box, g_again, sizeof(g_again)) != SEC_OK || strcmp(g_plain, g_again) != 0))
        rc = SEC_E_CRYPTO;
    OPENSSL_cleanse(g_again, strlen(g_again));
    return rc;
}

typedef enum { DO_SEAL, DO_RESEAL, DO_UNSEAL } job_t;

/* Bring one secret into the wanted form. 1 changed, 0 nothing to do, -1 failed. */
static int convert(const char *key, job_t job) {
    for (int i = 0; i < TRIES; i++) {
        char kid[SEC_KID_MAX + 1];
        const char *why;
        watch(key);
        vstate_t st = look(key, kid, &why);
        int todo = job == DO_UNSEAL ? st == V_SEALED
                                    : st == V_PLAIN || (job == DO_RESEAL && st == V_SEALED &&
                                                        !sealing_kid(key, kid));
        int rc = 0;
        if (st == V_BAD) {
            fprintf(stderr, "dns-secret: %s left as it is: %s\n", key, why);
            rc = -1;
        } else if (todo && job != DO_UNSEAL && (rc = seal_checked(key)) != SEC_OK) {
            fprintf(stderr, "dns-secret: %s left as it is: %s\n", key, sec_strerror(rc));
            rc = -1;
        } else if (todo) {
            rc = swap(key, job == DO_UNSEAL ? g_plain : g_box);
            OPENSSL_cleanse(g_plain, strlen(g_plain));
            if (rc == 0)
                continue; /* a daemon wrote it meanwhile: look again */
            return rc;
        }
        OPENSSL_cleanse(g_plain, strlen(g_plain));
        unwatch();
        return rc;
    }
    fprintf(stderr, "dns-secret: %s keeps changing\n", key);
    return -1;
}

static int convert_all(job_t job, sec_class_t only, int *changed) {
    names_t l = all_secrets();
    int failed = 0;
    for (int i = 0; i < l.n; i++) {
        if (only != SEC_NONE && sec_class_of(l.name[i]) != only)
            continue;
        int rc = convert(l.name[i], job);
        failed += rc < 0;
        *changed += rc > 0;
    }
    free_names(&l);
    return failed;
}

/* ── Connected clients ────────────────────────────────────────────────────── */

/* The value of a field in a CLIENT LIST line, "" if there is none. */
static void field(const char *line, const char *name, char *out, size_t outsz) {
    size_t n = strlen(name);
    out[0] = 0;
    for (const char *p = line; p; p = strchr(p, ' ')) {
        p += *p == ' ';
        if (strncmp(p, name, n) == 0 && p[n] == '=') {
            snprintf(out, outsz, "%.*s", (int) strcspn(p + n + 1, " \r"), p + n + 1);
            return;
        }
    }
}

/* CLIENT LIST, whole: with a few hosts it is longer than a vkc_reply_t. */
static char *client_list(void) {
    char head[512];
    if (vkc_send_cmd(&g.c, 2, "CLIENT", "LIST") < 0 || vkc_readline(&g.c, head, sizeof(head)) < 0)
        die("lost the connection to Valkey; run the command again");
    if (head[0] == '-') {
        fprintf(stderr, "dns-secret: CLIENT LIST: %s\n", head + 1);
        return NULL;
    }
    long n = head[0] == '$' ? strtol(head + 1, NULL, 10) : -1;
    if (n < 0 || n > 64 * 1024 * 1024)
        die("unexpected reply to CLIENT LIST");
    char *s = malloc((size_t) n + 1);
    if (!s || vkc_readbytes(&g.c, s, (int) n) < 0)
        die("cannot read the reply to CLIENT LIST");
    return s;
}

/* What the key ids in a client's name say about a class: *required, and whether the
 * client has the key `tag`. */
static int client_has(const char *keys, sec_class_t c, const char *tag, int *required) {
    const char *cls = sec_class_name(c);
    size_t cl = strlen(cls), tl = strlen(tag);
    *required = 0;
    for (const char *p = keys; *p; p += *p == ',') {
        size_t end = strcspn(p, ",");
        int req = *p == '!';
        const char *q = p + req;
        if (strncmp(q, cls, cl) == 0 && q[cl] == '=') {
            *required = req;
            for (const char *t = q + cl + 1; t < p + end;) {
                size_t n = strcspn(t, "+,");
                if (n == tl && strncmp(t, tag, tl) == 0)
                    return 1;
                t += n + (t[n] == '+');
            }
            return 0;
        }
        p += end;
    }
    return 0;
}

/* Report connected clients that could not cope with what is about to happen: those too
 * old to read a sealed secret (enable and reseal), without the key it will be sealed
 * with, or (disable) that refuse plaintext. `classes` holds the classes stored. */
static int bad_clients(job_t job, unsigned classes) {
    names_t seen = {0};
    char *list = client_list();
    if (!list) {
        fputs("Cannot tell whether an older daemon is connected.\n", stderr);
        return 1;
    }
    int bad = 0;
    char *save = NULL;
    for (char *l = strtok_r(list, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
        char name[1024], addr[128], flags[32], cmd[64], what[1400] = "";
        field(l, "name", name, sizeof(name));
        field(l, "addr", addr, sizeof(addr));
        field(l, "flags", flags, sizeof(flags));
        field(l, "cmd", cmd, sizeof(cmd));
        if (strpbrk(flags, "SM"))
            continue; /* a replica, or our own master */
        size_t pl = strlen(VKC_CLIENT_NAME);
        if (strncmp(name, VKC_CLIENT_NAME, pl) != 0 || (name[pl] && name[pl] != ':')) {
            if (job != DO_UNSEAL)
                snprintf(what, sizeof(what),
                         "client %s (name '%.60s', last command %s) is not known to read "
                         "encrypted secrets",
                         addr, name, cmd);
        } else if (name[pl]) {
            char *daemon = name + pl + 1, *keys = strchr(daemon, ':');
            if (keys)
                *keys++ = 0;
            char *port = strrchr(addr, ':'); /* one line per daemon and host, not per connection */
            if (port)
                *port = 0;
            for (size_t i = 0; keys && i < sizeof(g_readers) / sizeof(g_readers[0]); i++) {
                if (strcmp(daemon, g_readers[i].daemon) != 0)
                    continue;
                for (int c = SEC_DNSSEC; c <= SEC_TOKEN; c++) {
                    char tag[SEC_KEYTAG_MAX];
                    int req, has, n = (int) strlen(what);
                    if (!(classes & g_readers[i].classes & (1u << c)))
                        continue;
                    if (!sec_key_tag((sec_class_t) c, 0, tag))
                        continue; /* reported elsewhere */
                    has = client_has(keys, (sec_class_t) c, tag, &req);
                    if (job == DO_UNSEAL ? req : !has)
                        snprintf(what + n, sizeof(what) - (size_t) n,
                                 job == DO_UNSEAL ? "%s%s at %s has \"require %s\" in its key file"
                                                  : "%s%s at %s does not have the %s key",
                                 n ? "\n  " : "", daemon, addr, sec_class_name((sec_class_t) c));
                    if (what[n] && job != DO_UNSEAL) {
                        n = (int) strlen(what);
                        snprintf(what + n, sizeof(what) - (size_t) n, " %s", tag);
                    }
                }
            }
        }
        int dup = !what[0];
        for (int i = 0; i < seen.n && !dup; i++)
            dup = strcmp(seen.name[i], what) == 0;
        if (dup)
            continue;
        add_name(&seen, what);
        fprintf(stderr, "  %s\n", what);
        bad++;
    }
    free(list);
    free_names(&seen);
    return bad;
}

/* ── Commands ─────────────────────────────────────────────────────────────── */

static int keygen(const char *cls, const char *kid) {
    sec_class_t c = sec_class_by_name(cls);
    if (c == SEC_NONE)
        usage();
    char today[16];
    if (!kid) {
        time_t now = time(NULL);
        struct tm tm;
        gmtime_r(&now, &tm);
        strftime(today, sizeof(today), "%Y%m%d", &tm);
        kid = today;
    }
    if (!kid[0] || strlen(kid) > SEC_KID_MAX ||
        strspn(kid, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") !=
            strlen(kid))
        die("a key id has 1 to 32 of A-Z a-z 0-9 . _ -");
    struct stat st;
    if (fstat(STDOUT_FILENO, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 077))
        die("others could read the output file: run umask 077 first, or chmod 600 it");
    unsigned char key[32];
    if (RAND_bytes(key, sizeof(key)) != 1)
        die("no random numbers");
    printf("%s %s ", cls, kid);
    for (size_t i = 0; i < sizeof(key); i++)
        printf("%02x", key[i]);
    putchar('\n');
    OPENSSL_cleanse(key, sizeof(key));
    if (fflush(stdout) != 0 || ferror(stdout))
        die("cannot write the key");
    return 0;
}

/* The key in g_plain, stored under `name`: its DNSKEY rdata (returns the length, 0 = not a
 * usable key), algorithm, key tag and SHA-256 DS digest. */
static int key_facts(const char *name, uint8_t rd[68], int *alg, unsigned *tag, char ds[65]) {
    BIO *b = BIO_new_mem_buf(g_plain, -1);
    EVP_PKEY *k = b ? PEM_read_bio_PrivateKey(b, NULL, NULL, NULL) : NULL;
    BIO_free(b);
    uint8_t buf[256 + 68], md[32];
    size_t n = 0;
    int ok = 0;
    if (k && EVP_PKEY_base_id(k) == EVP_PKEY_ED25519) {
        *alg = 15;
        n = 32;
        ok = EVP_PKEY_get_raw_public_key(k, rd + 4, &n) == 1 && n == 32;
    } else if (k && EVP_PKEY_base_id(k) == EVP_PKEY_EC && EVP_PKEY_bits(k) == 256) {
        uint8_t pt[65]; /* 04 | x | y; a DNSKEY has x | y */
        *alg = 13;
        ok = EVP_PKEY_get_octet_string_param(k, "pub", pt, sizeof(pt), &n) == 1 && n == 65;
        n = 64;
        if (ok)
            memcpy(rd + 4, pt + 1, n);
    }
    EVP_PKEY_free(k);
    if (!ok)
        return 0;
    rd[0] = 1;
    rd[1] = strncmp(strrchr(name, ':') + 1, "ksk", 3) == 0; /* 257 or 256 */
    rd[2] = 3;
    rd[3] = (uint8_t) *alg;
    *tag = dnskey_keytag(rd, (int) n + 4);
    char zone[256] = "";
    const char *end = strrchr(name, ':');
    if (end > name + 7 && end - (name + 7) < (long) sizeof(zone))
        snprintf(zone, sizeof(zone), "%.*s", (int) (end - (name + 7)), name + 7);
    int o = name_to_wire(zone, buf, 256);
    for (int i = 0; i < o; i++)
        buf[i] = (uint8_t) (buf[i] >= 'A' && buf[i] <= 'Z' ? buf[i] + 32 : buf[i]);
    ds[0] = 0;
    if (zone[0] && o > 0) { /* a key without a zone in its name is from before zones had keys */
        memcpy(buf + o, rd, n + 4);
        if (EVP_Digest(buf, (size_t) o + n + 4, md, NULL, EVP_sha256(), NULL) != 1)
            return 0;
        for (int i = 0; i < 32; i++)
            snprintf(ds + 2 * i, 3, "%02x", md[i]);
    }
    return (int) n + 4;
}

/* NAME CLASS STATE [KEYID [note]], tab-separated: the dashboard reads this. With `keys`, a
 * DNSSEC key is NAME CLASS STATE KEYID ALGORITHM TAG DIGEST: tools/dns-backup reads that. */
static int status(int keys) {
    int minor, problems = 0, major = schema(&minor), sealed = 0, plain = 0;
    names_t l = all_secrets();
    printf("schema:version\t%d.%d\t%s\n", major, minor,
           major >= SCHEMA_MAJOR_SEALED ? "encryption on" : "encryption off");
    for (int i = 0; i < l.n; i++) {
        char kid[SEC_KID_MAX + 1];
        const char *why, *cls = sec_class_name(sec_class_of(l.name[i]));
        vstate_t st = look(l.name[i], kid, &why);
        int alg = 0;
        unsigned tag = 0;
        char ds[65] = "";
        uint8_t rd[68];
        int facts =
            keys && sec_class_of(l.name[i]) == SEC_DNSSEC && (st == V_PLAIN || st == V_SEALED);
        if (facts && !key_facts(l.name[i], rd, &alg, &tag, ds)) {
            st = V_BAD;
            why = "not a private key that dnsd can sign with";
        }
        OPENSSL_cleanse(g_plain, strlen(g_plain));
        if (st == V_ABSENT)
            continue;
        printf("%s\t%s\t", l.name[i], cls);
        if (st == V_EMPTY)
            puts("empty");
        else if (st == V_PLAIN && !facts)
            puts("plaintext");
        else if (st == V_BAD)
            printf("unusable\t%s\t%s\n", kid, why);
        else if (facts)
            printf("%s\t%s\t%d\t%u\t%s\n", st == V_PLAIN ? "plaintext" : "encrypted", kid, alg, tag,
                   ds);
        else
            printf("encrypted\t%s%s\n", kid, sealing_kid(l.name[i], kid) ? "" : "\told key");
        fflush(stdout);
        problems += st == V_BAD;
        plain += st == V_PLAIN;
        sealed += st == V_SEALED || st == V_BAD;
    }
    if (major >= SCHEMA_MAJOR_SEALED && plain) {
        fprintf(stderr, "Encryption is on, but %d secret(s) are in plaintext: run enable again.\n",
                plain);
        problems++;
    }
    if (major < SCHEMA_MAJOR_SEALED && sealed) {
        fprintf(stderr,
                "%d secret(s) are encrypted, but schema:version is %d.%d: a daemon that cannot "
                "read them\nwould start, and could replace them. Run enable, or disable to go "
                "back.\n",
                sealed, major, minor);
        problems++;
    }
    free_names(&l);
    return problems != 0;
}

/* Look at every secret before anything is changed. Returns the number of problems and
 * the classes that are stored. */
static int survey(job_t job, unsigned *classes) {
    names_t l = all_secrets();
    int bad = 0;
    *classes = 0;
    for (int i = 0; i < l.n; i++) {
        char kid[SEC_KID_MAX + 1];
        const char *why;
        int rc;
        vstate_t st = look(l.name[i], kid, &why);
        if (st == V_PLAIN && job != DO_UNSEAL && (rc = seal_checked(l.name[i])) != SEC_OK) {
            st = V_BAD;
            why = sec_strerror(rc);
        }
        OPENSSL_cleanse(g_plain, strlen(g_plain));
        if (st == V_BAD) {
            fprintf(stderr, "  %s (%s): %s\n", l.name[i], sec_class_name(sec_class_of(l.name[i])),
                    why);
            bad++;
        }
        if (st == V_BAD || st == V_PLAIN || st == V_SEALED)
            *classes |= 1u << sec_class_of(l.name[i]);
    }
    free_names(&l);
    return bad;
}

static void check_clients(job_t job, unsigned classes, int force) {
    if (!bad_clients(job, classes))
        return;
    if (force)
        fputs("Going on all the same (--force).\n", stderr);
    else
        die("nothing changed: these clients could not go on. Upgrade them, or give them the key "
            "and restart them.\nIf they are not part of simple-dns (a monitoring tool, "
            "valkey-cli), use --force");
}

static int enable(int force) {
    unsigned classes;
    int minor, changed = 0;
    if (survey(DO_SEAL, &classes))
        die("nothing changed: these secrets cannot be encrypted, or not be opened");
    check_clients(DO_SEAL, classes, force);
    schema(&minor);
    /* The version first: stopped half-way, every daemon that runs reads both forms, and
     * one that does not refuses to start. */
    set_schema(SCHEMA_MAJOR_SEALED);
    convert_all(DO_SEAL, SEC_NONE, &changed); /* a failure shows again below */
    /* A writer that read 1.x just before may store plaintext just after. */
    sleep(2);
    int failed = convert_all(DO_SEAL, SEC_NONE, &changed);
    printf("%d secret(s) encrypted\n", changed);
    if (!force && bad_clients(DO_SEAL, classes)) {
        fputs("These connected meanwhile. Stop them now: an older dnsd takes an encrypted key "
              "for a damaged one and replaces it.\n",
              stderr);
        failed++;
    }
    if (failed)
        die("not finished; run enable again");
    puts("Old dumps, AOF files and backups still hold the plaintext: see README.md.");
    return 0;
}

static int reseal(sec_class_t only, int force) {
    unsigned classes;
    int minor, changed = 0;
    if (schema(&minor) < SCHEMA_MAJOR_SEALED)
        die("encryption is off; run enable");
    survey(DO_RESEAL, &classes); /* reported; the others can still be done */
    if (only != SEC_NONE)
        classes &= 1u << only;
    check_clients(DO_RESEAL, classes, force);
    convert_all(DO_RESEAL, only, &changed); /* a failure shows again below */
    sleep(2); /* a rollover may have read an old value to store it under a new name */
    int failed = convert_all(DO_RESEAL, only, &changed);
    printf("%d secret(s) encrypted with the first key of their class\n", changed);
    if (failed)
        die("not finished; run reseal again, and keep the old key until it succeeds");
    return 0;
}

static int disable(int force, int yes) {
    unsigned classes;
    int minor, changed = 0;
    for (int i = 0; sec_fixed_name(i); i++)
        if (sec_required(sec_fixed_name(i)))
            die("the key file has \"require\" lines: remove them from every key file first");
    if (sec_required("dnssec:ksk"))
        die("the key file has \"require\" lines: remove them from every key file first");
    if (survey(DO_UNSEAL, &classes))
        die("nothing changed: these secrets cannot be opened");
    check_clients(DO_UNSEAL, classes, force);
    if (!yes) {
        char line[16] = "";
        fputs("Every private key and shared secret will be in plaintext in Valkey and in its "
              "backups.\nType yes to go on: ",
              stderr);
        if (!fgets(line, sizeof(line), stdin) || strcmp(line, "yes\n") != 0)
            die("nothing changed");
    }
    /* The other way round: older daemons may start only when all is readable to them. */
    int failed = convert_all(DO_UNSEAL, SEC_NONE, &changed);
    if (failed)
        die("not finished; encryption stays on. Run disable again");
    if (schema(&minor) >= SCHEMA_MAJOR_SEALED)
        set_schema(SCHEMA_VERSION_MAJOR);
    sleep(2); /* one that a daemon sealed just before */
    failed = convert_all(DO_UNSEAL, SEC_NONE, &changed);
    printf("%d secret(s) back in plaintext\n", changed);
    if (failed)
        die("not finished; run disable again before you start an older daemon");
    return 0;
}

/* Read the value from standard input: a file or a pipe, or one line typed unseen. */
static void read_value(char *out, size_t outsz) {
    size_t n = 0;
    if (isatty(STDIN_FILENO)) {
        struct termios old, off;
        if (tcgetattr(STDIN_FILENO, &old) != 0)
            die("cannot switch the terminal's echo off");
        off = old;
        off.c_lflag &= ~(tcflag_t) ECHO;
        fputs("Value (not shown): ", stderr);
        if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &off) != 0)
            die("cannot switch the terminal's echo off");
        ssize_t r = read(STDIN_FILENO, out, outsz - 1);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
        fputc('\n', stderr);
        n = r > 0 ? (size_t) r : 0;
    } else {
        ssize_t r;
        while (n < outsz - 1 && (r = read(STDIN_FILENO, out + n, outsz - 1 - n)) != 0) {
            if (r < 0)
                die("cannot read standard input");
            n += (size_t) r;
        }
        if (n == outsz - 1)
            die("the value is too long");
    }
    if (memchr(out, 0, n))
        die("the value contains a zero byte");
    out[n] = 0;
    /* echo and most editors end a line that is not part of a one-line secret */
    char *nl = strchr(out, '\n');
    if (nl && nl == out + n - 1) {
        *nl = 0;
        if (nl > out && nl[-1] == '\r')
            nl[-1] = 0;
    }
    if (!out[0]) /* most likely a command that failed at the other end of the pipe */
        die("the value is empty; to remove a secret, delete the key in Valkey");
}

static int holds_private_key(const char *text) {
    static char nopass[1] = ""; /* an encrypted PEM fails instead of prompting */
    BIO *b = BIO_new_mem_buf(text, -1);
    EVP_PKEY *k = b ? PEM_read_bio_PrivateKey(b, NULL, NULL, nopass) : NULL;
    BIO_free(b);
    EVP_PKEY_free(k);
    return k != NULL;
}

static int set(const char *name) {
    sec_class_t c = sec_class_of(name);
    if (c == SEC_NONE)
        die("that is not the name of a secret");
    read_value(g_plain, sizeof(g_plain));
    if ((c == SEC_DNSSEC || c == SEC_TLS || c == SEC_ACME) && !holds_private_key(g_plain))
        die("nothing changed: the value holds no unencrypted private key in PEM format");
    int minor;
    if (schema(&minor) >= SCHEMA_MAJOR_SEALED && !sec_can_seal(name)) {
        /* a daemon may have to store plaintext then; a person can fix the key file */
        fprintf(stderr,
                "dns-secret: nothing changed: encryption is on, and there is no key for "
                "class %s in DNS_SECRETS_FILE\n",
                sec_class_name(c));
        return 1;
    }
    sec_vk_t v = {&g.c, NULL, g.host, g.port, g.pass, say};
    int rc = sec_vk_set(&v, name, g_plain);
    OPENSSL_cleanse(g_plain, sizeof(g_plain));
    if (rc == SEC_READ_OK && !vkc_confirm(&g.c)) {
        fprintf(stderr,
                "dns-secret: %s is stored, but no replica of Valkey has confirmed it: "
                "a failover now could lose it\n",
                name);
        return 1;
    }
    return rc == SEC_READ_OK ? 0 : 1;
}

static int show(const char *name) {
    sec_class_t c = sec_class_of(name);
    if (c == SEC_NONE)
        die("that is not the name of a secret");
    if (c != SEC_AUTH && c != SEC_TOKEN)
        die("private keys are not printed");
    char kid[SEC_KID_MAX + 1];
    const char *why;
    vstate_t st = look(name, kid, &why);
    if (st == V_ABSENT || st == V_EMPTY)
        die("not set");
    if (st == V_BAD)
        die(why);
    puts(g_plain);
    OPENSSL_cleanse(g_plain, sizeof(g_plain));
    return fflush(stdout) != 0;
}

/* ── copy: the DNSSEC keys to the secondaries (CLAUDE-ha-dr.md, Add 4) ────── */

/* What dnsd keeps for a zone under dnssec:<zone>:. The first eight are private keys. */
static const char *const g_members[] = {"ksk",
                                        "ksk_ed25519",
                                        "zsk",
                                        "zsk_ed25519",
                                        "ksk_next",
                                        "ksk_ed25519_next",
                                        "zsk_next",
                                        "zsk_ed25519_next",
                                        "ksk_rollover",
                                        "zsk_rollover",
                                        "ksk_created",
                                        "zsk_created",
                                        "ksk_rollover_seen",
                                        "zsk_rollover_seen"};
enum { NKEYS = 8, NMEMBERS = sizeof(g_members) / sizeof(g_members[0]), ZSK_ROLLOVER = 9 };

typedef struct {
    char *val[NMEMBERS]; /* NULL = absent */
} zkeys_t;

static void zkeys_free(zkeys_t *z) {
    for (int i = 0; i < NMEMBERS; i++)
        if (z->val[i]) {
            OPENSSL_cleanse(z->val[i], strlen(z->val[i]));
            free(z->val[i]);
        }
    memset(z, 0, sizeof(*z));
}

/* All of a zone's keys as they are at one moment. 0, or -1. */
static int zkeys_read(vkc_conn_t *c, const char *zone, zkeys_t *z) {
    static vkc_reply_t out[NMEMBERS];
    vkc_txn_t t;
    int rc = 0;
    memset(z, 0, sizeof(*z));
    vkc_txn_begin(&t, c);
    for (int i = 0; i < NMEMBERS; i++) {
        char k[360];
        snprintf(k, sizeof(k), "dnssec:%.255s:%s", zone, g_members[i]);
        vkc_txn_queue(&t, 2, "GET", k);
    }
    if (vkc_txn_commit(&t, out) != NMEMBERS)
        return -1;
    for (int i = 0; i < NMEMBERS; i++) {
        if ((out[i].type != 2 && out[i].type != 4) || strlen(out[i].str) >= VKC_BUF - 1)
            rc = -1;
        else if (out[i].type == 2 && out[i].str[0] && !(z->val[i] = strdup(out[i].str)))
            die("out of memory");
    }
    OPENSSL_cleanse(out, sizeof(out));
    if (rc < 0)
        zkeys_free(z);
    return rc;
}

static int same_text(const char *a, const char *b) {
    return a == b || (a && b && strcmp(a, b) == 0);
}

/* The public side of `z`, as a server that has it publishes it. 0, or -1 (reported). */
static int zkeys_public(const char *zone, const zkeys_t *z, dns_keyset_t *ks) {
    int commit = z->val[ZSK_ROLLOVER] && strncmp(z->val[ZSK_ROLLOVER], "commit", 6) == 0;
    memset(ks, 0, sizeof(*ks));
    for (int i = 0; i < NKEYS; i++) {
        char name[360], ds[65];
        int alg;
        unsigned tag;
        if (!z->val[i])
            continue;
        snprintf(name, sizeof(name), "dnssec:%.255s:%s", zone, g_members[i]);
        int rc = SEC_OK, n = 0;
        if (strncmp(z->val[i], "enc:", 4) == 0)
            rc = sec_open(name, z->val[i], g_plain, sizeof(g_plain));
        else
            snprintf(g_plain, sizeof(g_plain), "%s", z->val[i]);
        if (rc == SEC_OK)
            n = key_facts(name, ks->key[ks->nkey], &alg, &tag, ds);
        OPENSSL_cleanse(g_plain, sizeof(g_plain));
        if (!n) {
            fprintf(stderr, "dns-secret: %s: %s\n", name,
                    rc == SEC_OK ? "not a private key" : sec_strerror(rc));
            return -1;
        }
        ks->len[ks->nkey++] = n;
        if (i == (commit ? 6 : 2) || i == (commit ? 7 : 3))
            ks->sig[ks->nsig++] = (uint16_t) tag;
    }
    return 0;
}

static int peer_get(vkc_conn_t *c, const char *key, char *out, int outsz) {
    static vkc_reply_t r;
    out[0] = 0;
    if (vkc_cmd(c, &r, 2, "GET", key) < 0 || (r.type != 2 && r.type != 4))
        return -1;
    if (r.type == 2)
        safe_strcpy(out, r.str, outsz);
    return r.type == 2;
}

/* "HOST", "HOST:PORT", "[IPv6]:PORT" or a bare IPv6 address */
static void host_port(const char *s, char *host, size_t hostsz, int *port) {
    const char *end = strchr(s, ']'), *colon = strrchr(s, ':');
    if (s[0] == '[' && end) {
        snprintf(host, hostsz, "%.*s", (int) (end - s - 1), s + 1);
        if (end[1] == ':')
            *port = atoi(end + 2);
    } else if (colon && strchr(s, ':') == colon) {
        snprintf(host, hostsz, "%.*s", (int) (colon - s), s);
        *port = atoi(colon + 1);
    } else {
        snprintf(host, hostsz, "%s", s);
    }
}

static int numeric(const char *host, char ip[INET6_ADDRSTRLEN], int *loopback) {
    struct addrinfo hint = {.ai_socktype = SOCK_STREAM}, *a = NULL;
    if (getaddrinfo(host, NULL, &hint, &a) != 0 || !a)
        return -1;
    if (a->ai_family == AF_INET6) {
        const struct in6_addr *x = &((struct sockaddr_in6 *) (void *) a->ai_addr)->sin6_addr;
        *loopback = IN6_IS_ADDR_LOOPBACK(x);
        inet_ntop(AF_INET6, x, ip, INET6_ADDRSTRLEN);
    } else {
        const struct in_addr *x = &((struct sockaddr_in *) (void *) a->ai_addr)->sin_addr;
        *loopback = ntohl(x->s_addr) >> 24 == 127;
        inet_ntop(AF_INET, x, ip, INET6_ADDRSTRLEN);
    }
    freeaddrinfo(a);
    return 0;
}

/* Does the server at `c` serve this zone? */
static int peer_serves(vkc_conn_t *c, const char *zone) {
    static char v[4096];
    static const char *const by[][2] = {{"zone_table:", ""},
                                        {"xfr:", ":serial"},
                                        {"config:zone:", ":serial"}};
    if (peer_get(c, "config:zone_name", v, sizeof(v)) == 1 && strcasecmp(v, zone) == 0)
        return 1;
    for (size_t i = 0; i < sizeof(by) / sizeof(by[0]); i++) {
        char k[320];
        snprintf(k, sizeof(k), "%s%.255s%s", by[i][0], zone, by[i][1]);
        if (peer_get(c, k, v, sizeof(v)) == 1)
            return 1;
    }
    return 0;
}

/* One zone to one secondary: 1 = changed, 0 = had it, -1 = failed (reported). */
static int copy_zone(vkc_conn_t *c, const char *peer, const char *zone, const zkeys_t *z) {
    static vkc_reply_t out[NMEMBERS];
    zkeys_t there;
    if (zkeys_read(c, zone, &there) < 0) {
        fprintf(stderr, "dns-secret: %s: %s: its keys cannot be read\n", peer, zone);
        return -1;
    }
    int diff = 0, forked = there.val[0] && z->val[0] && !same_text(there.val[0], z->val[0]);
    for (int i = 0; i < NMEMBERS; i++)
        diff |= !same_text(there.val[i], z->val[i]);
    zkeys_free(&there);
    if (!diff)
        return 0;
    vkc_txn_t t; /* all or nothing: a phase without its keys would be a broken zone */
    vkc_txn_begin(&t, c);
    for (int i = 0; i < NMEMBERS; i++) {
        char k[360];
        snprintf(k, sizeof(k), "dnssec:%.255s:%s", zone, g_members[i]);
        if (z->val[i])
            vkc_txn_queue(&t, 3, "SET", k, z->val[i]);
        else
            vkc_txn_queue(&t, 2, "DEL", k);
    }
    int ok = vkc_txn_commit(&t, out) == NMEMBERS;
    for (int i = 0; ok && i < NMEMBERS; i++)
        ok = out[i].type != 1;
    if (!ok) {
        fprintf(stderr, "dns-secret: %s: %s: Valkey there did not store the keys\n", peer, zone);
        return -1;
    }
    printf("%s: %s: keys copied%s\n", peer, zone, forked ? " (it had another KSK)" : "");
    return 1;
}

/* Does its dnsd use them? It reads them again on the change; give it a few seconds. */
static int copy_works(const char *peer, const char *ip, int port, const char *zone,
                      const dns_keyset_t *want) {
    dns_keyset_t got;
    int rc = -1, same = 0;
    for (int i = 0; i < 10; i++) {
        rc = dns_served_keys(ip, port, zone, &got);
        if (rc == 0 && (same = dns_keyset_same(want, &got)) == 1)
            return 1;
        usleep(500000);
    }
    fprintf(stderr, "dns-secret: %s: %s: the DNS server at %s port %d %s\n", peer, zone, ip, port,
            rc < 0          ? "does not answer for it"
            : got.nkey == 0 ? "has no keys: does its dnsd have the dnssec key (DNS_SECRETS_FILE)?"
            : same < 0      ? "signs with another key"
                            : "publishes other keys");
    return 0;
}

static int copy_to(const char *arg, const names_t *zones, int plain) {
    char vhost[256], dhost[256], ip[INET6_ADDRSTRLEN], v[128], mine[128];
    char peer[300];
    int vport = 6379, dport = 53, loop = 0, bad = 0, served = 0;
    snprintf(peer, sizeof(peer), "%s", arg);
    char *dns = strchr(peer, ',');
    if (dns)
        *dns++ = 0;
    host_port(peer, vhost, sizeof(vhost), &vport);
    snprintf(dhost, sizeof(dhost), "%s", vhost);
    if (dns)
        host_port(dns, dhost, sizeof(dhost), &dport);
    const char *pw = getenv("DNS_VALKEY_PEER_PASSWORD");
    static vkc_conn_t c;
    c.fd = -1;
    c.direct = 1;
    if (numeric(vhost, ip, &loop) < 0 || vkc_connect_to(&c, vhost, vport, pw ? pw : g.pass) < 0) {
        fprintf(stderr, "dns-secret: %s: cannot connect to its Valkey\n", peer);
        return 1;
    }
    const char *no = NULL;
    int major = 0;
    if (peer_get(&c, "config:zone_role", v, sizeof(v)) < 0 || strcasecmp(v, "secondary") != 0)
        no = "it is not a secondary (config:zone_role): its keys are its own";
    else if (peer_get(&c, "store:id", v, sizeof(v)) == 1 &&
             peer_get(&g.c, "store:id", mine, sizeof(mine)) == 1 && strcmp(v, mine) == 0)
        no = "it has the same store:id as the source";
    else if (peer_get(&c, "schema:version", v, sizeof(v)) == 1)
        major = atoi(v);
    for (int i = 0; !no && i < zones->n; i++) {
        zkeys_t z;
        dns_keyset_t want;
        if (!peer_serves(&c, zones->name[i]))
            continue;
        served++;
        if (zkeys_read(&g.c, zones->name[i], &z) < 0)
            die("lost the connection to Valkey; run the command again");
        int sealed = 1;
        for (int k = 0; k < NKEYS; k++)
            sealed &= !z.val[k] || strncmp(z.val[k], "enc:", 4) == 0;
        if (sealed && major < SCHEMA_MAJOR_SEALED)
            no = "the keys are encrypted here, but encryption is off there: give its daemons the "
                 "same key files and run dns-secret enable there";
        else if (!sealed && major >= SCHEMA_MAJOR_SEALED)
            no =
                "encryption is on there, but the keys are in plaintext here: run dns-secret enable "
                "here";
        else if (!sealed && !loop && !plain)
            no = "the private keys would cross the network in plaintext: run dns-secret enable on "
                 "both sides, or allow it with --plain (inside a VPN)";
        else if (!z.val[0] || !z.val[1] || !z.val[2] || !z.val[3]) {
            fprintf(stderr, "dns-secret: %s: a key is missing here; not copied\n", zones->name[i]);
            bad++;
        } else if (zkeys_public(zones->name[i], &z, &want) < 0) {
            bad++;
        } else if (copy_zone(&c, peer, zones->name[i], &z) < 0 || numeric(dhost, ip, &loop) < 0 ||
                   !copy_works(peer, ip, dport, zones->name[i], &want)) {
            bad++;
        }
        zkeys_free(&z);
    }
    vkc_drop(&c);
    if (no || !served) {
        fprintf(stderr, "dns-secret: %s: nothing copied: %s\n", peer,
                no ? no : "it serves none of the zones that have keys here");
        return 1;
    }
    return bad != 0;
}

static names_t keyed_zones(void) {
    names_t all = all_secrets(), zones = {0};
    for (int i = 0; i < all.n; i++) { /* dnssec:<zone>:ksk; dnssec:ksk is from older releases */
        size_t len = strlen(all.name[i]);
        if (strncmp(all.name[i], "dnssec:", 7) != 0 || len < 12 ||
            strcmp(all.name[i] + len - 4, ":ksk") != 0)
            continue;
        all.name[i][len - 4] = 0;
        add_name(&zones, all.name[i] + 7);
    }
    free_names(&all);
    return zones;
}

static int copy(int n, char **peer, int plain) {
    char v[64];
    int bad = 0, minor;
    schema(&minor);
    if (peer_get(&g.c, "store:id", v, sizeof(v)) != 1)
        die("this Valkey has no store:id: it is empty, or has lost its data. Nothing copied");
    if (peer_get(&g.c, "config:zone_role", v, sizeof(v)) == 1 && strcasecmp(v, "secondary") == 0)
        die("this is a secondary: run it where the keys are made, on the primary");
    names_t zones = keyed_zones();
    if (!zones.n)
        die("no zone has keys here");
    for (int i = 0; i < n; i++) {
        bad += copy_to(peer[i], &zones, plain);
        fflush(stdout);
    }
    free_names(&zones);
    return bad != 0;
}

/* ── ds-check: what the parent has (CLAUDE-ksk-hsm.md, Fix 2) ─────────────── */

/* The name servers of the zone that `zone` is delegated from, asked of the system's
 * resolver. 0, or -1. */
static int parent_servers(const char *zone, char *parent, size_t psz, names_t *ns) {
    static uint8_t msg[65535];
    char name[256];
    for (const char *p = strchr(zone, '.');; p = strchr(p, '.')) {
        const char *up = p ? ++p : "";
        snprintf(parent, psz, "%s", *up ? up : ".");
        int n = res_query(parent, 1, 2 /* NS */, msg, sizeof(msg));
        if (n < 0 && h_errno != HOST_NOT_FOUND && h_errno != NO_DATA)
            return -1;
        n = n > (int) sizeof(msg) ? (int) sizeof(msg) : n;
        int off = n < 12 ? -1 : name_from_wire(msg, n, 12, name, sizeof(name));
        off = off < 0 ? -1 : off + 4;
        for (int k = off < 0 ? 0 : get16(msg, 6); k > 0; k--) {
            if ((off = name_from_wire(msg, n, off, name, sizeof(name))) < 0 || off + 10 > n ||
                off + 10 + get16(msg, off + 8) > n)
                return -1;
            int here = *up ? strcasecmp(name, up) == 0 : !name[0] || !strcmp(name, ".");
            if (get16(msg, off) == 2 && here &&
                name_from_wire(msg, n, off + 10, name, sizeof(name)) >= 0)
                add_name(ns, name);
            off += 10 + get16(msg, off + 8);
        }
        if (ns->n || !p)
            return ns->n ? 0 : -1;
    }
}

/* One server, at any of its addresses */
static int ask_ds(const char *server, const char *zone, dns_dsset_t *out) {
    char host[256], ip[INET6_ADDRSTRLEN];
    int port = 53, rc = -1;
    struct addrinfo hints = {.ai_socktype = SOCK_STREAM}, *res = NULL;
    host_port(server, host, sizeof(host), &port);
    if (getaddrinfo(host, NULL, &hints, &res) != 0)
        return -1;
    for (struct addrinfo *a = res; a && rc < 0; a = a->ai_next)
        if (getnameinfo(a->ai_addr, a->ai_addrlen, ip, sizeof(ip), NULL, 0, NI_NUMERICHOST) == 0)
            rc = dns_served_ds(ip, port, zone, out);
    freeaddrinfo(res);
    return rc;
}

/* Is entry i of `of` in `s`? */
static int has_ds(const dns_dsset_t *s, const dns_dsset_t *of, int i) {
    for (int k = 0; k < s->n; k++)
        if (s->ds[k].tag == of->ds[i].tag && s->ds[k].alg == of->ds[i].alg &&
            s->ds[k].type == of->ds[i].type && s->ds[k].len == of->ds[i].len &&
            memcmp(s->ds[k].digest, of->ds[i].digest, (size_t) of->ds[i].len) == 0)
            return 1;
    return 0;
}

static int by_text(const void *a, const void *b) {
    return strcmp(a, b);
}

/* "tag/alg/type/hex,..." in a fixed order */
#define DS_TEXT (2 * DS_DIGEST_MAX + 20)
static void ds_text(const dns_dsset_t *s, char out[DSSET_MAX * DS_TEXT]) {
    char one[DSSET_MAX][DS_TEXT];
    for (int i = 0; i < s->n; i++) {
        int l = snprintf(one[i], DS_TEXT, "%u/%u/%u/", s->ds[i].tag, s->ds[i].alg, s->ds[i].type);
        for (int k = 0; k < s->ds[i].len; k++, l += 2)
            snprintf(one[i] + l, DS_TEXT - (size_t) l, "%02x", s->ds[i].digest[k]);
    }
    qsort(one, (size_t) s->n, sizeof(one[0]), by_text);
    size_t l = 0;
    out[0] = 0;
    for (int i = 0; i < s->n; i++)
        l += (size_t) snprintf(out + l, DSSET_MAX * DS_TEXT - l, "%s%s", l ? "," : "", one[i]);
}

/* 1 if `zone` has a DS from each server; sets what all of them have, and what any has. */
static int ask_all(const char *zone, const char *parent, const names_t *ns, dns_dsset_t *all,
                   dns_dsset_t *any) {
    dns_dsset_t one;
    int ok = 1;
    memset(all, 0, sizeof(*all));
    memset(any, 0, sizeof(*any));
    for (int i = 0; i < ns->n; i++) {
        if (ask_ds(ns->name[i], zone, &one) < 0) {
            fprintf(stderr, "dns-secret: %s: %s, a server of %s, gives no answer over TCP\n", zone,
                    ns->name[i], parent);
            ok = 0; /* what it has is not known: nothing can be said of all of them */
            continue;
        }
        if (i == 0)
            *all = one;
        int n = 0;
        for (int k = 0; k < all->n; k++)
            if (has_ds(&one, all, k))
                all->ds[n++] = all->ds[k];
        all->n = n;
        for (int k = 0; k < one.n; k++)
            if (!has_ds(any, &one, k)) {
                if (any->n == DSSET_MAX)
                    die("too many different DS");
                any->ds[any->n++] = one.ds[k];
            }
        any->ttl = one.ttl > any->ttl ? one.ttl : any->ttl;
    }
    return ok;
}

static int ds_check_zone(const char *zone) {
    static vkc_reply_t r;
    char key[360], parent[256] = "its parent", servers[1024] = "";
    names_t ns = {0};
    snprintf(key, sizeof(key), "config:zone:%.255s:parent_servers", zone);
    if (get(key, &r) || get("config:parent_servers", &r))
        safe_strcpy(servers, r.str, sizeof(servers));
    char *sp = NULL;
    for (char *t = strtok_r(servers, ", ", &sp); t; t = strtok_r(NULL, ", ", &sp))
        add_name(&ns, t);
    if (!ns.n && parent_servers(zone, parent, sizeof(parent), &ns) < 0) {
        fprintf(stderr,
                "dns-secret: %s: the resolver of this host does not find the servers of the "
                "parent zone; config:zone:%s:parent_servers can name them\n",
                zone, zone);
        free_names(&ns);
        return 1;
    }
    dns_dsset_t all, any;
    int ok = ask_all(zone, parent, &ns, &all, &any);
    free_names(&ns);
    if (!ok)
        return 1;
    static char a[DSSET_MAX * DS_TEXT], b[DSSET_MAX * DS_TEXT], sets[2 * sizeof(a)],
        val[2 * sizeof(a) + 100];
    ds_text(&all, a);
    ds_text(&any, b);
    snprintf(sets, sizeof(sets), "%s|%s", a, b);
    long long now = (long long) time(NULL), since = now, was = 0;
    unsigned long ttl = any.ttl, was_ttl = 0;
    int at = 0, same = 0;
    snprintf(key, sizeof(key), "parent_ds:%.255s", zone);
    if (get(key, &r) && sscanf(r.str, "%*d|%lld|%lu|%n", &was, &was_ttl, &at) == 2 && at) {
        same = strcmp(r.str + at, sets) == 0;
        since = same ? was : now;
        /* resolvers keep what was there before for its own TTL */
        if (was_ttl > ttl && (!same || now - since < (long long) was_ttl))
            ttl = was_ttl;
    }
    snprintf(val, sizeof(val), "%lld|%lld|%lu|%s", now, since, ttl, sets);
    if (vkc_cmd(&g.c, &r, 3, "SET", key, val) < 0 || r.type == 1)
        die("Valkey did not take the result; run the command again");
    if (!same || isatty(STDOUT_FILENO)) {
        printf("%s: %s", zone, any.n ? "DS at the parent:" : "no DS at the parent");
        for (int i = 0; i < any.n; i++)
            printf(" %u/%u%s", any.ds[i].tag, any.ds[i].alg,
                   has_ds(&all, &any, i) ? "" : " (not on every server)");
        putchar('\n');
    }
    return 0;
}

static int ds_check(void) {
    char v[64];
    int bad = 0;
    if (peer_get(&g.c, "config:zone_role", v, sizeof(v)) == 1 && strcasecmp(v, "secondary") == 0)
        die("this is a secondary: run it on the primary, which makes the keys");
    names_t zones = keyed_zones();
    if (!zones.n)
        die("no zone has keys here");
    for (int i = 0; i < zones.n; i++) {
        bad |= ds_check_zone(zones.name[i]);
        fflush(stdout);
    }
    free_names(&zones);
    return bad;
}

int main(int argc, char **argv) {
    if (argc < 2)
        usage();
    const char *cmd = argv[1], *arg[2] = {NULL, NULL};
    int force = 0, yes = 0, n = 0, is_copy = strcmp(cmd, "copy") == 0, plain = 0;
    if (is_copy) {
        plain = argc > 2 && strcmp(argv[2], "--plain") == 0;
        for (int i = 2 + plain; i < argc; i++)
            if (argv[i][0] == '-')
                usage();
        if (argc == 2 + plain)
            usage();
    }
    for (int i = 2; i < argc && !is_copy; i++) {
        if (strcmp(argv[i], "--force") == 0)
            force = 1;
        else if (strcmp(argv[i], "--yes") == 0)
            yes = 1;
        else if (argv[i][0] == '-' || n == 2)
            usage();
        else
            arg[n++] = argv[i];
    }
    int is_enable = !strcmp(cmd, "enable"), is_reseal = !strcmp(cmd, "reseal"),
        is_disable = !strcmp(cmd, "disable"), is_set = !strcmp(cmd, "set"),
        is_get = !strcmp(cmd, "get"), is_status = !strcmp(cmd, "status"),
        is_check = !strcmp(cmd, "check"), is_ds = !strcmp(cmd, "ds-check");
    if ((force && !is_enable && !is_reseal && !is_disable) || (yes && !is_disable))
        usage();
    if (!strcmp(cmd, "keygen") && n >= 1)
        return keygen(arg[0], arg[1]);
    if (!(((is_enable || is_disable || is_status || is_check || is_ds) && n == 0) ||
          (is_reseal && n <= 1) || is_copy || ((is_set || is_get) && n == 1)))
        usage();
    sec_class_t only = is_reseal && n ? sec_class_by_name(arg[0]) : SEC_NONE;
    if (is_reseal && n && only == SEC_NONE)
        usage();

    char err[256];
    int keys = sec_load_env(err, sizeof(err));
    if (keys < 0)
        die(err);
    if (keys == 0 && (is_enable || is_reseal || is_disable))
        die("DNS_SECRETS_FILE is not set");
    const char *port = getenv("DNS_VALKEY_PORT");
    g.host = getenv("DNS_VALKEY_HOST");
    g.pass = getenv("DNS_VALKEY_PASSWORD");
    g.host = g.host && g.host[0] ? g.host : "127.0.0.1";
    g.pass = g.pass ? g.pass : "";
    g.port = port && port[0] ? atoi(port) : 6379;
    g.c.fd = -1;
    if (vkc_connect_to(&g.c, g.host, g.port, g.pass) < 0) {
        fprintf(stderr, "dns-secret: cannot connect to %s%s:%d\n",
                vkc_sentinel_on() ? "the primary that Sentinel names, not " : "Valkey at ", g.host,
                g.port);
        return 1;
    }
    if (is_copy)
        return copy(argc - 2 - plain, argv + 2 + plain, plain);
    return is_enable    ? enable(force)
           : is_reseal  ? reseal(only, force)
           : is_disable ? disable(force, yes)
           : is_set     ? set(arg[0])
           : is_get     ? show(arg[0])
           : is_ds      ? ds_check()
                        : status(is_check);
}
