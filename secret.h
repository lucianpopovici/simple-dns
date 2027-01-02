/* secret.h — secrets encrypted at rest (CLAUDE-key-custody.md, Add 1).
 *
 * Private keys and shared secrets are stored in Valkey as
 *     enc:v1:<kid>:<base64( nonce[12] || ciphertext || tag[16] )>
 * AES-256-GCM, with "enc:v1:<kid>:<valkey key>" as associated data, so a value
 * copied to another key name does not open. The keys come from a file outside
 * Valkey, one key per class of secret; a daemon's file holds only the classes it
 * needs. This file does no Valkey I/O.
 *
 * Load the key file once, at startup, before the sandbox and before any thread
 * starts. After that the functions are thread-safe. */
#ifndef SECRET_H
#define SECRET_H

#include <stddef.h>

#define SEC_PREFIX "enc:v1:"
#define SEC_PROBE_PREFIX "config:lb_probe_secret:" /* + the name of a health-check profile */
#define SEC_KID_MAX 32
#define SEC_KEYS_MAX 16
#define SEC_FILE_MAX 8192
#define SEC_SEALED_MAX 65535 /* longest value a Valkey reply holds (VKC_BUF - 1) */

typedef enum {
    SEC_NONE = 0,
    SEC_DNSSEC,
    SEC_TLS,
    SEC_ACME,
    SEC_AUTH,
    SEC_TOKEN,
    SEC_KSKSIGN
} sec_class_t;

/* Results of sec_seal and sec_open: positive = usable. */
enum {
    SEC_OK = 1,
    SEC_PLAIN = 2,            /* sec_open: the value was not sealed */
    SEC_E_FORMAT = -1,        /* not a sealed value we know, or not a secret's name */
    SEC_E_NOKEY = -2,         /* the key file has no such key */
    SEC_E_AUTH = -3,          /* altered, moved from another name, or a wrong key */
    SEC_E_SPACE = -4,         /* does not fit */
    SEC_E_PLAIN_REFUSED = -5, /* plaintext, but the key file requires this class sealed */
    SEC_E_CRYPTO = -6,        /* out of memory or an OpenSSL failure */
};

/* The class of a Valkey key; SEC_NONE if it holds no secret. This is the only list
 * of secrets in the C code. */
sec_class_t sec_class_of(const char *vk_key);
const char *sec_class_name(sec_class_t c);
sec_class_t sec_class_by_name(const char *name); /* SEC_NONE if there is none */
/* The i-th secret with a fixed name, NULL after the last. The others are those under
 * dnssec: that sec_class_of() knows. */
const char *sec_fixed_name(int i);

/* Load a key file. Returns the number of keys, or -1 with a message (never any key
 * material) in err. On failure the keys loaded before stay in use. */
int sec_load_file(const char *path, char *err, size_t errsz);
/* The same for the file named by DNS_SECRETS_FILE; 0 if that is unset or empty. */
int sec_load_env(char *err, size_t errsz);

/* 1 if values of this Valkey key can be sealed / must be sealed. */
int sec_can_seal(const char *vk_key);
int sec_required(const char *vk_key);

/* "<kid>/<check>" of the i-th key of a class in the key file; the first one seals. The
 * check is 32 bits of a hash of the key: it tells two keys with one id apart and is not
 * secret. 0 if there is no i-th key. */
#define SEC_KEYTAG_MAX (SEC_KID_MAX + 10)
int sec_key_tag(sec_class_t c, int i, char out[SEC_KEYTAG_MAX]);
/* All of them, for other programs to see which keys this one has:
 * "dnssec=k2/0a1b2c3d+k1/99887766,!tls=k1/..." with "!" for a required class. */
void sec_key_summary(char *out, size_t outsz);

/* Seal plain for storage under vk_key. out must not overlap plain. */
int sec_seal(const char *vk_key, const char *plain, char *out, size_t outsz);
/* Open a value read from vk_key. Plaintext is copied through (SEC_PLAIN) unless its
 * class is required to be sealed. On failure out is an empty string: never use the
 * stored value in its place. out must not overlap stored. */
int sec_open(const char *vk_key, const char *stored, char *out, size_t outsz);
const char *sec_strerror(int rc);
/* The key id of a sealed value, for messages. 0 if it has none that is well formed. */
int sec_kid(const char *stored, char *out, size_t outsz);

#endif
