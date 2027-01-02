/* lb_load.h — how loaded is a server? Asks an SNMP agent, or reads a page of
 * Prometheus metrics. Used by dnsd's probe thread; no Valkey and no logging here. */
#ifndef LB_LOAD_H
#define LB_LOAD_H

typedef enum { LBL_SNMP, LBL_PROMETHEUS } lbl_kind_t;

typedef struct {
    lbl_kind_t kind;
    const char *name; /* the DNS name, for Host: and the certificate */
    const char *ip;
    int port, timeout_ms;
    /* One "word value" a line; '#' starts a comment.
     *   SNMP:       version 3|2c, user, auth sha|sha224|sha256|sha384|sha512, load OID, max N
     *   Prometheus: path, tls on|off, server_name, auth none, user, load SELECTOR,
     *               max N|SELECTOR, up SELECTOR
     * SELECTOR is name or name{label="value",...}; the series it matches are added up. */
    const char *profile;
    /* SNMP 2c: the community. SNMP 3: the authentication password and, on a second line,
     * the one for privacy (AES-128). Prometheus: the password of user, or a bearer token. */
    const char *secret;
    const char *ca_pem; /* whom to trust; empty = the system's CAs */
} lbl_target_t;

typedef struct {
    int load;      /* percent, may exceed 100; -1 = not known */
    int up;        /* 1 or 0 if the profile says how to tell, else -1 */
    char why[128]; /* why load or up is not known, or why it is down; "" if all is well */
} lbl_result_t;

void lbl_probe(const lbl_target_t *t, lbl_result_t *res);

#endif
