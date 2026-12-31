/* quic_srv.h — what the two QUIC servers share: doqd and doh3d
 * (CLAUDE-DoH3.md Add 2). Needs OpenSSL >= 4.0; nothing else may link it, so
 * that <openssl/quic.h> stays out of the daemons on the 3.0 floor. */
#ifndef QUIC_SRV_H
#define QUIC_SRV_H

#include <pthread.h>
#include <stdint.h>
#include <sys/socket.h>

#include "svc_listen.h"
#include <openssl/ssl.h>
#include <openssl/x509.h>

/* A certificate as connections are given it. */
typedef struct {
    X509 *leaf;
    EVP_PKEY *key;
    STACK_OF(X509) * chain;
} quic_cert_t;

/* The current certificate. Every new connection takes it from here, so a
 * rotation never changes the context a listener holds. */
typedef struct {
    pthread_mutex_t mutex;
    quic_cert_t cur;
} quic_cert_slot_t;

#define QUIC_CERT_SLOT_INIT {.mutex = PTHREAD_MUTEX_INITIALIZER}

/* Parse leaf, chain and matching key. 1 on success; on 0 *c is empty. */
int quic_cert_parse(const char *cert_pem, const char *key_pem, quic_cert_t *c);
void quic_cert_free(quic_cert_t *c);
/* Make *next the current certificate; the slot takes it over. */
void quic_cert_set(quic_cert_slot_t *s, quic_cert_t *next);
/* 1 once a certificate has been set. */
int quic_cert_loaded(quic_cert_slot_t *s);

/* A server context: no client verification, one ALPN protocol (its wire form,
 * length octet first), the given domain flags, and the slot's certificate for
 * each connection. alpn and slot must outlive it. NULL on failure. */
SSL_CTX *quic_srv_ctx_new(const unsigned char *alpn, uint64_t domain_flags, quic_cert_slot_t *slot);

/* A UDP socket on address a, or with a NULL on the wildcard address of one
 * family (IPv6 is V6ONLY). -1 on failure, with errno and *what (the step that
 * failed). */
int quic_bind(int family, const svc_addr_t *a, int port, const char **what);

/* The peer of a connection; 0 if unknown. */
int quic_peer_sockaddr(SSL *conn, struct sockaddr_storage *ss);

#endif
