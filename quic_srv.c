/* quic_srv.c — see quic_srv.h. */
#include "quic_srv.h"

#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/quic.h>

static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg) {
    (void) ssl;
    const unsigned char *proto = arg;
    if (SSL_select_next_proto((unsigned char **) out, outlen, proto, 1u + proto[0], in, inlen) !=
        OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_NOACK;
    return SSL_TLSEXT_ERR_OK;
}

static int cert_cb(SSL *ssl, void *arg) {
    quic_cert_slot_t *s = arg;
    pthread_mutex_lock(&s->mutex);
    int ok =
        s->cur.leaf && SSL_use_cert_and_key(ssl, s->cur.leaf, s->cur.key, s->cur.chain, 1) == 1;
    pthread_mutex_unlock(&s->mutex);
    return ok;
}

SSL_CTX *quic_srv_ctx_new(const unsigned char *alpn, uint64_t domain_flags,
                          quic_cert_slot_t *slot) {
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ctx)
        return NULL;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, (void *) alpn);
    SSL_CTX_set_cert_cb(ctx, cert_cb, slot);
    if (SSL_CTX_set_domain_flags(ctx, domain_flags) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

void quic_cert_free(quic_cert_t *c) {
    X509_free(c->leaf);
    EVP_PKEY_free(c->key);
    OSSL_STACK_OF_X509_free(c->chain);
    memset(c, 0, sizeof(*c));
}

int quic_cert_parse(const char *cert_pem, const char *key_pem, quic_cert_t *c) {
    memset(c, 0, sizeof(*c));
    if (!cert_pem || !cert_pem[0] || !key_pem || !key_pem[0])
        return 0;
    BIO *bc = BIO_new_mem_buf(cert_pem, -1);
    BIO *bk = BIO_new_mem_buf(key_pem, -1);
    c->chain = sk_X509_new_null();
    int ok = bc && bk && c->chain;
    if (ok) {
        c->leaf = PEM_read_bio_X509_AUX(bc, NULL, NULL, NULL);
        c->key = PEM_read_bio_PrivateKey(bk, NULL, NULL, NULL);
        ok = c->leaf && c->key && X509_check_private_key(c->leaf, c->key) == 1;
    }
    X509 *ca;
    while (ok && (ca = PEM_read_bio_X509(bc, NULL, NULL, NULL)) != NULL)
        if (!sk_X509_push(c->chain, ca)) {
            X509_free(ca);
            ok = 0;
        }
    ERR_clear_error(); /* the end of the PEM blob is reported as an error */
    BIO_free(bc);
    BIO_free(bk);
    if (!ok)
        quic_cert_free(c);
    return ok;
}

void quic_cert_set(quic_cert_slot_t *s, quic_cert_t *next) {
    pthread_mutex_lock(&s->mutex);
    quic_cert_t old = s->cur;
    s->cur = *next;
    pthread_mutex_unlock(&s->mutex);
    memset(next, 0, sizeof(*next));
    quic_cert_free(&old); /* connections hold their own references */
}

int quic_cert_loaded(quic_cert_slot_t *s) {
    pthread_mutex_lock(&s->mutex);
    int ok = s->cur.leaf != NULL;
    pthread_mutex_unlock(&s->mutex);
    return ok;
}

int quic_bind(int family, const svc_addr_t *a, int port, const char **what) {
    if (a)
        return svc_bind(a, port, SOCK_DGRAM, 0, 0, what);
    *what = "socket";
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_storage ss;
    socklen_t sslen;
    memset(&ss, 0, sizeof(ss));
    if (family == AF_INET6) {
        /* Separate sockets, as dnsd: IPv4 clients must not appear v4-mapped. */
        *what = "IPV6_V6ONLY";
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt)) < 0)
            goto fail;
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *) &ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_addr = in6addr_any;
        s6->sin6_port = htons((uint16_t) port);
        sslen = sizeof(*s6);
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *) &ss;
        s4->sin_family = AF_INET;
        s4->sin_addr.s_addr = INADDR_ANY;
        s4->sin_port = htons((uint16_t) port);
        sslen = sizeof(*s4);
    }
    *what = "bind";
    if (bind(fd, (struct sockaddr *) &ss, sslen) == 0)
        return fd;
fail:;
    int saved = errno;
    close(fd);
    errno = saved;
    return -1;
}

int quic_peer_sockaddr(SSL *conn, struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof(*ss));
    BIO_ADDR *ba = BIO_ADDR_new();
    if (!ba)
        return 0;
    int ok = 0;
    if (SSL_get_peer_addr(conn, ba) == 1) {
        int fam = BIO_ADDR_family(ba);
        size_t alen = 0;
        if (fam == AF_INET) {
            struct sockaddr_in *s4 = (struct sockaddr_in *) ss;
            alen = sizeof(s4->sin_addr);
            if (BIO_ADDR_rawaddress(ba, &s4->sin_addr, &alen) == 1) {
                s4->sin_family = AF_INET;
                s4->sin_port = BIO_ADDR_rawport(ba);
                ok = 1;
            }
        } else if (fam == AF_INET6) {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *) ss;
            alen = sizeof(s6->sin6_addr);
            if (BIO_ADDR_rawaddress(ba, &s6->sin6_addr, &alen) == 1) {
                s6->sin6_family = AF_INET6;
                s6->sin6_port = BIO_ADDR_rawport(ba);
                ok = 1;
            }
        }
    }
    BIO_ADDR_free(ba);
    return ok;
}
