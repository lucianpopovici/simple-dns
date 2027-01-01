/* apid_req.c — see apid_req.h. */
#include "apid_req.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "dns_wire.h"

void api_resp_free(api_resp_t *rs) {
    free(rs->body);
    rs->body = NULL;
    rs->blen = 0;
}

void api_reply(api_resp_t *rs, int code, const char *ctype, const void *body, int blen) {
    api_resp_free(rs);
    rs->code = code;
    safe_strcpy(rs->ctype, ctype, sizeof(rs->ctype));
    rs->body = malloc((size_t) blen + 1);
    if (!rs->body) {
        rs->code = 500;
        return;
    }
    if (blen > 0)
        memcpy(rs->body, body, (size_t) blen);
    rs->body[blen] = 0;
    rs->blen = blen;
}

void api_send(api_resp_t *rs, int code, const char *body) {
    api_reply(rs, code, "text/plain", body, (int) strlen(body));
}

static void url_decode(char *s) {
    char *r = s, *w = s;
    while (*r) {
        if (*r == '%' && isxdigit((unsigned char) r[1]) && isxdigit((unsigned char) r[2])) {
            char h[3] = {r[1], r[2], 0};
            *w++ = (char) strtol(h, NULL, 16);
            r += 3;
        } else if (*r == '+') {
            *w++ = ' ';
            r++;
        } else {
            *w++ = *r++;
        }
    }
    *w = 0;
}

/* A key matches only at the start of the string or right after '&' — a plain
 * strstr let "xkey=" or a value containing "key=" satisfy a lookup for "key"
 * (CSA-AUTH-004). */
int qs_get(const char *qs, const char *key, char *out, int olen) {
    return qs_get_nth(qs, key, 0, out, olen);
}

/* The value of the (n+1)th `key` in the string. */
int qs_get_nth(const char *qs, const char *key, int n, char *out, int olen) {
    size_t kl = strlen(key);
    const char *p = qs;
    while (p && *p) {
        if (strncmp(p, key, kl) == 0 && p[kl] == '=' && n-- == 0)
            break;
        p = strchr(p, '&');
        if (p)
            p++;
    }
    if (!p || !*p)
        return 0;
    p += kl + 1;
    int i = 0;
    while (p[i] && p[i] != '&' && i < olen - 1) {
        out[i] = p[i];
        i++;
    }
    out[i] = 0;
    url_decode(out);
    return 1;
}

#define DOH_TOKEN_MIN 22 /* base64url of 128 bits */
#define DOH_TOKEN_MAX 128

const char *api_doh_token(const char *path) {
    static const char prefix[] = "/dns-query/";
    if (strncasecmp(path, prefix, sizeof(prefix) - 1) != 0)
        return NULL;
    const char *t = path + sizeof(prefix) - 1;
    size_t n = strspn(t, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");
    return !t[n] && n >= DOH_TOKEN_MIN && n <= DOH_TOKEN_MAX ? t : NULL;
}

int api_doh_path(const char *path) {
    return !strcasecmp(path, "/dns-query") || api_doh_token(path) != NULL;
}

int api_authority_is(const char *authority, const char *host) {
    if (!authority || !host || !host[0])
        return 0;
    size_t al = strcspn(authority, ":");
    size_t hl = strlen(host);
    if (al && authority[al - 1] == '.')
        al--;
    if (hl && host[hl - 1] == '.')
        hl--;
    return al == hl && al && strncasecmp(authority, host, al) == 0;
}

/* The media type of a Content-Type value, parameters ignored. */
static int is_dns_message(const char *ctype) {
    static const char want[] = "application/dns-message";
    if (!ctype || strncasecmp(ctype, want, sizeof(want) - 1) != 0)
        return 0;
    char after = ctype[sizeof(want) - 1];
    return after == 0 || after == ';' || after == ' ' || after == '\t';
}

int doh_extract(const api_req_t *rq, uint8_t *out, int cap, api_resp_t *rs) {
    if (!strcmp(rq->method, "POST")) {
        if (!is_dns_message(rq->ctype)) {
            api_send(rs, 415, "content-type must be application/dns-message\n");
            return -1;
        }
        if (!rq->body) {
            api_send(rs, 400, "no body\n");
            return -1;
        }
        if (rq->blen > cap) {
            api_send(rs, 413, "dns message too large\n");
            return -1;
        }
        if (rq->blen < 12) {
            api_send(rs, 400, "bad dns message\n");
            return -1;
        }
        memcpy(out, rq->body, (size_t) rq->blen);
        return rq->blen;
    }
    if (strcmp(rq->method, "GET")) {
        api_send(rs, 405, "use GET or POST\n");
        return -1;
    }
    /* GET with dns= parameter, decoded whole: never a truncated message. */
    size_t qlen = strlen(rq->qs);
    char *b64 = calloc(1, qlen + 1);
    if (!b64) {
        api_send(rs, 500, "out of memory\n");
        return -1;
    }
    qs_get(rq->qs, "dns", b64, (int) qlen + 1);
    size_t n = strlen(b64);
    while (n > 0 && b64[n - 1] == '=')
        b64[--n] = 0;
    int plen = -1;
    if (n > ((size_t) cap * 4 + 2) / 3)
        api_send(rs, 414, "dns parameter too long\n");
    else if ((plen = b64url_dec(b64, out, cap)) < 12) {
        api_send(rs, 400, "bad dns parameter\n");
        plen = -1;
    }
    free(b64);
    return plen;
}

/* ── HTTP/2 request assembly ────────────────────────────────────────────── */
static char *keep(apid_h2req_t *r, const uint8_t *v, size_t len) {
    char *s = malloc(len + 1);
    if (!s) {
        r->status = 500;
        return NULL;
    }
    memcpy(s, v, len);
    s[len] = 0;
    r->held += len + 1;
    return s;
}

void apid_h2req_header(apid_h2req_t *r, const uint8_t *name, size_t nlen, const uint8_t *value,
                       size_t vlen) {
    if (r->status)
        return;
    r->header_bytes += nlen + vlen + APID_HDR_OVERHEAD;
    if (r->header_bytes > APID_MAX_HEADER_LIST) {
        r->status = 431;
        return;
    }
    char **slot = NULL;
    if (nlen == 7 && !memcmp(name, ":method", 7))
        slot = &r->method;
    else if (nlen == 5 && !memcmp(name, ":path", 5)) {
        if (vlen > APID_MAX_TARGET) {
            r->status = 414;
            return;
        }
        slot = &r->target;
    } else if (nlen == 10 && !memcmp(name, ":authority", 10))
        slot = &r->authority;
    else if (nlen == 12 && !memcmp(name, "content-type", 12))
        slot = &r->ctype;
    if (slot && !*slot)
        *slot = keep(r, value, vlen);
}

/* The body limit depends on where the request is going. */
static int body_limit(const apid_h2req_t *r) {
    if (r->target && !strncasecmp(r->target, "/dns-query", 10) &&
        (r->target[10] == 0 || r->target[10] == '?' || r->target[10] == '/'))
        return APID_MAX_DNS;
    if (r->mgmt && r->target && !strncmp(r->target, "/policy/", 8))
        return APID_MAX_POLICY_BODY;
    return APID_MAX_MGMT_BODY;
}

void apid_h2req_data(apid_h2req_t *r, const uint8_t *data, size_t len) {
    if (r->status || len == 0)
        return;
    int limit = body_limit(r);
    if (len > (size_t) (limit - r->blen)) {
        r->status = 413;
        return;
    }
    int need = r->blen + (int) len + 1;
    if (need > r->bcap) {
        int cap = r->bcap ? r->bcap : 512;
        while (cap < need)
            cap *= 2;
        uint8_t *b = realloc(r->body, (size_t) cap);
        if (!b) {
            r->status = 500;
            return;
        }
        r->held += (size_t) (cap - r->bcap);
        r->body = b;
        r->bcap = cap;
    }
    memcpy(r->body + r->blen, data, len);
    r->blen += (int) len;
    r->body[r->blen] = 0;
}

int apid_h2req_finish(apid_h2req_t *r, api_req_t *rq) {
    if (!r->method || !r->target)
        return -1;
    r->qs = strchr(r->target, '?');
    if (r->qs)
        *r->qs++ = 0;
    rq->method = r->method;
    rq->path = r->target;
    rq->qs = r->qs ? r->qs : "";
    rq->ctype = r->ctype ? r->ctype : "";
    rq->body = r->body ? r->body : (const uint8_t *) "";
    rq->blen = r->blen;
    return 0;
}

void apid_h2req_free(apid_h2req_t *r) {
    free(r->method);
    free(r->target);
    free(r->authority);
    free(r->ctype);
    free(r->body);
    memset(r, 0, sizeof(*r));
}
