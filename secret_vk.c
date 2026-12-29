/* secret_vk.c — see secret_vk.h */
#include "secret_vk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include <openssl/crypto.h>

/* Which secrets could not be opened last time, so each is logged once. When the
 * table is full, further ones are logged every time. */
#define COMPLAINTS_MAX 64
static struct {
    char key[320];
    int rc;
} g_complaint[COMPLAINTS_MAX];
static pthread_mutex_t g_complaint_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Record the outcome for a key. Returns 1 if it differs from the last one. */
static int outcome_changed(const char *vk_key, int rc) {
    int free_slot = -1, slot = -1, changed;
    pthread_mutex_lock(&g_complaint_mutex);
    for (int i = 0; i < COMPLAINTS_MAX && slot < 0; i++) {
        if (g_complaint[i].rc == 0) {
            if (free_slot < 0)
                free_slot = i;
        } else if (strcmp(g_complaint[i].key, vk_key) == 0)
            slot = i;
    }
    if (rc > 0) {
        changed = slot >= 0;
        if (slot >= 0)
            g_complaint[slot].rc = 0;
    } else {
        changed = slot < 0 || g_complaint[slot].rc != rc;
        if (slot < 0)
            slot = free_slot;
        if (slot >= 0) {
            snprintf(g_complaint[slot].key, sizeof(g_complaint[slot].key), "%s", vk_key);
            g_complaint[slot].rc = rc;
        }
    }
    pthread_mutex_unlock(&g_complaint_mutex);
    return changed;
}

int sec_vk_get(const sec_vk_t *v, const char *vk_key, char *out, size_t outsz, int *sealed) {
    if (outsz)
        out[0] = 0;
    if (sealed)
        *sealed = 0;
    vkc_reply_t *r = malloc(sizeof(*r));
    if (!r)
        return SEC_READ_UNKNOWN;
    if (v->mu)
        pthread_mutex_lock(v->mu);
    int rc = vkc_call_to(v->c, v->host, v->port, v->pass, 1, r, 2, "GET", vk_key);
    if (rc < 0)
        vkc_drop(v->c);
    if (v->mu)
        pthread_mutex_unlock(v->mu);
    if (rc < 0 || (r->type != 2 && r->type != 4)) {
        free(r);
        return SEC_READ_UNKNOWN;
    }
    if (r->type == 4) {
        outcome_changed(vk_key, SEC_OK); /* deleted: a later failure is news again */
        free(r);
        return SEC_READ_ABSENT;
    }
    rc = sec_open(vk_key, r->str, out, outsz);
    if (outcome_changed(vk_key, rc)) {
        char kid[SEC_KID_MAX + 1];
        if (rc > 0)
            v->log(LOG_NOTICE, "[secret] %s can be opened again\n", vk_key);
        else if (sec_kid(r->str, kid, sizeof(kid)))
            v->log(LOG_ERR, "[secret] %s cannot be used: %s (key id %s)\n", vk_key,
                   sec_strerror(rc), kid);
        else
            v->log(LOG_ERR, "[secret] %s cannot be used: %s\n", vk_key, sec_strerror(rc));
    }
    if (sealed)
        *sealed = rc == SEC_OK;
    OPENSSL_cleanse(r->str, strlen(r->str));
    free(r);
    return rc > 0 ? SEC_READ_OK : SEC_READ_BAD;
}

int sec_startup(sec_log_t log) {
    char err[256] = "";
    int n = sec_load_env(err, sizeof(err));
    if (n < 0) {
        log(LOG_ERR, "[secret] FATAL: DNS_SECRETS_FILE is set but cannot be used: %s\n", err);
        return -1;
    }
    if (n > 0)
        log(LOG_INFO, "[secret] %d key(s) loaded for sealed values\n", n);
    return 0;
}
