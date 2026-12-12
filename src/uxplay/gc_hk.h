/*
 * Glidecast: AirPlay 2 ("HomeKit") pairing and the encrypted control connection, using pair_ap.
 *
 * Senders that see the HomeKit pairing feature bits pair with POST /pair-setup and /pair-verify
 * carrying TLV8 (header X-Apple-HKP). The first time, the device types the on-screen code
 * (normal pairing, which saves both sides' long-term keys); afterwards it only runs pair-verify,
 * which proves it is a device we trusted. After pair-verify (or a transient pair-setup, when no
 * code is required) every byte on that TCP connection is ChaCha20-Poly1305 framed.
 *
 * Included from raop.c after the handlers; uses raop_conn_t / raop_t internals.
 */
#ifndef GC_HK_H
#define GC_HK_H

#include <openssl/evp.h>
#include "pair_ap/pair.h"

/* Set by the app: base64 public key of a trusted device by its pairing id, or NULL (malloc'd). */
char *(*gc_hk_key_for)(const char *device_id) = NULL;

static bool
gc_is_hk_request(http_request_t *request)
{
    const char *hkp = http_request_get_header(request, "X-Apple-HKP");
    const char *ct = http_request_get_header(request, "Content-Type");
    return hkp || (ct && strstr(ct, "pairing+tlv8"));
}

static void
gc_hk_reset(raop_conn_t *conn)
{
    if (conn->hk_setup) { pair_setup_free(conn->hk_setup); conn->hk_setup = NULL; }
    if (conn->hk_verify) { pair_verify_free(conn->hk_verify); conn->hk_verify = NULL; }
}

static void
gc_hk_destroy(raop_conn_t *conn)
{
    gc_hk_reset(conn);
    pthread_mutex_lock(&conn->hk_mutex);
    if (conn->hk_cipher) pair_cipher_free(conn->hk_cipher);
    if (conn->hk_cipher_next) pair_cipher_free(conn->hk_cipher_next);
    conn->hk_cipher = conn->hk_cipher_next = NULL;
    pthread_mutex_unlock(&conn->hk_mutex);
    free(conn->hk_inbuf);
    conn->hk_inbuf = NULL;
    free(conn->hk_client_id);
    free(conn->hk_client_pk64);
    pthread_mutex_destroy(&conn->hk_mutex);
}

/* Encryption starts with the request after the one that finished pairing: the pairing reply
 * itself goes out in the clear, so the new cipher waits in hk_cipher_next until it is sent. */
static void
gc_hk_arm(raop_conn_t *conn, const uint8_t *secret, size_t len)
{
    struct pair_cipher_context *c =
        pair_cipher_new(PAIR_SERVER_HOMEKIT, PAIR_CHANNEL_CONTROL, secret, len, NULL);
    if (!c) {
        logger_log(conn->raop->logger, LOGGER_ERR, "hk: could not set up encryption");
        return;
    }
    memcpy(conn->hk_secret, secret, len > sizeof(conn->hk_secret) ? sizeof(conn->hk_secret) : len);
    conn->hk_secret_len = len;
    pthread_mutex_lock(&conn->hk_mutex);
    if (conn->hk_cipher_next) pair_cipher_free(conn->hk_cipher_next);
    conn->hk_cipher_next = c;
    pthread_mutex_unlock(&conn->hk_mutex);
}

static char *
gc_pk64(const uint8_t pk[32])
{
    char *out = calloc(1, 64);
    if (out) EVP_EncodeBlock((unsigned char *) out, pk, 32);
    return out;
}

/* pair_ap callbacks: cb_arg is the raop_conn_t */
static int
gc_hk_add_cb(uint8_t public_key[32], const char *device_id, void *cb_arg)
{
    raop_conn_t *conn = cb_arg;
    raop_t *raop = conn->raop;
    char *pk64 = gc_pk64(public_key);
    logger_log(raop->logger, LOGGER_INFO, "hk: %s paired with the on-screen code", device_id);
    if (raop->use_pin && raop->pin) gc_code_save(device_id, raop->pin);   /* for its legacy pairing */
    if (pk64 && raop->callbacks.register_client)
        raop->callbacks.register_client(raop->callbacks.cls, device_id, pk64, "");
    free(pk64);
    return 0;
}

static int
gc_hk_get_cb(uint8_t public_key[32], const char *device_id, void *cb_arg)
{
    raop_conn_t *conn = cb_arg;
    char *pk64 = gc_hk_key_for ? gc_hk_key_for(device_id) : NULL;
    unsigned char raw[48];
    int n = pk64 ? EVP_DecodeBlock(raw, (const unsigned char *) pk64, (int) strlen(pk64)) : -1;
    if (n < 32) {
        logger_log(conn->raop->logger, LOGGER_INFO, "hk: %s is not a trusted device", device_id);
        free(pk64);
        return -1;
    }
    memcpy(public_key, raw, 32);
    free(conn->hk_client_id);
    free(conn->hk_client_pk64);
    conn->hk_client_id = strdup(device_id);
    conn->hk_client_pk64 = pk64;
    return 0;
}

static void
gc_hk_reply(http_response_t *response, char **response_data, int *response_datalen,
               uint8_t *out, size_t out_len)
{
    *response_data = (char *) out;          /* freed by conn_request */
    *response_datalen = (int) out_len;
    http_response_add_header(response, "Content-Type", "application/octet-stream");
}

static void
gc_hk_pairsetup(raop_conn_t *conn, http_request_t *request, http_response_t *response,
                   char **response_data, int *response_datalen)
{
    raop_t *raop = conn->raop;
    int len = 0;
    const char *data = http_request_get_data(request, &len);
    const char *err = NULL;
    int state = pair_state_get(PAIR_SERVER_HOMEKIT, &err, (const uint8_t *) data, len);

    if (state == 1 || !conn->hk_setup) {
        gc_hk_reset(conn);
        char pin[8] = { 0 };
        if (raop->use_pin) {
            if (raop->pin == 0) {   /* no /pair-pin-start first: put a code on screen now */
                raop_handler_pairpinstart(conn, request, response, response_data, response_datalen);
            }
            snprintf(pin, sizeof(pin), "%04u", raop->pin % 10000);
        }
        /* with a code required, pair_ap refuses transient (code-less) pairing */
        conn->hk_setup = pair_setup_new(PAIR_SERVER_HOMEKIT, raop->use_pin ? pin : NULL,
                                        gc_hk_add_cb, conn, raop->gc_device_id);
        if (!conn->hk_setup) {
            http_response_init(response, "RTSP/1.0", 500, "Internal Server Error");
            return;
        }
        logger_log(raop->logger, LOGGER_INFO, "hk: pair-setup started (%s)",
                   raop->use_pin ? "code" : "no code");
    }

    uint8_t *out = NULL;
    size_t out_len = 0;
    if (pair_setup(&out, &out_len, conn->hk_setup, (const uint8_t *) data, len) < 0 || !out) {
        logger_log(raop->logger, LOGGER_ERR, "hk: pair-setup failed: %s", pair_setup_errmsg(conn->hk_setup));
        free(out);
        gc_hk_reset(conn);
        http_response_init(response, "RTSP/1.0", 470, "Connection Authorization Required");
        return;
    }

    struct pair_result *result = NULL;
    if (pair_setup_result(NULL, &result, conn->hk_setup) == 0) {
        if (result->shared_secret_len > 0) {         /* transient pairing done: encrypt from now */
            gc_hk_arm(conn, result->shared_secret, result->shared_secret_len);
            logger_log(raop->logger, LOGGER_INFO, "hk: transient pairing done");
            if (raop->use_pin) {
                /* One-time pairing made with the on-screen code (pair_ap only uses the fixed
                 * guest code when none is set): this session may play, nothing is remembered. */
                gc_mark_verified(conn);
                conn->gc_trusted = true;
                if (raop->pin < 10000) raop->pin = 0;
                if (raop->callbacks.display_pin) raop->callbacks.display_pin(raop->callbacks.cls, "");
                logger_log(raop->logger, LOGGER_INFO, "hk: one-time pairing with the code; this session allowed");
            }
        } else {
            logger_log(raop->logger, LOGGER_INFO, "hk: pairing with code done");
            if (raop->pin < 10000) raop->pin = 0;    /* the code is used up */
        }
    } else if (state == 5) {
        if (raop->pin < 10000) raop->pin = 0;   /* wrong code: the device asks for a new one */
    }
    gc_hk_reply(response, response_data, response_datalen, out, out_len);
}

static void
gc_hk_pairverify(raop_conn_t *conn, http_request_t *request, http_response_t *response,
                    char **response_data, int *response_datalen)
{
    raop_t *raop = conn->raop;
    int len = 0;
    const char *data = http_request_get_data(request, &len);
    const char *err = NULL;
    int state = pair_state_get(PAIR_SERVER_HOMEKIT, &err, (const uint8_t *) data, len);

    if (state == 1 || !conn->hk_verify) {
        gc_hk_reset(conn);
        conn->gc_trusted = false;
        /* without a code, anyone may connect, so devices are not checked against the list */
        conn->hk_verify = pair_verify_new(PAIR_SERVER_HOMEKIT, NULL,
                                          raop->use_pin ? gc_hk_get_cb : NULL, conn,
                                          raop->gc_device_id);
        if (!conn->hk_verify) {
            http_response_init(response, "RTSP/1.0", 500, "Internal Server Error");
            return;
        }
    }

    uint8_t *out = NULL;
    size_t out_len = 0;
    if (pair_verify(&out, &out_len, conn->hk_verify, (const uint8_t *) data, len) < 0 || !out) {
        logger_log(raop->logger, LOGGER_ERR, "hk: pair-verify failed: %s", pair_verify_errmsg(conn->hk_verify));
        free(out);
        gc_hk_reset(conn);
        http_response_init(response, "RTSP/1.0", 470, "Connection Authorization Required");
        return;
    }

    struct pair_result *result = NULL;
    if (pair_verify_result(&result, conn->hk_verify) == 0) {
        gc_hk_arm(conn, result->shared_secret, result->shared_secret_len);
        conn->gc_trusted = true;
        if (raop->use_pin) gc_mark_verified(conn);
        logger_log(raop->logger, LOGGER_INFO, "hk: pair-verify done%s",
                   raop->use_pin ? "; device trusted" : "");
        if (raop->use_pin && raop->callbacks.check_register && conn->hk_client_pk64)
            raop->callbacks.check_register(raop->callbacks.cls, conn->hk_client_pk64);
    } else if (state == 3) {
        /* step 3 answered with an authentication error: not one of our devices */
        logger_log(raop->logger, LOGGER_INFO,
                   "access: device not trusted yet; it must pair with the on-screen code");
    }
    gc_hk_reply(response, response_data, response_datalen, out, out_len);
}

/* ---- httpd transport filters ---- */

/* Decrypt what arrived. *out is NULL when the connection is not encrypted (use the data as is);
 * otherwise a malloc'd buffer (possibly empty, when only part of a frame has arrived). */
static int
gc_hk_recv_filter(void *ptr, const unsigned char *in, int inlen, unsigned char **out, int *outlen)
{
    raop_conn_t *conn = ptr;
    *out = NULL;
    *outlen = 0;
    pthread_mutex_lock(&conn->hk_mutex);
    struct pair_cipher_context *c = conn->hk_cipher;
    if (!c) { pthread_mutex_unlock(&conn->hk_mutex); return 0; }

    unsigned char *buf = realloc(conn->hk_inbuf, conn->hk_inlen + inlen);
    if (!buf) { pthread_mutex_unlock(&conn->hk_mutex); return -1; }
    memcpy(buf + conn->hk_inlen, in, inlen);
    conn->hk_inbuf = buf;
    conn->hk_inlen += inlen;

    uint8_t *plain = NULL;
    size_t plain_len = 0;
    ssize_t used = pair_decrypt(&plain, &plain_len, conn->hk_inbuf, conn->hk_inlen, c);
    pthread_mutex_unlock(&conn->hk_mutex);
    if (used < 0) {
        logger_log(conn->raop->logger, LOGGER_ERR, "hk: decrypt failed: %s", pair_cipher_errmsg(c));
        free(plain);
        return -1;
    }
    memmove(conn->hk_inbuf, conn->hk_inbuf + used, conn->hk_inlen - used);
    conn->hk_inlen -= used;
    *out = plain ? plain : malloc(1);
    *outlen = (int) plain_len;
    return 0;
}

static int
gc_hk_encrypt(raop_conn_t *conn, const char *in, int inlen, unsigned char **out, int *outlen)
{
    *out = NULL;
    *outlen = 0;
    pthread_mutex_lock(&conn->hk_mutex);
    if (!conn->hk_cipher) { pthread_mutex_unlock(&conn->hk_mutex); return 0; }
    uint8_t *ct = NULL;
    size_t ct_len = 0;
    ssize_t n = pair_encrypt(&ct, &ct_len, (const uint8_t *) in, inlen, conn->hk_cipher);
    pthread_mutex_unlock(&conn->hk_mutex);
    if (n < inlen) {
        free(ct);
        return -1;
    }
    *out = ct;
    *outlen = (int) ct_len;
    return 0;
}

static int
gc_hk_send_filter(void *ptr, const char *in, int inlen, unsigned char **out, int *outlen)
{
    return gc_hk_encrypt((raop_conn_t *) ptr, in, inlen, out, outlen);
}

/* A reply went out: a cipher waiting for it takes over from the next request. */
static void
gc_hk_sent(void *ptr)
{
    raop_conn_t *conn = ptr;
    pthread_mutex_lock(&conn->hk_mutex);
    if (conn->hk_cipher_next) {
        if (conn->hk_cipher) pair_cipher_free(conn->hk_cipher);
        conn->hk_cipher = conn->hk_cipher_next;
        conn->hk_cipher_next = NULL;
        conn->hk_inlen = 0;
        logger_log(conn->raop->logger, LOGGER_INFO, "hk: connection encrypted");
    }
    pthread_mutex_unlock(&conn->hk_mutex);
}

#endif
