/*
 * Copyright (c) 2019 dsafa22, All Rights Reserved.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 *================================================================
 * modified by fduncanh 2022
 */

#include "mirror_buffer.h"
#include "raop_rtp.h"
#include "raop_rtp.h"
#include <stdint.h>
#include "crypto.h"
#include "compat.h"
#include <math.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include <stdio.h>
#include <inttypes.h>

#include <openssl/evp.h>
#include <openssl/kdf.h>
extern unsigned char gc_hk_audio_secret[64];   /* raop_buffer.c: the AirPlay 2 pairing secret */
extern size_t gc_hk_audio_secret_len;
static int lm_hkdf(const unsigned char *k, size_t kl, const char *salt, const char *info, unsigned char *out, size_t outlen);

struct mirror_buffer_s {
    int chacha;                /* Glidecast: AirPlay 2 pairing (no FairPlay key): ChaCha20-Poly1305 frames */
    unsigned char chacha_key[32];
    uint64_t chacha_ctr;
    unsigned char hdr[128];    /* header of the frame being decrypted (its AAD) */
    logger_t *logger;
    aes_ctx_t *aes_ctx;
    int nextDecryptCount;
    uint8_t og[16];
    /* audio aes key is used in a hash for the video aes key and iv */
    unsigned char aeskey_audio[RAOP_AESKEY_LEN];
};

void
mirror_buffer_init_aes(mirror_buffer_t *mirror_buffer, const uint64_t *streamConnectionID)
{
    unsigned char aeskey_video[64] = {0};
    unsigned char aesiv_video[64] = {0};

    assert(mirror_buffer);
    assert(streamConnectionID);
    
    /* AES key and IV */
    // Need secondary processing to use
    
    snprintf((char*) aeskey_video, sizeof(aeskey_video), "AirPlayStreamKey%" PRIu64, *streamConnectionID);
    snprintf((char*) aesiv_video, sizeof(aesiv_video), "AirPlayStreamIV%" PRIu64, *streamConnectionID);

    sha_ctx_t *ctx = sha_init();
    sha_update(ctx, aeskey_video, strlen((char*) aeskey_video));
    sha_update(ctx, mirror_buffer->aeskey_audio, RAOP_AESKEY_LEN);
    sha_final(ctx, aeskey_video, NULL);

    sha_reset(ctx);
    sha_update(ctx, aesiv_video, strlen((char*) aesiv_video));
    sha_update(ctx, mirror_buffer->aeskey_audio, RAOP_AESKEY_LEN);
    sha_final(ctx, aesiv_video, NULL);
    sha_destroy(ctx);

    /* A re-key means a new stream, so the keystream restarts: any bytes held
     * back from the previous stream's last partial block must be dropped, or
     * this stream is decrypted at the wrong offset from its first packet. */
    mirror_buffer->nextDecryptCount = 0;
    memset(mirror_buffer->og, 0, sizeof(mirror_buffer->og));
    if (mirror_buffer->aes_ctx) {
        aes_ctr_destroy(mirror_buffer->aes_ctx);
        mirror_buffer->aes_ctx = NULL;
    }

    // Need to be initialized externally
    mirror_buffer->aes_ctx = aes_ctr_init(aeskey_video, aesiv_video);

    unsigned char acc = 0;
    for (int i = 0; i < RAOP_AESKEY_LEN; i++) acc |= mirror_buffer->aeskey_audio[i];
    mirror_buffer->chacha = 0;
    if (!acc && gc_hk_audio_secret_len) {
        char salt[48];
        snprintf(salt, sizeof salt, "DataStream-Salt%" PRIu64, *streamConnectionID);
        if (lm_hkdf(gc_hk_audio_secret, gc_hk_audio_secret_len, salt,
                    "DataStream-Output-Encryption-Key", mirror_buffer->chacha_key, 32)) {
            mirror_buffer->chacha = 1;
            mirror_buffer->chacha_ctr = 0;
        } else {
            logger_log(mirror_buffer->logger, LOGGER_ERR, "AirPlay 2 mirroring: could not derive the video key");
        }
    }
}

/* ---- Glidecast: AirPlay 2 paired mirroring ----
 * After AirPlay 2 pairing (no FairPlay key) each video frame is ChaCha20-Poly1305 sealed:
 *   key   = HKDF-SHA512(pairing secret, "DataStream-Salt<streamConnectionID>",
 *                       "DataStream-Output-Encryption-Key")
 *   nonce = 4 zero bytes + 64-bit little-endian frame counter (from 0, encrypted frames only)
 *   aad   = the 128-byte frame header; the 16-byte tag ends the payload.
 * Found on an iPhone, iOS 27. */
static int lm_hkdf(const unsigned char *k, size_t kl, const char *salt, const char *info, unsigned char *out, size_t outlen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    int ok = c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_CTX_set_hkdf_md(c, EVP_sha512()) == 1
             && EVP_PKEY_CTX_set1_hkdf_salt(c, (const unsigned char *) salt, (int) strlen(salt)) == 1
             && EVP_PKEY_CTX_set1_hkdf_key(c, k, (int) kl) == 1
             && EVP_PKEY_CTX_add1_hkdf_info(c, (const unsigned char *) info, (int) strlen(info)) == 1
             && EVP_PKEY_derive(c, out, &outlen) == 1;
    EVP_PKEY_CTX_free(c);
    return ok;
}

static int lm_open(const unsigned char key[32], uint64_t ctr, const unsigned char *aad,
                   const unsigned char *in, int len, unsigned char *out)
{
    if (len < 16) return -1;
    unsigned char nonce[12] = {0};
    for (int i = 0; i < 8; i++) nonce[4 + i] = (unsigned char) (ctr >> (8 * i));
    int ol = 0, clen = len - 16;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int ok = c && EVP_DecryptInit_ex(c, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1
             && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1
             && EVP_DecryptInit_ex(c, NULL, NULL, key, nonce) == 1
             && EVP_DecryptUpdate(c, NULL, &ol, aad, 128) == 1
             && EVP_DecryptUpdate(c, out, &ol, in, clen) == 1
             && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, (void *) (in + clen)) == 1
             && EVP_DecryptFinal_ex(c, out + ol, &ol) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok ? clen : -1;
}

void mirror_buffer_set_header(mirror_buffer_t *mb, const unsigned char *hdr)
{
    memcpy(mb->hdr, hdr, 128);
}

mirror_buffer_t *
mirror_buffer_init(logger_t *logger, const unsigned char *aeskey)
{
    assert(aeskey);
    mirror_buffer_t *mirror_buffer = (mirror_buffer_t *) calloc(1, sizeof(mirror_buffer_t));
    if (!mirror_buffer) {
        return NULL;
    }
    memcpy(mirror_buffer->aeskey_audio, aeskey, RAOP_AESKEY_LEN);
    mirror_buffer->logger = logger;
    mirror_buffer->nextDecryptCount = 0;
    return mirror_buffer;
}

int mirror_buffer_decrypt(mirror_buffer_t *mirror_buffer, unsigned char* input, unsigned char* output, int inputLen) {
    if (mirror_buffer->chacha) {
        /* the counter normally advances by one; look a little ahead in case frames were skipped */
        for (uint64_t k = 0; k < 8; k++) {
            int n = lm_open(mirror_buffer->chacha_key, mirror_buffer->chacha_ctr + k, mirror_buffer->hdr,
                            input, inputLen, output);
            if (n >= 0) {
                if (k) logger_log(mirror_buffer->logger, LOGGER_INFO, "mirroring: skipped %llu frame(s)", (unsigned long long) k);
                mirror_buffer->chacha_ctr += k + 1;
                return n;
            }
        }
        logger_log(mirror_buffer->logger, LOGGER_ERR, "mirroring: could not decrypt a video frame");
        return -1;
    }
    // Start decrypting
    if (mirror_buffer->nextDecryptCount > 0) {//mirror_buffer->nextDecryptCount = 10
        int n = mirror_buffer->nextDecryptCount;
        int m = (n < inputLen ? n :inputLen);
        for (int i = 0; i < mirror_buffer->nextDecryptCount; i++) {
            output[i] = (input[i] ^ mirror_buffer->og[(16 - n) + i]);
            // if less than one full frame has arrived, place data in buffer, and wait
            // for rest to come without starting decryption.
            // not usual with real Apple clients, but needed for
            // some third-party clients. 
            if (m < n) {
                mirror_buffer->nextDecryptCount = n - m;
                return inputLen;
            }
        }
    }
    // Handling encrypted bytes
    int encryptlen = ((inputLen - mirror_buffer->nextDecryptCount) / 16) * 16;
    // Aes decryption
    aes_ctr_start_fresh_block(mirror_buffer->aes_ctx);
    aes_ctr_decrypt(mirror_buffer->aes_ctx, input + mirror_buffer->nextDecryptCount,
                    input + mirror_buffer->nextDecryptCount, encryptlen);
    // Copy to output
    memcpy(output + mirror_buffer->nextDecryptCount, input + mirror_buffer->nextDecryptCount, encryptlen);
    // int outputlength = mirror_buffer->nextDecryptCount + encryptlen;
    // Processing remaining length
    int restlen = (inputLen - mirror_buffer->nextDecryptCount) % 16;
    int reststart = inputLen - restlen;
    mirror_buffer->nextDecryptCount = 0;
    if (restlen > 0) {
        memset(mirror_buffer->og, 0, 16);
        memcpy(mirror_buffer->og, input + reststart, restlen);
        aes_ctr_decrypt(mirror_buffer->aes_ctx, mirror_buffer->og, mirror_buffer->og, 16);
        for (int j = 0; j < restlen; j++) {
            output[reststart + j] = mirror_buffer->og[j];
        }
        //outputlength += restlen;
        mirror_buffer->nextDecryptCount = 16 - restlen;// Difference 16-6=10 bytes
    }
    return inputLen;
}

void
mirror_buffer_destroy(mirror_buffer_t *mirror_buffer)
{
    if (mirror_buffer) {
        aes_ctr_destroy(mirror_buffer->aes_ctx);
        free(mirror_buffer);
    }
}
