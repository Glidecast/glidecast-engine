/*
 * Glidecast engine protocol, version 1.
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 Glidecast
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of this file, to deal
 * in it without restriction, including without limitation the rights to use, copy, modify, merge,
 * publish, distribute, sublicense, and/or sell copies, subject to this notice being included in all
 * copies or substantial portions. THE FILE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
 *
 * The engine (a separate GPL-3 program) runs the AirPlay protocol and talks to a front end over one
 * Unix stream socket. Both sides run on the same device, so numbers are sent in the host's byte
 * order and timestamps use the shared CLOCK_REALTIME.
 *
 * Frame:   u32 type | u32 length | payload (length bytes)
 * Payload: the fields listed for the type, in order, then (for types marked "+ data") the rest of
 *          the payload is raw bytes.
 *   str   = u32 length | bytes (no terminator)
 *   req   = u32 request id; answered by AR_REPLY with the same id
 *
 * The engine listens on the socket path given as its first argument, accepts one front end and
 * exits when that connection closes.
 */
#ifndef GLIDECAST_PROTO_H
#define GLIDECAST_PROTO_H

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#define AR_PROTO_VERSION 1
#define AR_MAX_FRAME     (32u << 20)

enum {
    /* engine -> front end */
    AR_HELLO          = 1,   /* u32 version, i32 pid */
    AR_READY          = 2,   /* i32 port (-1: failed to start) */
    AR_MDNS_REGISTER  = 3,   /* str type, str name, u32 port + data: DNS TXT record */
    AR_MDNS_UNREGISTER= 4,   /* str type */
    AR_SESSIONS       = 5,   /* i32 connected clients */
    AR_MIRROR         = 6,   /* u8 running */
    AR_VOLUME         = 7,   /* f32 dB (-144 = mute, -30..0) */
    AR_VIDEO_FRAME    = 8,   /* i64 present-at (CLOCK_REALTIME ns), u8 h265 + data: Annex-B access unit */
    AR_VIDEO_FLUSH    = 9,
    AR_VIDEO_RESET    = 10,  /* mirroring stream ended: stop the decoder */
    AR_AUDIO_FORMAT   = 11,  /* u8 ct (2 ALAC, 4 AAC-LC, 8 AAC-ELD), u32 spf, u8 screen, u8 media */
    AR_AUDIO_PACKET   = 12,  /* i64 present-at (CLOCK_REALTIME ns) + data: one compressed frame */
    AR_AUDIO_FLUSH    = 13,
    AR_METADATA       = 14,  /* + data: DMAP */
    AR_COVER_ART      = 15,  /* + data: image (empty: none) */
    AR_PROGRESS       = 16,  /* f32 elapsed s, f32 total s */
    AR_REMOTE         = 17,  /* str DACP-ID, str Active-Remote */
    AR_CLIENT         = 18,  /* str device name */
    AR_PIN            = 19,  /* str code to show */
    AR_HLS_PLAY       = 20,  /* str url, f32 start s */
    AR_HLS_SCRUB      = 21,  /* f32 position s */
    AR_HLS_RATE       = 22,  /* f32 rate */
    AR_HLS_STOP       = 23,
    AR_HLS_APP        = 24,  /* str app name */
    AR_HLS_MASTER     = 25,  /* + data: the sender's original HLS master playlist (text) */
    AR_TRUST          = 26,  /* str pairing id, str public key, str name: remember this device */
    AR_CODE_SAVE      = 27,  /* str pairing id, u32 code: the code this device paired with */
    AR_MEDIA_SELECTION = 28, /* + data: the sender's selectedMediaArray (plist XML): audio / subtitle choice */
    AR_IS_TRUSTED     = 40,  /* req, str public key           -> u8 */
    AR_KEY_FOR        = 41,  /* req, str pairing id           -> str public key ("" = unknown) */
    AR_CODE_FOR       = 42,  /* req, str pairing id           -> str 4-digit code ("" = unknown) */

    /* front end -> engine */
    AR_CONFIG         = 60,  /* str name, str key file, u8[6] hw id, u8 require code,
                                i32 width, i32 height, i32 fps, u8 debug */
    AR_STOP           = 61,
    AR_PLAYBACK       = 62,  /* f64 duration, f64 position, f32 rate, u8 buffering, u8 ended */
    AR_ACCESS_RESET   = 63,  /* forget recent verifications (access mode or trusted list changed) */
    AR_IS_AUDIO_SENDER= 64,  /* req, str IP address          -> u8 */

    /* both */
    AR_REPLY          = 90,  /* u32 request id + data */
};

/* ---------------------------------------------------------------- writing */

typedef struct { uint8_t *p; size_t n, cap; bool err; } ar_buf;

static inline void arb_init(ar_buf *b) { b->p = NULL; b->n = b->cap = 0; b->err = false; }
static inline void arb_free(ar_buf *b) { free(b->p); arb_init(b); }
static inline void arb_put(ar_buf *b, const void *v, size_t n)
{
    if (b->err) return;
    if (b->n + n > b->cap) {
        size_t cap = b->cap ? b->cap : 128;
        while (cap < b->n + n) cap *= 2;
        uint8_t *p = (uint8_t *) realloc(b->p, cap);
        if (!p) { b->err = true; return; }
        b->p = p; b->cap = cap;
    }
    if (n) memcpy(b->p + b->n, v, n);
    b->n += n;
}
static inline void arb_u8 (ar_buf *b, uint8_t v)  { arb_put(b, &v, 1); }
static inline void arb_u32(ar_buf *b, uint32_t v) { arb_put(b, &v, 4); }
static inline void arb_i32(ar_buf *b, int32_t v)  { arb_put(b, &v, 4); }
static inline void arb_i64(ar_buf *b, int64_t v)  { arb_put(b, &v, 8); }
static inline void arb_f32(ar_buf *b, float v)    { arb_put(b, &v, 4); }
static inline void arb_f64(ar_buf *b, double v)   { arb_put(b, &v, 8); }
static inline void arb_str(ar_buf *b, const char *s)
{
    uint32_t n = s ? (uint32_t) strlen(s) : 0;
    arb_u32(b, n);
    arb_put(b, s, n);
}

/* One frame: fields (may be NULL) followed by data (may be NULL), with a single writev. */
static inline int ar_write_frame(int fd, uint32_t type, const void *fields, size_t fn,
                                 const void *data, size_t dn)
{
    uint32_t hdr[2] = { type, (uint32_t) (fn + dn) };
    struct iovec iov[3] = { { hdr, sizeof hdr }, { (void *) fields, fn }, { (void *) data, dn } };
    int cnt = 3, i = 0;
    while (i < cnt) {
        ssize_t w = writev(fd, iov + i, cnt - i);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        while (i < cnt && (size_t) w >= iov[i].iov_len) { w -= (ssize_t) iov[i].iov_len; i++; }
        if (i < cnt) { iov[i].iov_base = (uint8_t *) iov[i].iov_base + w; iov[i].iov_len -= (size_t) w; }
    }
    return 0;
}

/* ---------------------------------------------------------------- reading */

static inline int ar_read_full(int fd, void *p, size_t n)
{
    uint8_t *q = (uint8_t *) p;
    while (n) {
        ssize_t r = read(fd, q, n);
        if (r == 0) return -1;
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        q += r; n -= (size_t) r;
    }
    return 0;
}

typedef struct { const uint8_t *p; size_t n, off; bool err; } ar_rd;

static inline void ard_init(ar_rd *r, const void *p, size_t n) { r->p = (const uint8_t *) p; r->n = n; r->off = 0; r->err = false; }
static inline bool ard_get(ar_rd *r, void *v, size_t n)
{
    if (r->err || r->off + n > r->n) { r->err = true; memset(v, 0, n); return false; }
    memcpy(v, r->p + r->off, n); r->off += n; return true;
}
static inline uint8_t  ard_u8 (ar_rd *r) { uint8_t v;  ard_get(r, &v, 1); return v; }
static inline uint32_t ard_u32(ar_rd *r) { uint32_t v; ard_get(r, &v, 4); return v; }
static inline int32_t  ard_i32(ar_rd *r) { int32_t v;  ard_get(r, &v, 4); return v; }
static inline int64_t  ard_i64(ar_rd *r) { int64_t v;  ard_get(r, &v, 8); return v; }
static inline float    ard_f32(ar_rd *r) { float v;    ard_get(r, &v, 4); return v; }
static inline double   ard_f64(ar_rd *r) { double v;   ard_get(r, &v, 8); return v; }
/* Copies a string, NUL-terminated and truncated to cap - 1. */
static inline void ard_str(ar_rd *r, char *out, size_t cap)
{
    uint32_t n = ard_u32(r);
    if (r->err || r->off + n > r->n) { r->err = true; if (cap) out[0] = 0; return; }
    size_t c = n < cap ? n : cap - 1;
    memcpy(out, r->p + r->off, c); out[c] = 0;
    r->off += n;
}
/* Same, into a new malloc'd string (NULL on error). */
static inline char *ard_strdup(ar_rd *r)
{
    uint32_t n = ard_u32(r);
    if (r->err || r->off + n > r->n) { r->err = true; return NULL; }
    char *s = (char *) malloc(n + 1);
    if (!s) return NULL;
    memcpy(s, r->p + r->off, n); s[n] = 0;
    r->off += n;
    return s;
}
static inline const uint8_t *ard_rest(ar_rd *r, size_t *len)
{
    *len = r->err ? 0 : r->n - r->off;
    return r->err ? NULL : r->p + r->off;
}

/* ---------------------------------------------------------------- requests
 * A thread sends a request and waits for its AR_REPLY; the side's reader thread hands replies to
 * ar_req_answer. One static instance per process. */
#include <pthread.h>
#include <time.h>

#define AR_REQ_SLOTS 16
#define AR_REQ_MAX   2048

typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t  cond;
    uint32_t next_id;
    bool closed;
    struct { uint32_t id; bool used, done; size_t n; uint8_t data[AR_REQ_MAX]; } slot[AR_REQ_SLOTS];
} ar_requests;

#define AR_REQUESTS_INIT { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 1, false, {{0}} }

/* Sends type(id, str arg) through send_fn and waits up to timeout_ms. Returns the reply's length
 * (copied into out, at most cap bytes) or -1. */
static inline int ar_request(ar_requests *q, int (*send_fn)(uint32_t type, const void *f, size_t n),
                             uint32_t type, const char *arg, void *out, size_t cap, int timeout_ms)
{
    pthread_mutex_lock(&q->lock);
    int s = -1;
    for (int i = 0; i < AR_REQ_SLOTS; i++) if (!q->slot[i].used) { s = i; break; }
    if (s < 0 || q->closed) { pthread_mutex_unlock(&q->lock); return -1; }
    uint32_t id = q->next_id++;
    if (!q->next_id) q->next_id = 1;
    q->slot[s].used = true; q->slot[s].done = false; q->slot[s].id = id;
    pthread_mutex_unlock(&q->lock);

    ar_buf b; arb_init(&b);
    arb_u32(&b, id); arb_str(&b, arg);
    int sent = b.err ? -1 : send_fn(type, b.p, b.n);
    arb_free(&b);

    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += timeout_ms / 1000;
    until.tv_nsec += (long) (timeout_ms % 1000) * 1000000L;
    if (until.tv_nsec >= 1000000000L) { until.tv_sec++; until.tv_nsec -= 1000000000L; }

    int ret = -1;
    pthread_mutex_lock(&q->lock);
    while (sent == 0 && !q->slot[s].done && !q->closed)
        if (pthread_cond_timedwait(&q->cond, &q->lock, &until) == ETIMEDOUT) break;
    if (q->slot[s].done) {
        size_t n = q->slot[s].n < cap ? q->slot[s].n : cap;
        memcpy(out, q->slot[s].data, n);
        ret = (int) n;
    }
    q->slot[s].used = false;
    pthread_mutex_unlock(&q->lock);
    return ret;
}

/* Reader thread: an AR_REPLY payload arrived. */
static inline void ar_req_answer(ar_requests *q, const uint8_t *p, size_t n)
{
    if (n < 4) return;
    uint32_t id; memcpy(&id, p, 4);
    pthread_mutex_lock(&q->lock);
    for (int i = 0; i < AR_REQ_SLOTS; i++)
        if (q->slot[i].used && !q->slot[i].done && q->slot[i].id == id) {
            size_t len = n - 4 < AR_REQ_MAX ? n - 4 : AR_REQ_MAX;
            memcpy(q->slot[i].data, p + 4, len);
            q->slot[i].n = len; q->slot[i].done = true;
            pthread_cond_broadcast(&q->cond);
            break;
        }
    pthread_mutex_unlock(&q->lock);
}

/* Connection gone: fail every waiting request now, and any later one at once. */
static inline void ar_req_close(ar_requests *q)
{
    pthread_mutex_lock(&q->lock);
    q->closed = true;
    pthread_cond_broadcast(&q->cond);
    pthread_mutex_unlock(&q->lock);
}

#endif
