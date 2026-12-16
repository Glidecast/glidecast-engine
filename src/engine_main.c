/*
 * Glidecast engine: the AirPlay protocol (UxPlay's lib) as a standalone program.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This program is free software: you can redistribute it and/or modify it under the terms of the
 * GNU General Public License as published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version. It is distributed WITHOUT ANY WARRANTY; see the
 * GNU General Public License for more details: <https://www.gnu.org/licenses/>.
 *
 * Usage: libglidecast_engine.so <socket path>
 *
 * It listens on the Unix socket, accepts one front end, waits for AR_CONFIG and runs the receiver.
 * Everything it receives from a phone or Mac (decrypted audio and video, Now Playing, video URLs,
 * pairing events) goes to the front end as messages (proto.h). It does no decoding or playback.
 * It exits when the front end sends AR_STOP or disconnects.
 */
#include <android/log.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/system_properties.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "proto.h"
#include "dnssd_android.h"
#include "uxplay/raop.h"
#include "uxplay/dnssd.h"
#include "uxplay/stream.h"
#include "uxplay/logger.h"
#include "uxplay/global.h"

#define TAG "AirFrameEngine"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

/* ------------------------------------------------------------------ socket */

static int             g_fd = -1;
static pthread_mutex_t g_wlock = PTHREAD_MUTEX_INITIALIZER;
static ar_requests     g_req = AR_REQUESTS_INIT;
static volatile bool   g_stopping;

static int send_raw(uint32_t type, const void *f, size_t fn, const void *d, size_t dn)
{
    pthread_mutex_lock(&g_wlock);
    int r = g_fd >= 0 ? ar_write_frame(g_fd, type, f, fn, d, dn) : -1;
    pthread_mutex_unlock(&g_wlock);
    return r;
}
static int send_fields(uint32_t type, const void *f, size_t n) { return send_raw(type, f, n, NULL, 0); }
static void send_buf(uint32_t type, ar_buf *b, const void *d, size_t dn)
{
    if (!b->err) send_raw(type, b->p, b->n, d, dn);
    arb_free(b);
}
static void send_empty(uint32_t type) { send_raw(type, NULL, 0, NULL, 0); }
static void send_str(uint32_t type, const char *s) { ar_buf b; arb_init(&b); arb_str(&b, s); send_buf(type, &b, NULL, 0); }
static void send_f32(uint32_t type, float v) { send_raw(type, &v, 4, NULL, 0); }

/* ------------------------------------------------------------------ mDNS: the front end advertises */

static int mdns_register(const char *type, const char *name, unsigned short port, const unsigned char *txt, int txt_len)
{
    ar_buf b; arb_init(&b);
    arb_str(&b, type); arb_str(&b, name); arb_u32(&b, port);
    send_buf(AR_MDNS_REGISTER, &b, txt, (size_t) (txt_len > 0 ? txt_len : 0));
    return 0;
}
static void mdns_unregister(const char *type) { send_str(AR_MDNS_UNREGISTER, type); }

/* ------------------------------------------------------------------ raop callbacks */

static raop_t  *g_raop;
static dnssd_t *g_dnssd;
static int      g_connections;
static bool     g_debug;
static bool     g_log_playinfo;   /* adb shell setprop debug.airframe.requests 1 (with the request log) */

static void cb_video_process(void *cls, raop_ntp_t *ntp, video_decode_struct *d)
{
    (void) cls; (void) ntp;
    if (!d->data || d->data_len <= 0) return;
    struct __attribute__((packed)) { int64_t at; uint8_t h265; } f = { (int64_t) d->ntp_time_local, d->is_h265 ? 1 : 0 };
    send_raw(AR_VIDEO_FRAME, &f, sizeof f, d->data, (size_t) d->data_len);
}

static int cb_video_set_codec_and_size(void *cls, video_codec_t codec, unsigned short ws, unsigned short hs,
                                       unsigned short x, unsigned short y, unsigned short w, unsigned short h)
{
    (void) cls; (void) ws; (void) hs; (void) x; (void) y;
    LOGI("video codec %s %dx%d", codec == VIDEO_CODEC_H265 ? "H.265" : "H.264", w, h);
    return 0;
}

static void cb_video_flush(void *cls) { (void) cls; send_empty(AR_VIDEO_FLUSH); }

static void cb_video_reset(void *cls, reset_type_t t)
{
    (void) cls;
    LOGI("video reset type %d", (int) t);
    if (t == RESET_TYPE_NOHOLD || t == RESET_TYPE_HLS_SHUTDOWN) {
        send_empty(AR_HLS_STOP);
        raop_destroy_airplay_video(g_raop, -1);
        if (t == RESET_TYPE_HLS_SHUTDOWN) raop_remove_hls_connections(g_raop);
    }
    if (t == RESET_TYPE_ON_VIDEO_PLAY) return;
    send_empty(AR_VIDEO_RESET);
}

static void cb_video_pause(void *cls)  { (void) cls; }
static void cb_video_resume(void *cls) { (void) cls; }

static void cb_audio_get_format(void *cls, unsigned char *ct, unsigned short *spf, bool *screen, bool *media, uint64_t *fmt)
{
    (void) cls; (void) fmt;
    LOGI("audio format ct=%d spf=%d usingScreen=%d isMedia=%d", *ct, *spf, *screen, *media);
    ar_buf b; arb_init(&b);
    arb_u8(&b, *ct); arb_u32(&b, *spf); arb_u8(&b, *screen); arb_u8(&b, *media);
    send_buf(AR_AUDIO_FORMAT, &b, NULL, 0);
}

static void cb_audio_process(void *cls, raop_ntp_t *ntp, audio_decode_struct *d)
{
    (void) cls; (void) ntp;
    if (!d->data || d->data_len <= 0) return;
    int64_t at = (int64_t) d->ntp_time_local;
    send_raw(AR_AUDIO_PACKET, &at, sizeof at, d->data, (size_t) d->data_len);
}

/* AirPlay video: the app that sent it, and its original HLS master playlist */
void (*gc_hls_master_hook)(const char *playlist);
void (*gc_media_selection_hook)(const char *xml);
void (*gc_play_app_hook)(const char *app);
static void on_play_app(const char *app) { LOGI("video from app: %s", app); send_str(AR_HLS_APP, app); }
static void on_hls_master(const char *pl) { if (pl) send_raw(AR_HLS_MASTER, NULL, 0, pl, strlen(pl)); }
static void on_media_selection(const char *xml) { if (xml) send_raw(AR_MEDIA_SELECTION, NULL, 0, xml, strlen(xml)); }

static void cb_audio_flush(void *cls) { (void) cls; LOGI("audio flush (pause/seek)"); send_empty(AR_AUDIO_FLUSH); }
static void cb_audio_set_volume(void *cls, float db) { (void) cls; send_f32(AR_VOLUME, db); }
static double cb_audio_set_client_volume(void *cls) { (void) cls; return 0.0; }

static void cb_conn_init(void *cls)
{
    (void) cls;
    g_connections++;
    LOGI("client connected (%d)", g_connections);
    int32_t n = g_connections; send_fields(AR_SESSIONS, &n, 4);
}

static void cb_conn_destroy(void *cls)
{
    (void) cls;
    if (g_connections > 0) g_connections--;
    LOGI("client disconnected (%d)", g_connections);
    int32_t n = g_connections; send_fields(AR_SESSIONS, &n, 4);
}

static void cb_conn_reset(void *cls, int reason) { (void) cls; LOGW("connection reset (%d)", reason); }
static void cb_conn_feedback(void *cls) { (void) cls; }
static void cb_mirror_running(void *cls, bool running) { (void) cls; uint8_t v = running; send_fields(AR_MIRROR, &v, 1); }

static void cb_report_client_request(void *cls, char *id, char *model, char *name, bool *admit)
{
    (void) cls;
    LOGI("request from %s (%s) id=%s", name ? name : "?", model ? model : "?", id ? id : "-");
    *admit = true;
    /* Glidecast: "name<US>model" (US = 0x1F), so the app can tell an iPhone, iPad or Mac apart */
    char who[256];
    snprintf(who, sizeof who, "%s\x1f%s", name ? name : "", model ? model : "");
    send_str(AR_CLIENT, who);
}

static void cb_audio_set_metadata(void *cls, const void *b, int n)
{ (void) cls; LOGI("metadata %d bytes", n); if (b && n > 0 && n < (1 << 20)) send_raw(AR_METADATA, NULL, 0, b, (size_t) n); }
static void cb_audio_set_coverart(void *cls, const void *b, int n)
{ (void) cls; LOGI("cover art %d bytes", n); if (b && n > 0 && n < (8 << 20)) send_raw(AR_COVER_ART, NULL, 0, b, (size_t) n); }
static void cb_audio_stop_coverart(void *cls) { (void) cls; LOGI("cover art stop"); send_empty(AR_COVER_ART); }

static void cb_audio_remote_control_id(void *cls, const char *dacp_id, const char *ar)
{
    (void) cls;
    if (!dacp_id || !ar) return;
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static char last[96];
    char key[96];
    snprintf(key, sizeof key, "%s/%s", dacp_id, ar);
    pthread_mutex_lock(&lock);
    bool same = !strcmp(key, last);                  /* sent on every request; forward changes only */
    if (!same) snprintf(last, sizeof last, "%s", key);
    pthread_mutex_unlock(&lock);
    if (same) return;
    LOGI("remote control: DACP-ID %s", dacp_id);
    ar_buf b; arb_init(&b); arb_str(&b, dacp_id); arb_str(&b, ar);
    send_buf(AR_REMOTE, &b, NULL, 0);
}

static void cb_audio_set_progress(void *cls, uint32_t *s, uint32_t *c, uint32_t *e)
{
    (void) cls;
    /* RTP timestamps at 44.1 kHz; unsigned subtraction handles wrap-around */
    float v[2] = { (float) (uint32_t) (*c - *s) / 44100.0f, (float) (uint32_t) (*e - *s) / 44100.0f };
    LOGI("progress %.1f / %.1f s", v[0], v[1]);
    send_fields(AR_PROGRESS, v, sizeof v);
}

static void cb_display_pin(void *cls, char *pin) { (void) cls; LOGI("showing pairing code"); send_str(AR_PIN, pin ? pin : ""); }

/* Trusted devices live in the front end; the engine asks it. */
static void cb_register_client(void *cls, const char *id, const char *pk, const char *name)
{
    (void) cls;
    if (!pk) return;
    LOGI("access: trusting %s (%s)", name && *name ? name : "new device", id ? id : "-");
    ar_buf b; arb_init(&b);
    arb_str(&b, id ? id : ""); arb_str(&b, pk); arb_str(&b, name ? name : "");
    send_buf(AR_TRUST, &b, NULL, 0);
}

static bool cb_check_register(void *cls, const char *pk)
{
    (void) cls;
    if (!pk) return false;
    uint8_t ok = 0;
    if (ar_request(&g_req, send_fields, AR_IS_TRUSTED, pk, &ok, 1, 3000) != 1) ok = 0;
    LOGI("access: device %s", ok ? "trusted" : "not trusted");
    return ok != 0;
}

/* AirPlay 2 pair-verify: the stored key of a trusted device, by its pairing id (malloc'd or NULL) */
extern char *(*gc_hk_key_for)(const char *device_id);
static char *hk_key_for(const char *device_id)
{
    if (!device_id) return NULL;
    char key[AR_REQ_MAX + 1];
    int n = ar_request(&g_req, send_fields, AR_KEY_FOR, device_id, key, AR_REQ_MAX, 3000);
    if (n <= 0) return NULL;
    key[n] = 0;
    return strdup(key);
}

/* The code each device paired with, for its later legacy pairing (gc_access.h) */
extern void (*gc_code_store)(const char *hk_id, unsigned pin);
extern bool (*gc_code_lookup)(const char *hk_id, char pin[6]);
static void code_store(const char *hk_id, unsigned pin)
{
    ar_buf b; arb_init(&b); arb_str(&b, hk_id); arb_u32(&b, pin);
    send_buf(AR_CODE_SAVE, &b, NULL, 0);
}
static bool code_lookup(const char *hk_id, char pin[6])
{
    char c[8];
    int n = ar_request(&g_req, send_fields, AR_CODE_FOR, hk_id, c, sizeof c - 1, 3000);
    if (n != 4) return false;
    memcpy(pin, c, 4); pin[4] = 0;
    return true;
}

static const char *cb_passwd(void *cls, int *len) { (void) cls; *len = 0; return NULL; }
/* Every device's first request carries these (Macs and iPhones probe receivers in the background),
 * so they don't say who is playing. The remote follows the audio stream's sender instead. */
static void cb_export_dacp(void *cls, const char *ar, const char *dacp_id) { (void) cls; (void) ar; (void) dacp_id; }
static void cb_get_custom_profile(void *cls, const char **p) { (void) cls; *p = NULL; }

/* AirPlay video (the AirPlay button inside apps): the phone hands over a URL and the front end plays
 * it, reporting progress with AR_PLAYBACK; the phone polls it here. */
static pthread_mutex_t p_lock = PTHREAD_MUTEX_INITIALIZER;
static double p_duration = 0, p_position = 0;
static float  p_rate = 0;
static bool   p_ended = false, p_buffering = false, p_end_told = false;

static void cb_on_video_play(void *cls, const char *loc, const float pos)
{
    (void) cls;
    LOGI("video play %s @%.1f", loc, pos);
    pthread_mutex_lock(&p_lock);
    p_ended = false; p_end_told = false; p_duration = 0; p_position = pos; p_rate = 1; p_buffering = true;
    pthread_mutex_unlock(&p_lock);
    ar_buf b; arb_init(&b); arb_str(&b, loc); arb_f32(&b, pos);
    send_buf(AR_HLS_PLAY, &b, NULL, 0);
}
static void cb_on_video_scrub(void *cls, const float pos) { (void) cls; LOGI("video scrub %.1f", pos); send_f32(AR_HLS_SCRUB, pos); }
static void cb_on_video_rate(void *cls, const float rate) { (void) cls; LOGI("video rate %.1f", rate); send_f32(AR_HLS_RATE, rate); }
static void cb_on_video_stop(void *cls) { (void) cls; LOGI("video stop"); send_empty(AR_HLS_STOP); }
static void cb_on_video_acquire_playback_info(void *cls, playback_info_t *p)
{
    (void) cls;
    pthread_mutex_lock(&p_lock);
    p->duration = p_duration;
    p->position = p_position;
    p->seek_start = 0;
    p->seek_duration = p_duration;
    p->rate = p_rate;
    p->ready_to_play = true;
    p->playback_buffer_empty = p_buffering;
    p->playback_buffer_full = !p_buffering;
    p->playback_likely_to_keep_up = true;
    /* finished: at the end and stopped, as an Apple TV reports it. (UxPlay's -1/-1 reads as "the
     * receiver gave up": the YouTube app then ends AirPlay instead of playing its next video.) */
    if (p_ended) { if (p_duration > 0) p->position = p_duration; p->rate = 0; p->playback_buffer_empty = false; p->playback_buffer_full = true;
                   if (!p_end_told) { p->ended = true; p_end_told = true; } }
    {   /* debug: what the phone is told, when it changes */
        static double l_pos = -9; static float l_rate = -1; static bool l_buf = false;
        if ((g_debug || g_log_playinfo) && (p_rate != l_rate || p_buffering != l_buf || p_position < l_pos - 1 || p_position > l_pos + 5)) {
            LOGI("playback-info: pos %.1f / %.1f rate %.0f buffering %d ended %d", p_position, p_duration, p_rate, p_buffering, p_ended);
            l_pos = p_position; l_rate = p_rate; l_buf = p_buffering;
        }
    }
    pthread_mutex_unlock(&p_lock);
}
static float cb_on_video_playlist_remove(void *cls)
{
    (void) cls;
    send_f32(AR_HLS_RATE, 0);
    pthread_mutex_lock(&p_lock); float pos = (float) p_position; pthread_mutex_unlock(&p_lock);
    return pos;
}

static void cb_log(void *cls, int level, const char *msg)
{
    (void) cls;
    int prio = level <= LOGGER_ERR ? ANDROID_LOG_ERROR : level <= LOGGER_WARNING ? ANDROID_LOG_WARN :
               level <= LOGGER_INFO ? ANDROID_LOG_INFO : ANDROID_LOG_DEBUG;
    __android_log_write(prio, "UxPlay", msg);
}

/* AirPlay source version we report (TXT srcvers, /info sourceVersion, Server header).
 * Test override: adb shell setprop debug.airframe.srcvers 366.0 */
char gc_srcvers[32] = GLOBAL_VERSION;

/* Same feature bits UxPlay advertises by default (uxplay.cpp start_dnssd). */
static void set_features(dnssd_t *d, bool h265)
{
    static const signed char bits[32] = {
        0,1,1,0, 0,1,1,1, 0,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,0, 0,1,0,0, 1,0,1,0 };
    for (int i = 0; i < 32; i++) dnssd_set_airplay_features(d, i, bits[i]);
    /* bit 27 ("supports legacy pairing") stays ON, as on Apple TV: with it off, macOS Music asks for a
     * PIN, then falls back to AirPlay 1 (ANNOUNCE, unsupported) and fails with error -15000 */
    dnssd_set_airplay_features(d, 27, 1);
    /* H.265 for 4K only: TV chips decode H.264 4K at 30 fps at best (H.265 at 60), while at 1080p
     * H.264 is lighter, and is what software decoders handle well */
    dnssd_set_airplay_features(d, 42, h265 ? 1 : 0);
    dnssd_set_airplay_features(d, 0, 1);    /* video URLs (HLS + direct) */
    dnssd_set_airplay_features(d, 4, 1);
    /* AirPlay 2 ("HomeKit") pairing: senders then pair with TLV8 and encrypt the control
     * connection, which they need before they send Now Playing data. Legacy pairing (bit 27)
     * stays for senders that only speak that. */
    dnssd_set_airplay_features(d, 38, 1);   /* CoreUtils pairing and encryption */
    dnssd_set_airplay_features(d, 46, 1);   /* HomeKit pairing and access control */
    dnssd_set_airplay_features(d, 48, 1);   /* transient pairing (when no code is required) */

    /* test overrides: adb shell setprop debug.airframe.featon 40,41 ; debug.airframe.featoff 27 */
    char v[PROP_VALUE_MAX] = {0};
    if (__system_property_get("debug.airframe.featon", v) > 0)
        for (char *p = v; *p; ) { int b = (int) strtol(p, &p, 10); if (b >= 0 && b < 64) dnssd_set_airplay_features(d, b, 1); while (*p == ',' || *p == ' ') p++; if (!(*p >= '0' && *p <= '9')) break; }
    if (__system_property_get("debug.airframe.featoff", v) > 0)
        for (char *p = v; *p; ) { int b = (int) strtol(p, &p, 10); if (b >= 0 && b < 64) dnssd_set_airplay_features(d, b, 0); while (*p == ',' || *p == ' ') p++; if (!(*p >= '0' && *p <= '9')) break; }
    if (__system_property_get("debug.airframe.srcvers", v) > 0) snprintf(gc_srcvers, sizeof gc_srcvers, "%s", v);
}

/* ------------------------------------------------------------------ start / stop */

static int start_receiver(const char *name, const char *keyfile, const unsigned char hw[6], bool require_code,
                          int width, int height, int fps)
{
    char device_id[18];
    snprintf(device_id, sizeof(device_id), "%02X:%02X:%02X:%02X:%02X:%02X", hw[0], hw[1], hw[2], hw[3], hw[4], hw[5]);
    gc_dnssd_register = mdns_register;
    gc_dnssd_unregister = mdns_unregister;
    gc_hk_key_for = hk_key_for;
    gc_code_store = code_store;
    gc_code_lookup = code_lookup;

    int err = 0;
    ntp_global_init();
    /* pin_pw 1: advertise "code required" (pw=true, sf=0x8c), as an Apple TV set to require it */
    g_dnssd = dnssd_init(name, (int) strlen(name), (const char *) hw, 6, require_code ? 1 : 0, &err);
    if (!g_dnssd || err) { LOGE("dnssd_init failed %d", err); return -1; }
    set_features(g_dnssd, height > 1080);
    LOGI("advertising %dx%d at %d fps, %s", width, height, fps, height > 1080 ? "H.265 and H.264" : "H.264");

    raop_callbacks_t cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.audio_process = cb_audio_process;           cbs.video_process = cb_video_process;
    cbs.video_pause = cb_video_pause;               cbs.video_resume = cb_video_resume;
    cbs.conn_feedback = cb_conn_feedback;           cbs.conn_reset = cb_conn_reset;
    cbs.video_reset = cb_video_reset;               cbs.video_set_codec_and_size = cb_video_set_codec_and_size;
    cbs.conn_init = cb_conn_init;                   cbs.conn_destroy = cb_conn_destroy;
    cbs.audio_flush = cb_audio_flush;               cbs.video_flush = cb_video_flush;
    cbs.audio_set_client_volume = cb_audio_set_client_volume;
    cbs.audio_set_volume = cb_audio_set_volume;     cbs.audio_set_metadata = cb_audio_set_metadata;
    cbs.audio_set_coverart = cb_audio_set_coverart; cbs.audio_stop_coverart_rendering = cb_audio_stop_coverart;
    cbs.audio_remote_control_id = cb_audio_remote_control_id;
    cbs.audio_set_progress = cb_audio_set_progress; cbs.audio_get_format = cb_audio_get_format;
    cbs.mirror_video_running = cb_mirror_running;   cbs.report_client_request = cb_report_client_request;
    cbs.display_pin = cb_display_pin;               cbs.register_client = cb_register_client;
    cbs.check_register = cb_check_register;         cbs.passwd = cb_passwd;
    cbs.export_dacp = cb_export_dacp;               cbs.get_custom_profile = cb_get_custom_profile;
    cbs.on_video_play = cb_on_video_play;           cbs.on_video_scrub = cb_on_video_scrub;
    cbs.on_video_rate = cb_on_video_rate;           cbs.on_video_stop = cb_on_video_stop;
    cbs.on_video_acquire_playback_info = cb_on_video_acquire_playback_info;
    cbs.on_video_playlist_remove = cb_on_video_playlist_remove;

    g_raop = raop_init(&cbs);
    if (!g_raop) { LOGE("raop_init failed"); return -1; }
    raop_set_log_callback(g_raop, cb_log, NULL);
    raop_set_log_level(g_raop, g_debug ? LOGGER_DEBUG : LOGGER_INFO);
    if (raop_init2(g_raop, 1, device_id, keyfile)) { LOGE("raop_init2 failed"); raop_destroy(g_raop); g_raop = NULL; return -1; }
    raop_set_plist(g_raop, "width", width);
    raop_set_plist(g_raop, "height", height);
    raop_set_plist(g_raop, "refreshRate", fps);
    raop_set_plist(g_raop, "maxFPS", fps);
    raop_set_plist(g_raop, "hls", 1);
    if (require_code) raop_set_plist(g_raop, "pin", 0);   /* 0: a fresh random code for each pairing */
    gc_hls_master_hook = on_hls_master;
    gc_media_selection_hook = on_media_selection;
    gc_play_app_hook = on_play_app;
    raop_set_lang(g_raop, NULL, NULL, "en-US");

    unsigned short tcp[2] = {0, 0}, udp[3] = {0, 0, 0};
    raop_set_tcp_ports(g_raop, tcp);
    raop_set_udp_ports(g_raop, udp);
    unsigned short p = raop_get_port(g_raop);
    if (raop_start_httpd(g_raop, &p) < 0) { LOGE("httpd start failed"); return -1; }
    raop_set_port(g_raop, p);
    raop_set_dnssd(g_raop, g_dnssd);          /* also publishes the server's public key into the TXT records */

    if (dnssd_register_raop(g_dnssd, p) || dnssd_register_airplay(g_dnssd, p)) LOGE("service registration failed");
    LOGI("AirPlay receiver \"%s\" (%s) listening on port %d", name, device_id, p);
    return p;
}

static void stop_receiver(void)
{
    g_stopping = true;
    ar_req_close(&g_req);
    if (g_raop) { raop_stop_httpd(g_raop); raop_destroy(g_raop); g_raop = NULL; }
    if (g_dnssd) { dnssd_unregister_raop(g_dnssd); dnssd_unregister_airplay(g_dnssd); dnssd_destroy(g_dnssd); g_dnssd = NULL; }
}

void gc_access_reset(void);
bool gc_access_is_audio_sender(const char *ip);

static void handle(uint32_t type, const uint8_t *p, size_t n)
{
    ar_rd r; ard_init(&r, p, n);
    switch (type) {
    case AR_CONFIG: {
        if (g_raop) return;
        char name[256], keyfile[1024];
        unsigned char hw[6];
        ard_str(&r, name, sizeof name);
        ard_str(&r, keyfile, sizeof keyfile);
        ard_get(&r, hw, 6);
        bool require_code = ard_u8(&r);
        int w = ard_i32(&r), h = ard_i32(&r), fps = ard_i32(&r);
        g_debug = ard_u8(&r);
        { char v[PROP_VALUE_MAX] = {0}; __system_property_get("debug.airframe.requests", v); g_log_playinfo = v[0] == '1'; }
        if (r.err) { LOGE("bad CONFIG"); int32_t port = -1; send_fields(AR_READY, &port, 4); return; }
        int32_t port = start_receiver(name, keyfile, hw, require_code, w, h, fps);
        send_fields(AR_READY, &port, 4);
        break;
    }
    case AR_PLAYBACK: {
        double dur = ard_f64(&r), pos = ard_f64(&r);
        float rate = ard_f32(&r);
        bool buf = ard_u8(&r), ended = ard_u8(&r);
        if (r.err) return;
        pthread_mutex_lock(&p_lock);
        p_duration = dur; p_position = pos; p_rate = rate; p_buffering = buf; p_ended = ended;
        pthread_mutex_unlock(&p_lock);
        break;
    }
    case AR_ACCESS_RESET: gc_access_reset(); break;
    case AR_IS_AUDIO_SENDER: {
        uint32_t id = ard_u32(&r);
        char ip[64]; ard_str(&r, ip, sizeof ip);
        struct __attribute__((packed)) { uint32_t id; uint8_t v; } rep = { id, !r.err && gc_access_is_audio_sender(ip) };
        send_fields(AR_REPLY, &rep, sizeof rep);
        break;
    }
    case AR_REPLY: ar_req_answer(&g_req, p, n); break;
    default: LOGW("unknown message %u", type); break;
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s <socket path>\n", argv[0]); return 2; }
    signal(SIGPIPE, SIG_IGN);

    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    if (strlen(argv[1]) >= sizeof addr.sun_path) { LOGE("socket path too long"); return 2; }
    strcpy(addr.sun_path, argv[1]);
    int ls = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    unlink(argv[1]);
    if (ls < 0 || bind(ls, (struct sockaddr *) &addr, sizeof addr) < 0 || listen(ls, 1) < 0) {
        LOGE("socket %s: %s", argv[1], strerror(errno)); return 1;
    }
    /* the front end connects right after starting us; give up if it never does */
    struct pollfd pf = { ls, POLLIN, 0 };
    if (poll(&pf, 1, 15000) <= 0) { LOGE("no front end connected"); unlink(argv[1]); return 1; }
    g_fd = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
    close(ls);
    unlink(argv[1]);
    if (g_fd < 0) { LOGE("accept: %s", strerror(errno)); return 1; }

    struct { uint32_t v; int32_t pid; } hello = { AR_PROTO_VERSION, (int32_t) getpid() };
    send_fields(AR_HELLO, &hello, sizeof hello);
    LOGI("engine %s (protocol %d) started, pid %d", GLOBAL_VERSION, AR_PROTO_VERSION, (int) getpid());

    uint8_t *buf = NULL;
    size_t cap = 0;
    for (;;) {
        uint32_t hdr[2];
        if (ar_read_full(g_fd, hdr, sizeof hdr) < 0) { LOGI("front end disconnected"); break; }
        if (hdr[1] > AR_MAX_FRAME) { LOGE("frame too large (%u)", hdr[1]); break; }
        if (hdr[1] > cap) {
            uint8_t *nb = realloc(buf, hdr[1]);
            if (!nb) break;
            buf = nb; cap = hdr[1];
        }
        if (hdr[1] && ar_read_full(g_fd, buf, hdr[1]) < 0) break;
        if (hdr[0] == AR_STOP) { LOGI("stop requested"); break; }
        handle(hdr[0], buf, hdr[1]);
    }
    stop_receiver();
    pthread_mutex_lock(&g_wlock);
    close(g_fd); g_fd = -1;
    pthread_mutex_unlock(&g_wlock);
    free(buf);
    LOGI("engine stopped");
    _exit(0);
}
