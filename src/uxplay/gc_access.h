/*
 * Glidecast: Apple TV style access control ("require a code for new devices").
 *
 * With raop->use_pin set, a device must pair with the on-screen code once (pair-pin-start,
 * pair-setup-pin); its long-term key is then remembered by the app (register_client), and later
 * connections are accepted at pair-verify only for remembered keys (check_register).
 *
 * UxPlay alone only enforces that at pair-verify, and only for clients that skipped transient
 * pair-setup; a client could also skip pairing entirely and go straight to SETUP / ANNOUNCE / play.
 * So: a successful, trusted pair-verify marks the client's address as verified for a while, and
 * every stream entry point checks it.
 *
 * Included from raop.c after raop_conn_t is defined. GPL-3, like the rest of UxPlay.
 */
#ifndef GC_ACCESS_H
#define GC_ACCESS_H

#include <time.h>
#include <pthread.h>
#include "utils.h"

#define GC_VERIFIED_MAX 16
#define GC_VERIFIED_SECONDS (6 * 3600)   /* re-verified on every new connection anyway */

static struct { char ip[64]; time_t at; char hk_id[64]; } gc_verified[GC_VERIFIED_MAX];
static pthread_mutex_t gc_verified_lock = PTHREAD_MUTEX_INITIALIZER;

static void
gc_conn_ip(raop_conn_t *conn, char *out, int len)
{
    out[0] = '\0';
    int n = utils_ipaddress_to_string(conn->remotelen, conn->remote, conn->zone_id, out, len);
    if (n <= 0 || n >= len) out[0] = '\0';
    char *pct = strchr(out, '%');               /* drop the zone: same device whichever interface index */
    if (pct) *pct = '\0';
}

/* after a trusted pair-verify */
static void
gc_mark_verified(raop_conn_t *conn)
{
    char ip[64];
    gc_conn_ip(conn, ip, sizeof ip);
    if (!ip[0]) return;
    time_t now = time(NULL);
    pthread_mutex_lock(&gc_verified_lock);
    int slot = 0;
    for (int i = 0; i < GC_VERIFIED_MAX; i++) {
        if (!strcmp(gc_verified[i].ip, ip)) { slot = i; break; }
        if (gc_verified[i].at < gc_verified[slot].at) slot = i;      /* oldest (or empty) */
    }
    snprintf(gc_verified[slot].ip, sizeof gc_verified[slot].ip, "%s", ip);
    gc_verified[slot].at = now;
    snprintf(gc_verified[slot].hk_id, sizeof gc_verified[slot].hk_id, "%s", conn->hk_client_id ? conn->hk_client_id : "");
    pthread_mutex_unlock(&gc_verified_lock);
}

/*
 * The code a device paired with, for its legacy pairing.
 *
 * iPhone video apps (YouTube, anything using AVPlayer's AirPlay) pair a second time with the older
 * pair-setup-pin, and skip pair-pin-start: they send the code the person typed for the first
 * (HomeKit) pairing, which was used up by then, so the proof never matched ("client proof not
 * validated", and an error on the phone). Keep each device's code (the front end stores it) and give
 * it back only to an address that has just passed a trusted pair-verify.
 */
void (*gc_code_store)(const char *hk_id, unsigned pin);
bool (*gc_code_lookup)(const char *hk_id, char pin[6]);

void
gc_code_save(const char *hk_id, unsigned pin)
{
    if (gc_code_store && hk_id && hk_id[0]) gc_code_store(hk_id, pin % 10000);
}

/* the code saved for the device that last verified from this connection's address, or false */
static bool
gc_code_for_conn(raop_conn_t *conn, char pin[6])
{
    char ip[64], id[64] = "";
    gc_conn_ip(conn, ip, sizeof ip);
    if (!ip[0] || !gc_code_lookup) return false;
    time_t now = time(NULL);
    pthread_mutex_lock(&gc_verified_lock);
    for (int i = 0; i < GC_VERIFIED_MAX; i++)
        if (!strcmp(gc_verified[i].ip, ip) && now - gc_verified[i].at < GC_VERIFIED_SECONDS)
            snprintf(id, sizeof id, "%s", gc_verified[i].hk_id);
    pthread_mutex_unlock(&gc_verified_lock);
    return id[0] && gc_code_lookup(id, pin);
}

/* The device whose audio is playing now: only it may send "now playing" info from a helper app
 * (a Mac helper app fills in song info that macOS leaves blank for Spotify, browsers, ...). */
static char gc_audio_ip[64];

static void
gc_audio_started(raop_conn_t *conn)
{
    char ip[64];
    gc_conn_ip(conn, ip, sizeof ip);
    pthread_mutex_lock(&gc_verified_lock);
    snprintf(gc_audio_ip, sizeof gc_audio_ip, "%s", ip);
    pthread_mutex_unlock(&gc_verified_lock);
}

static void
gc_audio_ended(raop_conn_t *conn)
{
    char ip[64];
    gc_conn_ip(conn, ip, sizeof ip);
    pthread_mutex_lock(&gc_verified_lock);
    if (!strcmp(gc_audio_ip, ip)) gc_audio_ip[0] = '\0';
    pthread_mutex_unlock(&gc_verified_lock);
}

bool
gc_access_is_audio_sender(const char *ip)
{
    pthread_mutex_lock(&gc_verified_lock);
    bool ok = ip && ip[0] && !strcmp(gc_audio_ip, ip);
    pthread_mutex_unlock(&gc_verified_lock);
    return ok;
}

/* forget everything (access mode changed, or the trusted list was cleared) */
void
gc_access_reset(void)
{
    pthread_mutex_lock(&gc_verified_lock);
    memset(gc_verified, 0, sizeof gc_verified);
    pthread_mutex_unlock(&gc_verified_lock);
}

/* did this address pass a trusted pair-verify recently? (no logging) */
static bool
gc_ip_verified(raop_conn_t *conn)
{
    char ip[64];
    gc_conn_ip(conn, ip, sizeof ip);
    if (!ip[0]) return false;
    time_t now = time(NULL);
    bool ok = false;
    pthread_mutex_lock(&gc_verified_lock);
    for (int i = 0; i < GC_VERIFIED_MAX; i++)
        if (!strcmp(gc_verified[i].ip, ip) && now - gc_verified[i].at < GC_VERIFIED_SECONDS) { ok = true; break; }
    pthread_mutex_unlock(&gc_verified_lock);
    return ok;
}

/* may this connection start a stream? */
static bool
gc_conn_allowed(raop_conn_t *conn)
{
    if (!conn->raop->use_pin) return true;
    char ip[64];
    gc_conn_ip(conn, ip, sizeof ip);
    if (!ip[0]) return false;
    time_t now = time(NULL);
    bool ok = false;
    pthread_mutex_lock(&gc_verified_lock);
    for (int i = 0; i < GC_VERIFIED_MAX; i++)
        if (!strcmp(gc_verified[i].ip, ip) && now - gc_verified[i].at < GC_VERIFIED_SECONDS) { ok = true; break; }
    pthread_mutex_unlock(&gc_verified_lock);
    if (!ok) logger_log(conn->raop->logger, LOGGER_INFO, "access: %s has not paired with this TV; refused", ip);
    return ok;
}

#endif
