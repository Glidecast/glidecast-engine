#include <stdint.h>
/*
 * Android DNS-SD backend for UxPlay's lib (GPL-3.0, like the rest of lib/).
 * Builds the same _raop/_airplay TXT records as lib/mdnsd/dnssd_mdnsd.c, but instead of
 * running its own mDNS responder it hands each service to the front end (AR_MDNS_REGISTER), which
 * registers it with the system responder (on Android it already owns UDP 5353).
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "uxplay/compat.h"
#include "uxplay/dnssd.h"
#include "uxplay/dnssdint.h"
#include "uxplay/utils.h"
#include "dnssd_android.h"

#define TXT_MAX 1024

typedef struct { unsigned char bytes[TXT_MAX]; int length; } txt_t;

typedef struct dnssd_private_s {
    txt_t raop_record;
    txt_t airplay_record;
    char raop_name[256];      /* instance name only, e.g. "AABBCCDDEEFF@Living Room TV" */
    char airplay_name[256];   /* e.g. "Living Room TV" */
    int raop_registered;
    int airplay_registered;
} dnssd_private_t;

gc_dnssd_register_fn   gc_dnssd_register = NULL;
gc_dnssd_unregister_fn gc_dnssd_unregister = NULL;

static int txt_add(txt_t *txt, const char *key, const char *value)
{
    char item[256];
    int length = snprintf(item, sizeof(item), "%s=%s", key, value ? value : "");
    if (length < 0 || length > 255 || txt->length + length + 1 > TXT_MAX) return -1;
    txt->bytes[txt->length++] = (unsigned char) length;
    memcpy(txt->bytes + txt->length, item, (size_t) length);
    txt->length += length;
    return 0;
}

static int build_raop_txt(dnssd_t *pub)
{
    dnssd_private_t *d = (dnssd_private_t *) pub->dnssd_private;
    char features[22] = {0};
    const char *pw = "false", *sf = RAOP_SF;
    switch (pub->pin_pw) {
    case 1: pw = "true"; sf = "0x8c"; break;
    case 2: case 3: pw = "true"; sf = "0x84"; break;
    default: break;
    }
    snprintf(features, sizeof(features), "0x%X,0x%X", pub->features1, pub->features2);
    d->raop_record.length = 0;
    return txt_add(&d->raop_record, "ch", RAOP_CH) || txt_add(&d->raop_record, "cn", RAOP_CN) ||
           txt_add(&d->raop_record, "da", RAOP_DA) || txt_add(&d->raop_record, "et", RAOP_ET) ||
           txt_add(&d->raop_record, "vv", RAOP_VV) || txt_add(&d->raop_record, "ft", features) ||
           txt_add(&d->raop_record, "am", GLOBAL_MODEL) || txt_add(&d->raop_record, "md", RAOP_MD) ||
           txt_add(&d->raop_record, "rhd", RAOP_RHD) || txt_add(&d->raop_record, "pw", pw) ||
           txt_add(&d->raop_record, "sr", RAOP_SR) || txt_add(&d->raop_record, "ss", RAOP_SS) ||
           txt_add(&d->raop_record, "sv", RAOP_SV) || txt_add(&d->raop_record, "tp", RAOP_TP) ||
           txt_add(&d->raop_record, "txtvers", RAOP_TXTVERS) || txt_add(&d->raop_record, "sf", sf) ||
           txt_add(&d->raop_record, "vs", RAOP_VS) || txt_add(&d->raop_record, "vn", RAOP_VN) ||
           txt_add(&d->raop_record, "pk", pub->pk);
}

extern char gc_pi[40];   /* raop.c */
extern char gc_srcvers[32];   /* engine_main.c */

/* Glidecast: "fex" = every feature bit as little-endian bytes, base64 without padding (what current
 * Apple receivers advertise; "features" only holds bits 0-63). Bit 83 (SupportsSetMRInfoCommand)
 * makes macOS forward its Now Playing info to us, which it otherwise leaves out for system audio
 * (Spotify, browsers) because that route belongs to Control Center. */
/* 2026-12-12: bit 83 made macOS send setMRInfo (its device info) and updateMRSupportedCommands,
 * but no song info: for system audio macOS reads Now Playing from the app that created the route
 * (Control Center), whatever the receiver supports. Left off. */
#define GC_FEX_BITS_HIGH 0u
void gc_fex_string(uint64_t lo, char *out, size_t len);
static void gc_fex(const dnssd_t *pub, char *out, size_t len)
{
    gc_fex_string(((uint64_t) pub->features2 << 32) | pub->features1, out, len);
}

/* also used for /info's "featuresEx" (raop_handlers.h) */
void gc_fex_string(uint64_t lo, char *out, size_t len)
{
    uint8_t b[12] = {0};
    for (int i = 0; i < 8; i++) b[i] = (uint8_t) (lo >> (8 * i));
    uint32_t hi = GC_FEX_BITS_HIGH;
    for (int i = 0; i < 4; i++) b[8 + i] = (uint8_t) (hi >> (8 * i));
    int n = 12;
    while (n > 8 && b[n - 1] == 0) n--;
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (int i = 0; i < n && o + 4 < len; i += 3) {
        uint32_t v = (uint32_t) b[i] << 16 | (i + 1 < n ? (uint32_t) b[i + 1] << 8 : 0) | (i + 2 < n ? b[i + 2] : 0);
        out[o++] = tbl[v >> 18 & 63];
        out[o++] = tbl[v >> 12 & 63];
        if (i + 1 < n) out[o++] = tbl[v >> 6 & 63];
        if (i + 2 < n) out[o++] = tbl[v & 63];
    }
    out[o] = '\0';
}

static int build_airplay_txt(dnssd_t *pub)
{
    dnssd_private_t *d = (dnssd_private_t *) pub->dnssd_private;
    char device_id[3 * MAX_HWADDR_LEN];
    char features[22] = {0};
    if (utils_hwaddr_airplay(device_id, sizeof(device_id), pub->hw_addr, pub->hw_addr_len) < 0) return -1;
    snprintf(features, sizeof(features), "0x%X,0x%X", pub->features1, pub->features2);
    char fex[24];
    gc_fex(pub, fex, sizeof fex);
    d->airplay_record.length = 0;
    return txt_add(&d->airplay_record, "deviceid", device_id) ||
           txt_add(&d->airplay_record, "features", features) ||
           txt_add(&d->airplay_record, "fex", fex) ||
           /* Glidecast: a code-protected TV advertises like Apple TV's "first time only": no password,
            * status flag 0x200 (one-time pairing required). AirPlay 2 senders then make a lasting
            * pairing with the code; with pw=true they treat the code as a per-session password. */
           txt_add(&d->airplay_record, "pw", "false") ||
           txt_add(&d->airplay_record, "flags", pub->pin_pw ? "0x204" : "0x4") ||
           txt_add(&d->airplay_record, "model", GLOBAL_MODEL) ||
           txt_add(&d->airplay_record, "pk", pub->pk) ||
           txt_add(&d->airplay_record, "pi", gc_pi) ||
           txt_add(&d->airplay_record, "srcvers", gc_srcvers) ||
           txt_add(&d->airplay_record, "vv", AIRPLAY_VV);
}

void *dnssd_private_init(dnssd_t *pub, int *error)
{
    if (error) *error = DNSSD_ERROR_NOERROR;
    dnssd_private_t *d = (dnssd_private_t *) calloc(1, sizeof(dnssd_private_t));
    if (!d) { if (error) *error = DNSSD_ERROR_OUTOFMEM; return NULL; }
    char hwaddr[2 * MAX_HWADDR_LEN + 1];
    if (utils_hwaddr_raop(hwaddr, sizeof(hwaddr), pub->hw_addr, pub->hw_addr_len) < 0) {
        free(d); if (error) *error = DNSSD_ERROR_HWADDRLEN; return NULL;
    }
    snprintf(d->raop_name, sizeof(d->raop_name), "%s@%s", hwaddr, pub->name);
    snprintf(d->airplay_name, sizeof(d->airplay_name), "%s", pub->name);
    return d;
}

void dnssd_private_unregister(void *priv)
{
    dnssd_private_t *d = (dnssd_private_t *) priv;
    if (!d) return;
    if (d->airplay_registered && gc_dnssd_unregister) gc_dnssd_unregister("_airplay._tcp");
    if (d->raop_registered && gc_dnssd_unregister) gc_dnssd_unregister("_raop._tcp");
    d->airplay_registered = d->raop_registered = 0;
}

void dnssd_private_destroy(void *priv)
{
    if (!priv) return;
    dnssd_private_unregister(priv);
    free(priv);
}

int dnssd_register_raop(dnssd_t *pub, unsigned short port)
{
    dnssd_private_t *d = (dnssd_private_t *) pub->dnssd_private;
    if (build_raop_txt(pub)) return -1;
    if (!gc_dnssd_register) return -1;
    if (gc_dnssd_register("_raop._tcp", d->raop_name, port, d->raop_record.bytes, d->raop_record.length)) return -1;
    d->raop_registered = 1;
    return 0;
}

int dnssd_register_airplay(dnssd_t *pub, unsigned short port)
{
    dnssd_private_t *d = (dnssd_private_t *) pub->dnssd_private;
    if (build_airplay_txt(pub)) return -1;
    if (!gc_dnssd_register) return -1;
    if (gc_dnssd_register("_airplay._tcp", d->airplay_name, port, d->airplay_record.bytes, d->airplay_record.length)) return -1;
    d->airplay_registered = 1;
    return 0;
}

const char *dnssd_get_raop_txt(dnssd_t *pub, int *length)
{
    dnssd_private_t *d = (dnssd_private_t *) pub->dnssd_private;
    *length = d->raop_record.length;
    return (const char *) d->raop_record.bytes;
}

const char *dnssd_get_airplay_txt(dnssd_t *pub, int *length)
{
    dnssd_private_t *d = (dnssd_private_t *) pub->dnssd_private;
    *length = d->airplay_record.length;
    return (const char *) d->airplay_record.bytes;
}

void dnssd_unregister_raop(dnssd_t *pub)
{
    dnssd_private_t *d = (dnssd_private_t *) pub->dnssd_private;
    if (d->raop_registered && gc_dnssd_unregister) gc_dnssd_unregister("_raop._tcp");
    d->raop_registered = 0;
}

void dnssd_unregister_airplay(dnssd_t *pub)
{
    dnssd_private_t *d = (dnssd_private_t *) pub->dnssd_private;
    if (d->airplay_registered && gc_dnssd_unregister) gc_dnssd_unregister("_airplay._tcp");
    d->airplay_registered = 0;
}

/* NsdManager has no socket for the caller to service. */
int dnssd_get_service_fd(dnssd_t *pub, int service) { (void) pub; (void) service; return -1; }
int dnssd_process_service(dnssd_t *pub, int service) { (void) pub; (void) service; return 0; }

void dnssd_error_text(int *err, const char *appname)
{
    (void) appname;
    fprintf(stderr, "dnssd (Android NsdManager) registration failed: %d\n", err ? *err : 0);
}
