/*
 * Glidecast: AirPlay 1 style audio sessions (RTSP ANNOUNCE + SETUP with a Transport header).
 *
 * macOS Music sends its own AirPlay audio this way, to receivers that also speak AirPlay 2:
 *   OPTIONS, POST /fp-setup (FairPlay, handled by UxPlay), ANNOUNCE (SDP: AppleLossless 352/16/2/44100,
 *   a=fpaeskey = FairPlay-wrapped AES key, a=aesiv), SETUP (Transport: ...;control_port=;timing_port=),
 *   RECORD, SET_PARAMETER (volume, DMAP metadata, artwork, progress), FLUSH, TEARDOWN.
 * Everything after SETUP is the same RTP/NTP audio path AirPlay 2 realtime audio uses, so this only
 * has to unwrap the key and start the existing raop_ntp/raop_rtp objects.
 *
 * Included from raop.c after raop_handlers.h (needs raop_conn_t). GPL-3, like the rest of UxPlay.
 */
#ifndef GC_RAOP1_H
#define GC_RAOP1_H

static void
gc_handler_announce(raop_conn_t *conn, http_request_t *request, http_response_t *response,
                       char **response_data, int *response_datalen)
{
    raop_t *raop = conn->raop;
    if (!gc_conn_allowed(conn)) { http_response_init(response, "RTSP/1.0", 403, "Forbidden"); return; }
    int len = 0;
    const char *data = http_request_get_data(request, &len);
    if (!data || len <= 0) { http_response_init(response, "RTSP/1.0", 400, "Bad Request"); return; }

    if (conn->sdp) { sdp_destroy(conn->sdp); conn->sdp = NULL; }
    conn->sdp = sdp_init(data, len);
    if (!conn->sdp) { http_response_init(response, "RTSP/1.0", 400, "Bad Request"); return; }

    const char *rtpmap = sdp_get_rtpmap(conn->sdp);
    if (!rtpmap || !strstr(rtpmap, "AppleLossless")) {
        logger_log(raop->logger, LOGGER_ERR, "ANNOUNCE: unsupported codec \"%s\" (only Apple Lossless)", rtpmap ? rtpmap : "?");
        http_response_init(response, "RTSP/1.0", 415, "Unsupported Media Type");
        return;
    }

    unsigned char fpaeskey[EKEY_SIZE + 16] = { 0 };
    unsigned char aesiv[AES_IV_SIZE + 16] = { 0 };
    int klen = sdp_get_fpaeskey(conn->sdp, fpaeskey, sizeof fpaeskey);
    int ivlen = sdp_get_aesiv(conn->sdp, aesiv, sizeof aesiv);
    if (klen != EKEY_SIZE || ivlen != AES_IV_SIZE) {
        /* a=rsaaeskey (old iTunes, RSA with the AirPort Express key) is not supported */
        logger_log(raop->logger, LOGGER_ERR, "ANNOUNCE: need a=fpaeskey (72) and a=aesiv (16), got %d and %d", klen, ivlen);
        http_response_init(response, "RTSP/1.0", 400, "Bad Request");
        return;
    }
    if (fairplay_decrypt(conn->fairplay, fpaeskey, conn->v1_aeskey) < 0) {
        logger_log(raop->logger, LOGGER_ERR, "ANNOUNCE: FairPlay key unwrap failed");
        http_response_init(response, "RTSP/1.0", 400, "Bad Request");
        return;
    }
    memcpy(conn->v1_aesiv, aesiv, AES_IV_SIZE);
    conn->v1_ready = true;
    /* the key is used as sent (no pairing secret mixed in: this protocol has no pair-verify step) */
    logger_log(raop->logger, LOGGER_INFO, "AirPlay 1 session announced: %s, fmtp %s", rtpmap,
               sdp_get_fmtp(conn->sdp) ? sdp_get_fmtp(conn->sdp) : "-");
}

/* value of "name=" inside an RTSP Transport header, 0 if absent */
static unsigned short
gc_transport_port(const char *transport, const char *name)
{
    char key[32];
    snprintf(key, sizeof key, "%s=", name);
    const char *p = strstr(transport, key);
    if (!p) return 0;
    long v = strtol(p + strlen(key), NULL, 10);
    return (v > 0 && v < 65536) ? (unsigned short) v : 0;
}

static void
gc_handler_setup_v1(raop_conn_t *conn, http_request_t *request, http_response_t *response,
                       char **response_data, int *response_datalen)
{
    raop_t *raop = conn->raop;
    const char *transport = http_request_get_header(request, "Transport");
    if (!gc_conn_allowed(conn)) { http_response_init(response, "RTSP/1.0", 403, "Forbidden"); return; }
    if (!conn->v1_ready || !transport) {
        http_response_init(response, "RTSP/1.0", 455, "Method Not Valid In This State");
        return;
    }
    unsigned short remote_cport = gc_transport_port(transport, "control_port");
    unsigned short timing_rport = gc_transport_port(transport, "timing_port");

    char remote[40] = { 0 };
    utils_ipaddress_to_string(conn->remotelen, conn->remote, conn->zone_id, remote, (int) sizeof remote);

    if (conn->raop_rtp) { raop_rtp_destroy(conn->raop_rtp); conn->raop_rtp = NULL; }
    if (conn->raop_ntp) { raop_ntp_destroy(conn->raop_ntp); conn->raop_ntp = NULL; }

    /* classic AirTunes timing on the client's timing port; its clock times are real NTP (1900 epoch),
     * so use NTP mode, which subtracts the 1900->1970 offset (TP_UNSPECIFIED left them 70 years out) */
    timing_protocol_t tp = NTP;
    unsigned short timing_lport = raop->timing_lport;
    conn->raop_ntp = raop_ntp_init(raop->logger, &raop->callbacks, remote, conn->remotelen, timing_rport, &tp);
    raop_ntp_start(conn->raop_ntp, &timing_lport);
    conn->raop_rtp = raop_rtp_init(raop->logger, &raop->callbacks, conn->raop_ntp, remote, conn->remotelen,
                                   conn->v1_aeskey, conn->v1_aesiv);
    if (!conn->raop_rtp) { http_response_init(response, "RTSP/1.0", 500, "Internal Server Error"); return; }

    const char *dacp_id = http_request_get_header(request, "DACP-ID");
    const char *active_remote = http_request_get_header(request, "Active-Remote");
    if (dacp_id && active_remote) raop_rtp_remote_control_id(conn->raop_rtp, dacp_id, active_remote);

    unsigned char ct = 2;                           /* ALAC */
    if (raop->callbacks.audio_get_format) {
        unsigned short spf = 352; bool screen = false, media = true; uint64_t fmt = 0x40000;
        const char *fmtp = conn->sdp ? sdp_get_fmtp(conn->sdp) : NULL;   /* "96 352 0 16 ..." */
        if (fmtp) { const char *sp = strchr(fmtp, ' '); if (sp) { long f = strtol(sp + 1, NULL, 10); if (f > 0 && f < 8192) spf = (unsigned short) f; } }
        raop->callbacks.audio_get_format(raop->callbacks.cls, &ct, &spf, &screen, &media, &fmt);
    }
    unsigned short cport = raop->control_lport, dport = raop->data_lport;
    unsigned int sr = AUDIO_SAMPLE_RATE;
    raop_rtp_start_audio(conn->raop_rtp, &remote_cport, &cport, &dport, &ct, &sr);
    gc_audio_started(conn);

    char reply[256];
    snprintf(reply, sizeof reply, "RTP/AVP/UDP;unicast;mode=record;server_port=%u;control_port=%u;timing_port=%u",
             dport, cport, timing_lport);
    http_response_add_header(response, "Transport", reply);
    http_response_add_header(response, "Session", "1");
    http_response_add_header(response, "Audio-Jack-Status", "connected; type=analog");
    logger_log(raop->logger, LOGGER_INFO, "AirPlay 1 audio: data %u control %u timing %u (client control %u timing %u)",
               dport, cport, timing_lport, remote_cport, timing_rport);
}

#endif
