/*
 * Glidecast: POST /command from the sender (binary plist). macOS sends "setMRInfo" here once the
 * receiver advertises feature bit 83 (see dnssd_android.c, "fex"). Nothing in them is needed yet; acknowledge and log the type.
 * Included from raop.c. GPL-3, like the rest of UxPlay.
 */
#ifndef GC_COMMAND_H
#define GC_COMMAND_H

static void
gc_log_plist(raop_t *raop, plist_t p, const char *what)
{
    char *xml = NULL;
    uint32_t len = 0;
    plist_to_xml(p, &xml, &len);
    if (!xml) return;
    logger_log(raop->logger, LOGGER_INFO, "%s (%u bytes of XML):", what, len);
    for (uint32_t i = 0; i < len; i += 800) {
        char part[801];
        uint32_t n = len - i < 800 ? len - i : 800;
        memcpy(part, xml + i, n); part[n] = '\0';
        logger_log(raop->logger, LOGGER_INFO, "| %s", part);
    }
    free(xml);
}

static void
gc_handler_command(raop_conn_t *conn, http_request_t *request, http_response_t *response,
                      char **response_data, int *response_datalen)
{
    (void) response; (void) response_data; (void) response_datalen;
    raop_t *raop = conn->raop;
    int len = 0;
    const char *data = http_request_get_data(request, &len);
    const char *ct = http_request_get_header(request, "Content-Type");
    logger_log(raop->logger, LOGGER_INFO, "command: %d bytes (%s)", len, ct ? ct : "-");
    if (!data || len <= 0) return;
    plist_t p = NULL;
    if (len > 8 && !memcmp(data, "bplist00", 8)) plist_from_bin(data, (uint32_t) len, &p);
    if (!p) return;
    plist_t type = plist_dict_get_item(p, "type");
    char *t = NULL;
    if (type && plist_get_node_type(type) == PLIST_STRING) plist_get_string_val(type, &t);
    logger_log(raop->logger, LOGGER_INFO, "command type: %s", t ? t : "?");
    free(t);
    plist_free(p);
}

#endif
