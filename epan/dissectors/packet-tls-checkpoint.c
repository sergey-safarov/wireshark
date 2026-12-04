/** @file
 *
 * TLS Session Checkpoint support for mid-stream decryption.
 *
 * pcapng Decryption Secrets Block (DSB) Secrets Type TLSC = 0x544C5343
 * carries a UTF-8 JSON document with format id "pcap-sip-tls-checkpoint/v1".
 * The same JSON is also written as a flow-*.secret sidecar next to hourly
 * rotated PCAPs. See doc/tlsc-checkpoint.adoc for the full field description.
 *
 * Why this exists: NSS keylog (TLSK) alone cannot decrypt a capture that
 * starts after the TLS handshake. Wireshark never learns client_random from
 * the wire, and TLS 1.3 AEAD needs the current implicit record sequence.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include <epan/wmem_scopes.h>
#include <epan/addr_resolv.h>
#include <wsutil/file_util.h>
#include <wsutil/strtoi.h>
#include <wsutil/str_util.h>
#include <wsutil/inet_addr.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>
#include <wsutil/wsjson.h>

#include "packet-tls-checkpoint.h"
#include "packet-tls-utils.h"
#include "packet-websocket.h"

#define TLS_CHECKPOINT_FORMAT "pcap-sip-tls-checkpoint/v1"

typedef enum {
    TLS_CHECKPOINT_PHASE_CLEARTEXT = 0,
    TLS_CHECKPOINT_PHASE_HANDSHAKE,
    TLS_CHECKPOINT_PHASE_APPLICATION
} tls_checkpoint_phase_t;

typedef struct {
    address client_addr;
    address server_addr;
    uint16_t client_port;
    uint16_t server_port;
    bool    is_tls13;
    uint16_t cipher_suite;
    uint8_t  client_random[32];
    bool     have_client_random;
    uint8_t  server_random[32];
    bool     have_server_random;
    uint64_t seq_c2s;
    uint64_t seq_s2c;
    tls_checkpoint_phase_t phase;
    /* NSS keylog lines reconstructed as "{LABEL} {client_random} {secret}\n" */
    char    *keylog_blob;
    size_t   keylog_blob_len;
    /* Optional app-layer handoff (NULL when key absent → TLS decrypt only). */
    char    *encapsulation;
    char    *app_protocol;
    char    *websocket_extensions;
} tls_checkpoint_session_t;

/* File-scoped list of checkpoint sessions (matched by address equality). */
static wmem_list_t *tls_checkpoint_sessions;

static bool
tls_checkpoint_parse_addr(const char *str, address *addr)
{
    ws_in4_addr ip4;
    ws_in6_addr ip6;

    if (ws_inet_pton6(str, &ip6)) {
        alloc_address_wmem(wmem_file_scope(), addr, AT_IPv6,
                           (int)sizeof(ip6), &ip6);
        return true;
    }
    if (ws_inet_pton4(str, &ip4)) {
        alloc_address_wmem(wmem_file_scope(), addr, AT_IPv4,
                           (int)sizeof(ip4), &ip4);
        return true;
    }
    return false;
}

static bool
tls_checkpoint_hex_to_bytes(const char *hex, size_t hex_len,
                            uint8_t *out, size_t out_len)
{
    size_t i;

    if (hex_len != out_len * 2) {
        return false;
    }
    for (i = 0; i < out_len; i++) {
        int a = ws_xton(hex[i * 2]);
        int b = ws_xton(hex[i * 2 + 1]);
        if (a < 0 || b < 0) {
            return false;
        }
        out[i] = (uint8_t)((a << 4) | b);
    }
    return true;
}

static char *
json_tok_strdup(wmem_allocator_t *scope, const char *buf, const jsmntok_t *tok)
{
    if (!tok || tok->type != JSMN_STRING) {
        return NULL;
    }
    return wmem_strndup(scope, buf + tok->start, (size_t)(tok->end - tok->start));
}

static bool
tls_checkpoint_append_secret_line(wmem_strbuf_t *out, const char *label,
                                  const char *client_random_hex,
                                  const char *secret_hex)
{
    if (!label || !client_random_hex || !secret_hex) {
        return false;
    }
    /* MASTER_SECRET in the JSON map becomes CLIENT_RANDOM in NSS keylog. */
    if (g_ascii_strcasecmp(label, "MASTER_SECRET") == 0) {
        wmem_strbuf_append_printf(out, "CLIENT_RANDOM %s %s\n",
                                  client_random_hex, secret_hex);
    } else {
        wmem_strbuf_append_printf(out, "%s %s %s\n", label,
                                  client_random_hex, secret_hex);
    }
    return true;
}

static bool
tls_checkpoint_parse_session(char *buf, jsmntok_t *sess_tok,
                             ssl_master_key_map_t *mk_map)
{
    jsmntok_t *flow_tok, *seq_tok, *secrets_tok, *cur;
    tls_checkpoint_session_t *session;
    char *protocol, *client_ip, *server_ip, *tls_version, *cipher_str;
    char *client_random_hex, *server_random_hex, *phase_str;
    int64_t client_port64 = 0, server_port64 = 0;
    int64_t seq_c2s = 0, seq_s2c = 0;
    int secrets_len, i;
    wmem_strbuf_t *keylog;

    flow_tok = json_get_object(buf, sess_tok, "flow");
    if (!flow_tok) {
        return false;
    }

    protocol = json_get_string(buf, flow_tok, "protocol");
    client_ip = json_get_string(buf, flow_tok, "client_ip");
    server_ip = json_get_string(buf, flow_tok, "server_ip");
    if (!protocol || !client_ip || !server_ip) {
        return false;
    }
    if (g_ascii_strcasecmp(protocol, "tcp") != 0) {
        return false;
    }
    if (!json_get_int(buf, flow_tok, "client_port", &client_port64) ||
        !json_get_int(buf, flow_tok, "server_port", &server_port64)) {
        return false;
    }
    if (client_port64 < 0 || client_port64 > 65535 ||
        server_port64 < 0 || server_port64 > 65535) {
        return false;
    }

    tls_version = json_get_string(buf, sess_tok, "tls_version");
    client_random_hex = json_get_string(buf, sess_tok, "client_random");
    phase_str = json_get_string(buf, sess_tok, "phase");
    if (!tls_version || !client_random_hex || !phase_str) {
        return false;
    }

    seq_tok = json_get_object(buf, sess_tok, "record_seq");
    if (!seq_tok) {
        return false;
    }
    if (!json_get_int(buf, seq_tok, "client_to_server", &seq_c2s) ||
        !json_get_int(buf, seq_tok, "server_to_client", &seq_s2c)) {
        return false;
    }

    secrets_tok = json_get_object(buf, sess_tok, "secrets");
    if (!secrets_tok || secrets_tok->type != JSMN_OBJECT) {
        return false;
    }

    session = wmem_new0(wmem_file_scope(), tls_checkpoint_session_t);
    if (!tls_checkpoint_parse_addr(client_ip, &session->client_addr) ||
        !tls_checkpoint_parse_addr(server_ip, &session->server_addr)) {
        return false;
    }
    session->client_port = (uint16_t)client_port64;
    session->server_port = (uint16_t)server_port64;
    session->is_tls13 = g_str_has_prefix(tls_version, "1.3");
    session->seq_c2s = (uint64_t)seq_c2s;
    session->seq_s2c = (uint64_t)seq_s2c;

    if (g_ascii_strcasecmp(phase_str, "application") == 0) {
        session->phase = TLS_CHECKPOINT_PHASE_APPLICATION;
    } else if (g_ascii_strcasecmp(phase_str, "handshake") == 0) {
        session->phase = TLS_CHECKPOINT_PHASE_HANDSHAKE;
    } else {
        session->phase = TLS_CHECKPOINT_PHASE_CLEARTEXT;
    }

    cipher_str = json_get_string(buf, sess_tok, "cipher_suite");
    if (cipher_str) {
        const char *hex = cipher_str;
        uint32_t cipher = 0;
        if (g_str_has_prefix(hex, "0x") || g_str_has_prefix(hex, "0X")) {
            hex += 2;
        }
        if (ws_hexstrtou32(hex, NULL, &cipher)) {
            session->cipher_suite = (uint16_t)cipher;
        }
    }

    if (!tls_checkpoint_hex_to_bytes(client_random_hex, strlen(client_random_hex),
                                     session->client_random, 32)) {
        return false;
    }
    session->have_client_random = true;

    server_random_hex = json_get_string(buf, sess_tok, "server_random");
    if (server_random_hex &&
        tls_checkpoint_hex_to_bytes(server_random_hex, strlen(server_random_hex),
                                    session->server_random, 32)) {
        session->have_server_random = true;
    }

    keylog = wmem_strbuf_create(wmem_file_scope());
    secrets_len = secrets_tok->size;
    cur = secrets_tok + 1;
    for (i = 0; i < secrets_len; i++) {
        char *label;
        char *secret_hex;
        jsmntok_t *val_tok;

        if (cur->type != JSMN_STRING) {
            return false;
        }
        label = json_tok_strdup(wmem_file_scope(), buf, cur);
        /* Key string tokens have size 1 pointing at the value. */
        val_tok = cur + 1;
        if (val_tok->type != JSMN_STRING) {
            return false;
        }
        secret_hex = json_tok_strdup(wmem_file_scope(), buf, val_tok);
        if (!tls_checkpoint_append_secret_line(keylog, label, client_random_hex,
                                               secret_hex)) {
            return false;
        }
        /* Advance past key + value to the next key. */
        cur = json_get_next_object(cur);
    }

    session->keylog_blob_len = wmem_strbuf_get_len(keylog);
    session->keylog_blob = wmem_strdup(wmem_file_scope(), wmem_strbuf_get_str(keylog));

    if (mk_map && session->keylog_blob_len > 0) {
        tls_keylog_process_lines(mk_map,
                                 (const uint8_t *)session->keylog_blob,
                                 (unsigned)session->keylog_blob_len);
    }

    /* Optional app-layer handoff fields (absent → TLS decrypt only). */
    {
        const char *enc = json_get_string(buf, sess_tok, "encapsulation");
        const char *app = json_get_string(buf, sess_tok, "app_protocol");
        const char *ext = json_get_string(buf, sess_tok, "websocket_extensions");
        if (enc) {
            session->encapsulation = wmem_strdup(wmem_file_scope(), enc);
        }
        if (app) {
            session->app_protocol = wmem_strdup(wmem_file_scope(), app);
        }
        if (ext) {
            session->websocket_extensions = wmem_strdup(wmem_file_scope(), ext);
        }
    }

    if (!tls_checkpoint_sessions) {
        tls_checkpoint_sessions = wmem_list_new(wmem_file_scope());
    }
    wmem_list_append(tls_checkpoint_sessions, session);
    return true;
}

static bool
tls_checkpoint_parse_document(char *buf, size_t len, ssl_master_key_map_t *mk_map)
{
    jsmntok_t *tokens;
    jsmntok_t *root, *sessions, *sess;
    int ntokens, nsessions, i;
    char *format;
    int parsed = 0;

    ntokens = json_parse_len(buf, len, NULL, 0);
    if (ntokens <= 0) {
        return false;
    }
    tokens = wmem_alloc_array(wmem_file_scope(), jsmntok_t, (size_t)ntokens);
    ntokens = json_parse_len(buf, len, tokens, (unsigned)ntokens);
    if (ntokens <= 0) {
        return false;
    }

    root = &tokens[0];
    if (root->type != JSMN_OBJECT) {
        return false;
    }

    format = json_get_string(buf, root, "format");
    if (!format || strcmp(format, TLS_CHECKPOINT_FORMAT) != 0) {
        ssl_debug_printf("%s unsupported format %s\n", G_STRFUNC,
                         format ? format : "(null)");
        return false;
    }

    sessions = json_get_array(buf, root, "sessions");
    if (!sessions) {
        return false;
    }
    nsessions = json_get_array_len(sessions);
    sess = json_get_array_index(sessions, 0);
    for (i = 0; i < nsessions; i++, sess = json_get_next_object(sess)) {
        if (sess && sess->type == JSMN_OBJECT) {
            if (tls_checkpoint_parse_session(buf, sess, mk_map)) {
                parsed++;
            }
        }
    }

    ssl_debug_printf("%s indexed %d of %d sessions\n", G_STRFUNC, parsed, nsessions);
    return parsed > 0;
}

void
tls_checkpoint_reset(void)
{
    /* Entries are file-scoped; drop the list handle on capture close. */
    tls_checkpoint_sessions = NULL;
}

bool
tls_checkpoint_load_file(const char *filename, ssl_master_key_map_t *mk_map)
{
    FILE *fp;
    long flen;
    char *buf;
    size_t nread;
    bool ok;

    if (!filename || !*filename || !mk_map) {
        return false;
    }

    fp = ws_fopen(filename, "rb");
    if (!fp) {
        report_failure("Could not open TLS checkpoint file \"%s\": %s",
                       filename, g_strerror(errno));
        return false;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return false;
    }
    flen = ftell(fp);
    if (flen < 0 || flen > 64 * 1024 * 1024) {
        fclose(fp);
        return false;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return false;
    }

    /* Mutable buffer for wsjson string decoding; keep until apply finishes
     * within this call — parse copies needed strings into file scope. */
    buf = (char *)g_malloc((size_t)flen + 1);
    nread = fread(buf, 1, (size_t)flen, fp);
    fclose(fp);
    buf[nread] = '\0';

    ok = tls_checkpoint_parse_document(buf, nread, mk_map);
    g_free(buf);
    return ok;
}

void
tls_checkpoint_process_block(const void *data, unsigned size,
                             ssl_master_key_map_t *mk_map)
{
    char *buf;

    if (!data || size == 0 || !mk_map) {
        return;
    }
    buf = (char *)g_malloc(size + 1);
    memcpy(buf, data, size);
    buf[size] = '\0';
    tls_checkpoint_parse_document(buf, size, mk_map);
    g_free(buf);
}

static bool
tls_checkpoint_endpoints_match(const tls_checkpoint_session_t *session,
                               const address *addr_a, uint32_t port_a,
                               const address *addr_b, uint32_t port_b)
{
    if (addresses_equal(&session->client_addr, addr_a) &&
        session->client_port == (uint16_t)port_a &&
        addresses_equal(&session->server_addr, addr_b) &&
        session->server_port == (uint16_t)port_b) {
        return true;
    }
    if (addresses_equal(&session->client_addr, addr_b) &&
        session->client_port == (uint16_t)port_b &&
        addresses_equal(&session->server_addr, addr_a) &&
        session->server_port == (uint16_t)port_a) {
        return true;
    }
    return false;
}

static tls_checkpoint_session_t *
tls_checkpoint_lookup(const address *addr_a, uint32_t port_a,
                      const address *addr_b, uint32_t port_b)
{
    wmem_list_frame_t *frame;

    if (!tls_checkpoint_sessions) {
        return NULL;
    }

    for (frame = wmem_list_head(tls_checkpoint_sessions); frame;
         frame = wmem_list_frame_next(frame)) {
        tls_checkpoint_session_t *session =
            (tls_checkpoint_session_t *)wmem_list_frame_data(frame);
        if (tls_checkpoint_endpoints_match(session, addr_a, port_a, addr_b, port_b)) {
            return session;
        }
    }
    return NULL;
}

static bool
tls_checkpoint_bootstrap_tls13(SslDecryptSession *ssl,
                               tls_checkpoint_session_t *session,
                               ssl_master_key_map_t *mk_map)
{
    StringInfo *secret;
    TLSRecordType type;

    if (session->cipher_suite == 0) {
        ssl_debug_printf("%s missing cipher_suite\n", G_STRFUNC);
        return false;
    }

    ssl->session.version = TLSV1DOT3_VERSION;
    ssl->state |= SSL_VERSION;

    ssl->session.cipher = session->cipher_suite;
    ssl->cipher_suite = ssl_find_cipher(session->cipher_suite);
    if (!ssl->cipher_suite) {
        ssl_debug_printf("%s unknown cipher 0x%04x\n", G_STRFUNC, session->cipher_suite);
        return false;
    }
    ssl->state |= SSL_CIPHER;

    ssl_data_set(&ssl->client_random, session->client_random, 32);
    ssl->state |= SSL_CLIENT_RANDOM;
    if (session->have_server_random) {
        ssl_data_set(&ssl->server_random, session->server_random, 32);
        ssl->state |= SSL_SERVER_RANDOM;
    }

    /* Ensure secrets from the checkpoint are present (also loaded at parse). */
    if (session->keylog_blob_len > 0) {
        tls_keylog_process_lines(mk_map,
                                 (const uint8_t *)session->keylog_blob,
                                 (unsigned)session->keylog_blob_len);
    }

    type = (session->phase == TLS_CHECKPOINT_PHASE_HANDSHAKE)
               ? TLS_SECRET_HANDSHAKE
               : TLS_SECRET_APP;

    secret = tls13_load_secret(ssl, mk_map, false, type);
    if (!secret && type == TLS_SECRET_HANDSHAKE) {
        type = TLS_SECRET_APP;
        secret = tls13_load_secret(ssl, mk_map, false, type);
    }
    if (!secret) {
        ssl_debug_printf("%s missing client traffic secret\n", G_STRFUNC);
        return false;
    }
    if (!tls13_generate_keys(ssl, secret, false)) {
        return false;
    }
    if (type == TLS_SECRET_APP && ssl->client) {
        StringInfo *app = &ssl->client->app_traffic_secret;
        app->data = (unsigned char *)wmem_realloc(wmem_file_scope(),
                                                  app->data, secret->data_len);
        ssl_data_set(app, secret->data, secret->data_len);
    }

    secret = tls13_load_secret(ssl, mk_map, true, type);
    if (!secret) {
        ssl_debug_printf("%s missing server traffic secret\n", G_STRFUNC);
        return false;
    }
    if (!tls13_generate_keys(ssl, secret, true)) {
        return false;
    }
    if (type == TLS_SECRET_APP && ssl->server) {
        StringInfo *app = &ssl->server->app_traffic_secret;
        app->data = (unsigned char *)wmem_realloc(wmem_file_scope(),
                                                  app->data, secret->data_len);
        ssl_data_set(app, secret->data, secret->data_len);
    }

    if (ssl->client) {
        ssl->client->seq = session->seq_c2s;
    }
    if (ssl->server) {
        ssl->server->seq = session->seq_s2c;
    }

    ssl_debug_printf("%s TLS 1.3 bootstrap ok cipher=0x%04x seq c2s=%" PRIu64
                     " s2c=%" PRIu64 "\n",
                     G_STRFUNC, session->cipher_suite,
                     session->seq_c2s, session->seq_s2c);
    return true;
}

static bool
tls_checkpoint_bootstrap_tls12(SslDecryptSession *ssl,
                               tls_checkpoint_session_t *session,
                               ssl_master_key_map_t *mk_map)
{
    StringInfo *ms;

    if (!session->have_server_random || session->cipher_suite == 0) {
        return false;
    }

    ssl->session.version = TLSV1DOT2_VERSION;
    ssl->state |= SSL_VERSION;
    ssl->session.cipher = session->cipher_suite;
    ssl->cipher_suite = ssl_find_cipher(session->cipher_suite);
    if (!ssl->cipher_suite) {
        return false;
    }
    ssl->state |= SSL_CIPHER;

    ssl_data_set(&ssl->client_random, session->client_random, 32);
    ssl->state |= SSL_CLIENT_RANDOM;
    ssl_data_set(&ssl->server_random, session->server_random, 32);
    ssl->state |= SSL_SERVER_RANDOM;

    if (session->keylog_blob_len > 0) {
        tls_keylog_process_lines(mk_map,
                                 (const uint8_t *)session->keylog_blob,
                                 (unsigned)session->keylog_blob_len);
    }

    ms = (StringInfo *)g_hash_table_lookup(mk_map->crandom, &ssl->client_random);
    if (!ms) {
        return false;
    }
    ssl_data_set(&ssl->master_secret, ms->data, ms->data_len);
    ssl->state |= SSL_MASTER_SECRET;

    if (ssl_generate_keyring_material(ssl) < 0) {
        return false;
    }
    ssl_change_cipher(ssl, true);
    ssl_change_cipher(ssl, false);

    if (ssl->client) {
        ssl->client->seq = session->seq_c2s;
    }
    if (ssl->server) {
        ssl->server->seq = session->seq_s2c;
    }
    return true;
}

void
tls_apply_app_layer_handoff(SslDecryptSession *ssl,
                            conversation_t *conv,
                            uint16_t server_port,
                            const char *encapsulation,
                            const char *app_protocol,
                            const char *websocket_extensions)
{
    dissector_handle_t handle;

    if (!ssl) {
        return;
    }
    if (!encapsulation && !app_protocol && !websocket_extensions) {
        /* TLS decrypt only. */
        return;
    }

    if (encapsulation &&
        g_ascii_strcasecmp(encapsulation, "websocket") == 0) {
        handle = websocket_get_handle();
        if (!handle) {
            handle = find_dissector("websocket");
        }
        if (handle) {
            ssl->session.app_handle = handle;
        }
        if (conv) {
            websocket_conversation_bootstrap(conv, server_port,
                                             app_protocol,
                                             websocket_extensions);
        }
        return;
    }

    if (app_protocol &&
        g_ascii_strcasecmp(app_protocol, "sip") == 0) {
        handle = find_dissector("sip.tcp");
        if (handle) {
            ssl->session.app_handle = handle;
        }
    }
}

static void
tls_checkpoint_apply_app_layer(SslDecryptSession *ssl,
                               conversation_t *conv,
                               tls_checkpoint_session_t *session)
{
    tls_apply_app_layer_handoff(ssl, conv, session->server_port,
                                session->encapsulation,
                                session->app_protocol,
                                session->websocket_extensions);
}

bool
tls_checkpoint_lookup_app_layer(const address *addr_a, uint32_t port_a,
                                const address *addr_b, uint32_t port_b,
                                const char **encapsulation,
                                const char **app_protocol,
                                const char **websocket_extensions)
{
    tls_checkpoint_session_t *session;

    session = tls_checkpoint_lookup(addr_a, port_a, addr_b, port_b);
    if (!session) {
        return false;
    }
    if (encapsulation) {
        *encapsulation = session->encapsulation;
    }
    if (app_protocol) {
        *app_protocol = session->app_protocol;
    }
    if (websocket_extensions) {
        *websocket_extensions = session->websocket_extensions;
    }
    return true;
}

bool
tls_checkpoint_try_apply(SslDecryptSession *ssl,
                         conversation_t *conv,
                         const address *addr_a, uint32_t port_a,
                         const address *addr_b, uint32_t port_b,
                         ssl_master_key_map_t *mk_map)
{
    tls_checkpoint_session_t *session;
    bool ok;

    if (!ssl || !mk_map) {
        return false;
    }

    /* Already bootstrapped or handshake observed in-capture. */
    if ((ssl->state & SSL_CLIENT_RANDOM) && (ssl->client || ssl->server)) {
        return false;
    }

    session = tls_checkpoint_lookup(addr_a, port_a, addr_b, port_b);
    if (!session || session->phase == TLS_CHECKPOINT_PHASE_CLEARTEXT) {
        return false;
    }

    ssl_set_server(&ssl->session, &session->server_addr, PT_TCP,
                   session->server_port);

    if (session->is_tls13) {
        ok = tls_checkpoint_bootstrap_tls13(ssl, session, mk_map);
    } else {
        ok = tls_checkpoint_bootstrap_tls12(ssl, session, mk_map);
    }
    if (ok) {
        tls_checkpoint_apply_app_layer(ssl, conv, session);
        /* Track used client_random so sparse export can synthesize TLSK. */
        tls_save_crandom(ssl, mk_map);
    }
    return ok;
}
