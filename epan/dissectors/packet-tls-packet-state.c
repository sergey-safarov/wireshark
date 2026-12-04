/** @file
 *
 * Per-packet TLS decryption state for sparse pcapng export/reload.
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

#include <epan/conversation.h>
#include <epan/wmem_scopes.h>
#include <wsutil/pint.h>
#include <wiretap/secrets-types.h>
#include <wiretap/wtap_opttypes.h>

#include "packet-tls-packet-state.h"
#include "packet-tls-checkpoint.h"

typedef struct {
    uint32_t frame_offset;
    uint8_t  direction;
    uint64_t record_seq;
    uint8_t  client_random[32];
} tls_packet_state_entry_t;

typedef struct {
    uint32_t frame_num;
    wmem_array_t *entries; /* tls_packet_state_entry_t */
} tls_packet_state_frame_t;

typedef struct {
    uint8_t client_random[32];
    char   *encapsulation;
    char   *app_protocol;
    char   *websocket_extensions;
    bool    looked_up; /* true once checkpoint lookup was attempted */
} tls_app_layer_handoff_t;

static wmem_map_t *tls_packet_state_by_frame;
static wmem_map_t *tls_app_layer_by_crandom;

static unsigned
tls_crandom_hash(const void *key)
{
    return wmem_strong_hash((const uint8_t *)key, 32);
}

static gboolean
tls_crandom_equal(const void *a, const void *b)
{
    return memcmp(a, b, 32) == 0;
}

void
tls_packet_state_reset(void)
{
    tls_packet_state_by_frame = NULL;
    tls_app_layer_by_crandom = NULL;
}

static void
tls_packet_state_remember_handoff(packet_info *pinfo,
                                  const uint8_t client_random[32])
{
    tls_app_layer_handoff_t *handoff;
    const char *enc = NULL, *app = NULL, *ext = NULL;

    if (!pinfo || !client_random) {
        return;
    }

    if (!tls_app_layer_by_crandom) {
        tls_app_layer_by_crandom = wmem_map_new(wmem_file_scope(),
                                                tls_crandom_hash, tls_crandom_equal);
    }

    handoff = (tls_app_layer_handoff_t *)wmem_map_lookup(tls_app_layer_by_crandom,
                                                         client_random);
    if (handoff && handoff->looked_up) {
        return;
    }

    if (!handoff) {
        handoff = wmem_new0(wmem_file_scope(), tls_app_layer_handoff_t);
        memcpy(handoff->client_random, client_random, 32);
        wmem_map_insert(tls_app_layer_by_crandom, handoff->client_random, handoff);
    }

    handoff->looked_up = true;
    if (tls_checkpoint_lookup_app_layer(&pinfo->src, pinfo->srcport,
                                        &pinfo->dst, pinfo->destport,
                                        &enc, &app, &ext)) {
        if (enc) {
            handoff->encapsulation = wmem_strdup(wmem_file_scope(), enc);
        }
        if (app) {
            handoff->app_protocol = wmem_strdup(wmem_file_scope(), app);
        }
        if (ext) {
            handoff->websocket_extensions = wmem_strdup(wmem_file_scope(), ext);
        }
    }
}

void
tls_packet_state_record(packet_info *pinfo, uint32_t frame_offset,
                        bool from_server, uint64_t record_seq,
                        const uint8_t client_random[32])
{
    tls_packet_state_frame_t *frame;
    tls_packet_state_entry_t entry;

    if (!pinfo || !client_random) {
        return;
    }
    if (PINFO_FD_VISITED(pinfo)) {
        return;
    }

    if (!tls_packet_state_by_frame) {
        tls_packet_state_by_frame = wmem_map_new(wmem_file_scope(),
                                                 g_direct_hash, g_direct_equal);
    }

    frame = (tls_packet_state_frame_t *)wmem_map_lookup(tls_packet_state_by_frame,
                        GUINT_TO_POINTER(pinfo->num));
    if (!frame) {
        frame = wmem_new0(wmem_file_scope(), tls_packet_state_frame_t);
        frame->frame_num = pinfo->num;
        frame->entries = wmem_array_new(wmem_file_scope(),
                                        sizeof(tls_packet_state_entry_t));
        wmem_map_insert(tls_packet_state_by_frame,
                        GUINT_TO_POINTER(pinfo->num), frame);
    }

    memset(&entry, 0, sizeof(entry));
    entry.frame_offset = frame_offset;
    entry.direction = from_server ? TLS_PACKET_STATE_DIR_S2C
                                  : TLS_PACKET_STATE_DIR_C2S;
    entry.record_seq = record_seq;
    memcpy(entry.client_random, client_random, 32);
    wmem_array_append_one(frame->entries, entry);

    tls_packet_state_remember_handoff(pinfo, client_random);
}

static uint8_t *
tls_packet_state_encode_blob(const tls_packet_state_frame_t *frame, size_t *out_len)
{
    unsigned n, i;
    size_t len;
    uint8_t *blob;
    uint8_t *p;

    if (!frame || !frame->entries) {
        return NULL;
    }
    n = wmem_array_get_count(frame->entries);
    if (n == 0 || n > 255) {
        return NULL;
    }

    len = TLS_PACKET_STATE_HDR_LEN + (size_t)n * TLS_PACKET_STATE_ENTRY_LEN;
    blob = (uint8_t *)g_malloc(len);
    p = blob;
    phtonu32(p, TLS_PACKET_STATE_MAGIC);
    p += 4;
    *p++ = TLS_PACKET_STATE_VERSION;
    *p++ = (uint8_t)n;

    for (i = 0; i < n; i++) {
        const tls_packet_state_entry_t *e =
            (const tls_packet_state_entry_t *)wmem_array_index(frame->entries, i);
        phtonu32(p, e->frame_offset);
        p += 4;
        *p++ = e->direction;
        phtonu64(p, e->record_seq);
        p += 8;
        memcpy(p, e->client_random, 32);
        p += 32;
    }

    *out_len = len;
    return blob;
}

static bool
tls_app_layer_handoff_has_fields(const tls_app_layer_handoff_t *h)
{
    return h && (h->encapsulation || h->app_protocol || h->websocket_extensions);
}

static size_t
tls_app_layer_string_wire_len(const char *s)
{
    size_t n = s ? strlen(s) : 0;
    if (n > 65535) {
        n = 65535;
    }
    return 2 + n;
}

static uint8_t *
tls_app_layer_encode_blob(const tls_packet_state_frame_t *frame, size_t *out_len)
{
    unsigned n, i, j, n_sessions;
    const tls_app_layer_handoff_t *sessions[256];
    size_t len;
    uint8_t *blob;
    uint8_t *p;

    if (!frame || !frame->entries || !tls_app_layer_by_crandom) {
        return NULL;
    }
    n = wmem_array_get_count(frame->entries);
    if (n == 0) {
        return NULL;
    }

    n_sessions = 0;
    for (i = 0; i < n; i++) {
        const tls_packet_state_entry_t *e =
            (const tls_packet_state_entry_t *)wmem_array_index(frame->entries, i);
        const tls_app_layer_handoff_t *h;
        bool seen = false;

        h = (const tls_app_layer_handoff_t *)wmem_map_lookup(tls_app_layer_by_crandom,
                                                             e->client_random);
        if (!tls_app_layer_handoff_has_fields(h)) {
            continue;
        }
        for (j = 0; j < n_sessions; j++) {
            if (memcmp(sessions[j]->client_random, h->client_random, 32) == 0) {
                seen = true;
                break;
            }
        }
        if (!seen && n_sessions < 256) {
            sessions[n_sessions++] = h;
        }
    }
    if (n_sessions == 0) {
        return NULL;
    }

    len = TLS_APP_LAYER_HDR_LEN;
    for (i = 0; i < n_sessions; i++) {
        len += 32;
        len += tls_app_layer_string_wire_len(sessions[i]->encapsulation);
        len += tls_app_layer_string_wire_len(sessions[i]->app_protocol);
        len += tls_app_layer_string_wire_len(sessions[i]->websocket_extensions);
    }

    blob = (uint8_t *)g_malloc(len);
    p = blob;
    phtonu32(p, TLS_APP_LAYER_MAGIC);
    p += 4;
    *p++ = TLS_APP_LAYER_VERSION;
    *p++ = (uint8_t)n_sessions;

    for (i = 0; i < n_sessions; i++) {
        const char *fields[3];
        unsigned f;

        memcpy(p, sessions[i]->client_random, 32);
        p += 32;
        fields[0] = sessions[i]->encapsulation;
        fields[1] = sessions[i]->app_protocol;
        fields[2] = sessions[i]->websocket_extensions;
        for (f = 0; f < 3; f++) {
            size_t slen = fields[f] ? strlen(fields[f]) : 0;
            if (slen > 65535) {
                slen = 65535;
            }
            phtonu16(p, (uint16_t)slen);
            p += 2;
            if (slen > 0) {
                memcpy(p, fields[f], slen);
                p += slen;
            }
        }
    }

    *out_len = len;
    return blob;
}

bool
tls_packet_state_attach_to_block(wtap_block_t block, uint32_t frame_num)
{
    tls_packet_state_frame_t *frame;
    uint8_t *blob;
    size_t len;
    bool attached = false;

    if (!block || !tls_packet_state_by_frame) {
        return false;
    }
    frame = (tls_packet_state_frame_t *)wmem_map_lookup(tls_packet_state_by_frame,
                        GUINT_TO_POINTER(frame_num));
    if (!frame) {
        return false;
    }
    blob = tls_packet_state_encode_blob(frame, &len);
    if (!blob) {
        return false;
    }
    if (wtap_block_add_custom_binary_option_from_data(block, OPT_CUSTOM_BIN_COPY,
            PEN_WS_TLS_PACKET_STATE, blob, len) != WTAP_OPTTYPE_SUCCESS) {
        g_free(blob);
        return false;
    }
    g_free(blob);
    attached = true;

    blob = tls_app_layer_encode_blob(frame, &len);
    if (blob) {
        if (wtap_block_add_custom_binary_option_from_data(block, OPT_CUSTOM_BIN_COPY,
                PEN_WS_TLS_PACKET_STATE, blob, len) != WTAP_OPTTYPE_SUCCESS) {
            g_free(blob);
            /* TLSP was attached; treat overall success as true. */
            return attached;
        }
        g_free(blob);
    }
    return attached;
}

static bool
tls_packet_state_parse_blob(const uint8_t *data, size_t data_len,
                            uint32_t frame_offset, bool from_server,
                            uint64_t *record_seq,
                            uint8_t client_random_out[32])
{
    unsigned n, i;
    uint8_t want_dir;
    const uint8_t *p;

    if (!data || data_len < TLS_PACKET_STATE_HDR_LEN) {
        return false;
    }
    if (pntohu32(data) != TLS_PACKET_STATE_MAGIC) {
        return false;
    }
    if (data[4] != TLS_PACKET_STATE_VERSION) {
        return false;
    }
    n = data[5];
    if (data_len < TLS_PACKET_STATE_HDR_LEN + n * TLS_PACKET_STATE_ENTRY_LEN) {
        return false;
    }

    want_dir = from_server ? TLS_PACKET_STATE_DIR_S2C : TLS_PACKET_STATE_DIR_C2S;
    p = data + TLS_PACKET_STATE_HDR_LEN;
    for (i = 0; i < n; i++) {
        uint32_t off = pntohu32(p);
        uint8_t dir = p[4];
        uint64_t seq = pntohu64(p + 5);
        if (off == frame_offset && dir == want_dir) {
            if (record_seq) {
                *record_seq = seq;
            }
            if (client_random_out) {
                memcpy(client_random_out, p + 13, 32);
            }
            return true;
        }
        p += TLS_PACKET_STATE_ENTRY_LEN;
    }
    return false;
}

bool
tls_packet_state_lookup_seq(wtap_block_t block, uint32_t frame_offset,
                            bool from_server, uint64_t *record_seq,
                            uint8_t client_random_out[32])
{
    unsigned idx;
    binary_optdata_t opt;

    if (!block) {
        return false;
    }
    for (idx = 0;
         wtap_block_get_nth_custom_binary_option_value(block, OPT_CUSTOM_BIN_COPY,
                 PEN_WS_TLS_PACKET_STATE, idx, &opt) == WTAP_OPTTYPE_SUCCESS;
         idx++) {
        if (tls_packet_state_parse_blob((const uint8_t *)opt.custom_data,
                                        opt.custom_data_len,
                                        frame_offset, from_server, record_seq,
                                        client_random_out)) {
            return true;
        }
    }
    for (idx = 0;
         wtap_block_get_nth_custom_binary_option_value(block, OPT_CUSTOM_BIN_NO_COPY,
                 PEN_WS_TLS_PACKET_STATE, idx, &opt) == WTAP_OPTTYPE_SUCCESS;
         idx++) {
        if (tls_packet_state_parse_blob((const uint8_t *)opt.custom_data,
                                        opt.custom_data_len,
                                        frame_offset, from_server, record_seq,
                                        client_random_out)) {
            return true;
        }
    }
    return false;
}

static bool
tls_packet_state_bootstrap_tls13(SslDecryptSession *ssl,
                                 const uint8_t client_random[32],
                                 ssl_master_key_map_t *mk_map)
{
    static const uint16_t sha384_ciphers[] = { 0x1302 };
    static const uint16_t sha256_ciphers[] = { 0x1301, 0x1303, 0x1304, 0x1305 };
    StringInfo *secret;
    const uint16_t *candidates;
    unsigned n_candidates, i;

    ssl_data_set(&ssl->client_random, client_random, 32);
    ssl->state |= SSL_CLIENT_RANDOM;

    ssl->session.version = TLSV1DOT3_VERSION;
    ssl->state |= SSL_VERSION;

    secret = tls13_load_secret(ssl, mk_map, false, TLS_SECRET_APP);
    if (!secret) {
        secret = tls13_load_secret(ssl, mk_map, true, TLS_SECRET_APP);
    }
    if (!secret) {
        return false;
    }

    if (secret->data_len == 48) {
        candidates = sha384_ciphers;
        n_candidates = G_N_ELEMENTS(sha384_ciphers);
    } else {
        candidates = sha256_ciphers;
        n_candidates = G_N_ELEMENTS(sha256_ciphers);
    }

    for (i = 0; i < n_candidates; i++) {
        ssl->session.cipher = candidates[i];
        ssl->cipher_suite = ssl_find_cipher(candidates[i]);
        if (!ssl->cipher_suite) {
            continue;
        }
        ssl->state |= SSL_CIPHER;

        secret = tls13_load_secret(ssl, mk_map, false, TLS_SECRET_APP);
        if (!secret || !tls13_generate_keys(ssl, secret, false)) {
            continue;
        }
        if (ssl->client) {
            StringInfo *app = &ssl->client->app_traffic_secret;
            app->data = (unsigned char *)wmem_realloc(wmem_file_scope(),
                                                      app->data, secret->data_len);
            ssl_data_set(app, secret->data, secret->data_len);
        }

        secret = tls13_load_secret(ssl, mk_map, true, TLS_SECRET_APP);
        if (!secret || !tls13_generate_keys(ssl, secret, true)) {
            continue;
        }
        if (ssl->server) {
            StringInfo *app = &ssl->server->app_traffic_secret;
            app->data = (unsigned char *)wmem_realloc(wmem_file_scope(),
                                                      app->data, secret->data_len);
            ssl_data_set(app, secret->data, secret->data_len);
        }
        return true;
    }
    return false;
}

static bool
tls_packet_state_first_entry(const uint8_t *data, size_t data_len,
                             uint8_t client_random_out[32], uint8_t *direction_out)
{
    unsigned n;
    const uint8_t *p;

    if (!data || !client_random_out || data_len < TLS_PACKET_STATE_HDR_LEN) {
        return false;
    }
    if (pntohu32(data) != TLS_PACKET_STATE_MAGIC ||
        data[4] != TLS_PACKET_STATE_VERSION) {
        return false;
    }
    n = data[5];
    if (n == 0 ||
        data_len < TLS_PACKET_STATE_HDR_LEN + n * TLS_PACKET_STATE_ENTRY_LEN) {
        return false;
    }
    p = data + TLS_PACKET_STATE_HDR_LEN;
    if (direction_out) {
        *direction_out = p[4];
    }
    memcpy(client_random_out, p + 13, 32);
    return true;
}

static bool
tls_app_layer_read_string(const uint8_t **pp, const uint8_t *end, char **out)
{
    uint16_t slen;

    if (!pp || !*pp || !end || *pp + 2 > end) {
        return false;
    }
    slen = pntohu16(*pp);
    *pp += 2;
    if (*pp + slen > end) {
        return false;
    }
    if (out) {
        if (slen == 0) {
            *out = NULL;
        } else {
            *out = wmem_strndup(wmem_file_scope(), (const char *)*pp, slen);
        }
    }
    *pp += slen;
    return true;
}

static bool
tls_app_layer_lookup_handoff(const uint8_t *data, size_t data_len,
                             const uint8_t client_random[32],
                             char **encapsulation,
                             char **app_protocol,
                             char **websocket_extensions)
{
    unsigned n, i;
    const uint8_t *p, *end;

    if (!data || !client_random || data_len < TLS_APP_LAYER_HDR_LEN) {
        return false;
    }
    if (pntohu32(data) != TLS_APP_LAYER_MAGIC ||
        data[4] != TLS_APP_LAYER_VERSION) {
        return false;
    }
    n = data[5];
    p = data + TLS_APP_LAYER_HDR_LEN;
    end = data + data_len;

    for (i = 0; i < n; i++) {
        char *enc = NULL, *app = NULL, *ext = NULL;

        if (p + 32 > end) {
            return false;
        }
        if (memcmp(p, client_random, 32) != 0) {
            p += 32;
            if (!tls_app_layer_read_string(&p, end, NULL) ||
                !tls_app_layer_read_string(&p, end, NULL) ||
                !tls_app_layer_read_string(&p, end, NULL)) {
                return false;
            }
            continue;
        }
        p += 32;
        if (!tls_app_layer_read_string(&p, end, &enc) ||
            !tls_app_layer_read_string(&p, end, &app) ||
            !tls_app_layer_read_string(&p, end, &ext)) {
            return false;
        }
        if (encapsulation) {
            *encapsulation = enc;
        }
        if (app_protocol) {
            *app_protocol = app;
        }
        if (websocket_extensions) {
            *websocket_extensions = ext;
        }
        return enc || app || ext;
    }
    return false;
}

static void
tls_packet_state_apply_tlsa(SslDecryptSession *ssl, wtap_block_t block,
                            packet_info *pinfo,
                            const uint8_t client_random[32])
{
    unsigned idx;
    binary_optdata_t opt;
    char *enc = NULL, *app = NULL, *ext = NULL;
    conversation_t *conv;

    if (!ssl || !block || !pinfo || !client_random) {
        return;
    }

    for (idx = 0;
         wtap_block_get_nth_custom_binary_option_value(block, OPT_CUSTOM_BIN_COPY,
                 PEN_WS_TLS_PACKET_STATE, idx, &opt) == WTAP_OPTTYPE_SUCCESS;
         idx++) {
        if (tls_app_layer_lookup_handoff((const uint8_t *)opt.custom_data,
                                         opt.custom_data_len, client_random,
                                         &enc, &app, &ext)) {
            break;
        }
    }
    if (!enc && !app && !ext) {
        for (idx = 0;
             wtap_block_get_nth_custom_binary_option_value(block, OPT_CUSTOM_BIN_NO_COPY,
                     PEN_WS_TLS_PACKET_STATE, idx, &opt) == WTAP_OPTTYPE_SUCCESS;
             idx++) {
            if (tls_app_layer_lookup_handoff((const uint8_t *)opt.custom_data,
                                             opt.custom_data_len, client_random,
                                             &enc, &app, &ext)) {
                break;
            }
        }
    }
    if (!enc && !app && !ext) {
        return;
    }

    conv = find_or_create_conversation(pinfo);
    tls_apply_app_layer_handoff(ssl, conv, (uint16_t)ssl->session.srv_port,
                                enc, app, ext);
}

bool
tls_packet_state_try_bootstrap(SslDecryptSession *ssl, wtap_block_t block,
                               ssl_master_key_map_t *mk_map,
                               packet_info *pinfo)
{
    unsigned idx;
    binary_optdata_t opt;
    uint8_t client_random[32];
    uint8_t direction = TLS_PACKET_STATE_DIR_C2S;
    bool found = false;

    if (!ssl || !block || !mk_map) {
        return false;
    }

    /* Already bootstrapped or handshake observed. */
    if ((ssl->state & SSL_CLIENT_RANDOM) && (ssl->client || ssl->server)) {
        return true;
    }

    for (idx = 0;
         wtap_block_get_nth_custom_binary_option_value(block, OPT_CUSTOM_BIN_COPY,
                 PEN_WS_TLS_PACKET_STATE, idx, &opt) == WTAP_OPTTYPE_SUCCESS;
         idx++) {
        if (tls_packet_state_first_entry((const uint8_t *)opt.custom_data,
                                        opt.custom_data_len,
                                        client_random, &direction)) {
            found = true;
            break;
        }
    }
    if (!found) {
        for (idx = 0;
             wtap_block_get_nth_custom_binary_option_value(block, OPT_CUSTOM_BIN_NO_COPY,
                     PEN_WS_TLS_PACKET_STATE, idx, &opt) == WTAP_OPTTYPE_SUCCESS;
             idx++) {
            if (tls_packet_state_first_entry((const uint8_t *)opt.custom_data,
                                            opt.custom_data_len,
                                            client_random, &direction)) {
                found = true;
                break;
            }
        }
    }
    if (!found) {
        return false;
    }

    if (pinfo) {
        /* TLSP direction is relative to the TLS client identified by client_random. */
        if (direction == TLS_PACKET_STATE_DIR_S2C) {
            ssl_set_server(&ssl->session, &pinfo->src, pinfo->ptype, pinfo->srcport);
        } else {
            ssl_set_server(&ssl->session, &pinfo->dst, pinfo->ptype, pinfo->destport);
        }
    }

    if (!tls_packet_state_bootstrap_tls13(ssl, client_random, mk_map)) {
        return false;
    }

    tls_packet_state_apply_tlsa(ssl, block, pinfo, client_random);
    return true;
}

static void
tls_packet_state_append_secret_line(GString *keylist, StringInfo *client_random,
                                    StringInfo *secret, const char *label)
{
    unsigned i;

    g_string_append(keylist, label);
    for (i = 0; i < client_random->data_len; i++) {
        g_string_append_printf(keylist, "%.2x", client_random->data[i]);
    }
    g_string_append_c(keylist, ' ');
    for (i = 0; i < secret->data_len; i++) {
        g_string_append_printf(keylist, "%.2x", secret->data[i]);
    }
    g_string_append_c(keylist, '\n');
}

wtap_block_t
tls_packet_state_create_tlsk_dsb(void)
{
    ssl_master_key_map_t *mk_map;
    GString *keylist;
    GHashTableIter iter;
    void *key, *value;
    wtap_block_t block;
    wtapng_dsb_mandatory_t *dsb;

    mk_map = tls_get_master_key_map(false);
    if (!mk_map || !mk_map->used_crandom) {
        return NULL;
    }

    keylist = g_string_new(NULL);
    g_hash_table_iter_init(&iter, mk_map->used_crandom);
    while (g_hash_table_iter_next(&iter, &key, NULL)) {
        if ((value = g_hash_table_lookup(mk_map->crandom, key))) {
            tls_packet_state_append_secret_line(keylist, (StringInfo *)key,
                                                (StringInfo *)value, "CLIENT_RANDOM ");
        }
        if ((value = g_hash_table_lookup(mk_map->tls13_client_early, key))) {
            tls_packet_state_append_secret_line(keylist, (StringInfo *)key,
                                                (StringInfo *)value, "CLIENT_EARLY_TRAFFIC_SECRET ");
        }
        if ((value = g_hash_table_lookup(mk_map->tls13_client_handshake, key))) {
            tls_packet_state_append_secret_line(keylist, (StringInfo *)key,
                                                (StringInfo *)value, "CLIENT_HANDSHAKE_TRAFFIC_SECRET ");
        }
        if ((value = g_hash_table_lookup(mk_map->tls13_server_handshake, key))) {
            tls_packet_state_append_secret_line(keylist, (StringInfo *)key,
                                                (StringInfo *)value, "SERVER_HANDSHAKE_TRAFFIC_SECRET ");
        }
        if ((value = g_hash_table_lookup(mk_map->tls13_server_appdata, key))) {
            tls_packet_state_append_secret_line(keylist, (StringInfo *)key,
                                                (StringInfo *)value, "SERVER_TRAFFIC_SECRET_0 ");
        }
        if ((value = g_hash_table_lookup(mk_map->tls13_client_appdata, key))) {
            tls_packet_state_append_secret_line(keylist, (StringInfo *)key,
                                                (StringInfo *)value, "CLIENT_TRAFFIC_SECRET_0 ");
        }
        if ((value = g_hash_table_lookup(mk_map->tls13_early_exporter, key))) {
            tls_packet_state_append_secret_line(keylist, (StringInfo *)key,
                                                (StringInfo *)value, "EARLY_EXPORTER_SECRET ");
        }
        if ((value = g_hash_table_lookup(mk_map->tls13_exporter, key))) {
            tls_packet_state_append_secret_line(keylist, (StringInfo *)key,
                                                (StringInfo *)value, "EXPORTER_SECRET ");
        }
    }

    if (keylist->len == 0) {
        g_string_free(keylist, TRUE);
        return NULL;
    }

    block = wtap_block_create(WTAP_BLOCK_DECRYPTION_SECRETS);
    dsb = (wtapng_dsb_mandatory_t *)wtap_block_get_mandatory_data(block);
    dsb->secrets_type = SECRETS_TYPE_TLS;
    dsb->secrets_len = (unsigned)keylist->len;
    dsb->secrets_data = (uint8_t *)g_string_free(keylist, FALSE);
    return block;
}

GArray *
tls_packet_state_filter_dsbs_for_export(wtap *wth)
{
    GArray *out;
    unsigned i, n;
    bool have_tlsk = false;
    wtap_block_t tlsk;

    out = g_array_new(FALSE, FALSE, sizeof(wtap_block_t));
    n = wth ? wtap_file_get_num_dsbs(wth) : 0;
    for (i = 0; i < n; i++) {
        wtap_block_t src = wtap_file_get_dsb(wth, i);
        wtapng_dsb_mandatory_t *dsb;

        if (!src) {
            continue;
        }
        dsb = (wtapng_dsb_mandatory_t *)wtap_block_get_mandatory_data(src);
        if (!dsb) {
            continue;
        }
        if (dsb->secrets_type == SECRETS_TYPE_TLS_CHECKPOINT) {
            continue; /* strip TLSC */
        }
        if (dsb->secrets_type == SECRETS_TYPE_TLS) {
            have_tlsk = true;
        }
        {
            wtap_block_t copy = wtap_block_make_copy(src);
            g_array_append_val(out, copy);
        }
    }

    if (!have_tlsk) {
        tlsk = tls_packet_state_create_tlsk_dsb();
        if (tlsk) {
            g_array_append_val(out, tlsk);
        }
    }
    return out;
}
