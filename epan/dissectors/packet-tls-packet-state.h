/** @file
 *
 * Per-packet TLS decryption state (capture during decrypt, EPB export/import).
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __PACKET_TLS_PACKET_STATE_H__
#define __PACKET_TLS_PACKET_STATE_H__

#include "ws_symbol_export.h"
#include <epan/packet.h>
#include <wiretap/wtap.h>
#include <wiretap/pcapng-tls-packet-state.h>

#include "packet-tls-utils.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Forget all recorded per-packet TLS state (capture file close / TLS cleanup).
 */
WS_DLL_PUBLIC void tls_packet_state_reset(void);

/**
 * Record a successfully decrypted TLS record for later sparse export.
 * @p record_seq is the sequence used for AEAD (before post-decrypt increment).
 * @p frame_offset is the absolute offset of the ciphertext in the frame.
 * @p from_server true if the record was sent by the TLS server.
 */
WS_DLL_PUBLIC void tls_packet_state_record(packet_info *pinfo, uint32_t frame_offset,
                             bool from_server, uint64_t record_seq,
                             const uint8_t client_random[32]);

/**
 * Append a TLSP custom binary EPB option for @p frame_num onto @p block.
 * @return true if an option was added.
 */
WS_DLL_PUBLIC bool tls_packet_state_attach_to_block(wtap_block_t block, uint32_t frame_num);

/**
 * If @p block carries TLSP state matching @p frame_offset and @p from_server,
 * return that record sequence (and optionally the bound client_random).
 */
WS_DLL_PUBLIC bool tls_packet_state_lookup_seq(wtap_block_t block, uint32_t frame_offset,
                                 bool from_server, uint64_t *record_seq,
                                 uint8_t client_random_out[32]);

/**
 * If @p block has any TLSP option and @p ssl is not yet ready to decrypt,
 * bootstrap a TLS 1.3 session from TLSK secrets keyed by the TLSP
 * client_random (cipher inferred from secret length / trial).
 * When @p pinfo is provided, also set the TLS server endpoint from the
 * first TLSP entry's direction so AEAD picks the correct decoder.
 * @return true if the session was (or already is) ready for decrypt.
 */
WS_DLL_PUBLIC bool tls_packet_state_try_bootstrap(SslDecryptSession *ssl, wtap_block_t block,
                                    ssl_master_key_map_t *mk_map,
                                    packet_info *pinfo);

/**
 * Build a TLSK (NSS keylog) DSB block from sessions used during this capture
 * (same content as Export TLS Session Keys). Caller owns the block.
 * @return NULL if no secrets to export.
 */
WS_DLL_PUBLIC wtap_block_t tls_packet_state_create_tlsk_dsb(void);

/**
 * Filter DSBs for sparse export: drop TLSC, keep others, ensure a TLSK DSB
 * exists (synthesized from used sessions if needed).
 * @return a new GArray of wtap_block_t for dsbs_initial (may be empty), or
 *         NULL to mean "use default growing DSBs" (should not happen when
 *         export_tls_packet_state is set — always returns an array).
 */
WS_DLL_PUBLIC GArray *tls_packet_state_filter_dsbs_for_export(wtap *wth);

#ifdef __cplusplus
}
#endif

#endif /* __PACKET_TLS_PACKET_STATE_H__ */
