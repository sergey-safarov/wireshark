/** @file
 *
 * pcapng EPB custom option layouts for per-packet TLS decryption state
 * (TLSP) and optional app-layer handoff (TLSA).
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __PCAPNG_TLS_PACKET_STATE_H__
#define __PCAPNG_TLS_PACKET_STATE_H__

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Provisional Private Enterprise Number for Wireshark TLS packet-state
 * custom EPB options. Not an IANA assignment; documented with the format.
 * Both TLSP and TLSA use this PEN; payloads are distinguished by magic.
 */
#define PEN_WS_TLS_PACKET_STATE         64765u

/* Magic and version inside the custom binary option payload. */
#define TLS_PACKET_STATE_MAGIC          0x544C5350u  /* 'TLSP' */
#define TLS_PACKET_STATE_VERSION        1u

#define TLS_PACKET_STATE_DIR_C2S        0u
#define TLS_PACKET_STATE_DIR_S2C        1u

/*
 * Packed on-wire record entry (big-endian multi-byte fields):
 *   frame_offset  u32  — absolute offset of TLS ciphertext in the frame
 *   direction     u8   — 0=client-to-server, 1=server-to-client
 *   record_seq    u64  — AEAD record sequence used for this record
 *   client_random 32   — ClientHello random (TLSK binding)
 *
 * Blob header:
 *   magic     u32 BE = 'TLSP'
 *   version   u8  = 1
 *   n_records u8
 *   entries[n_records]
 */
#define TLS_PACKET_STATE_HDR_LEN        6u
#define TLS_PACKET_STATE_ENTRY_LEN      (4u + 1u + 8u + 32u)

/*
 * Optional app-layer handoff (TLSA) on the same EPB / PEN.
 * Carries encapsulation / app_protocol / websocket_extensions only —
 * never record sequence (that remains TLSP / TLSC).
 *
 * Blob:
 *   magic       u32 BE = 'TLSA'
 *   version     u8  = 1
 *   n_sessions  u8
 *   each session:
 *     client_random 32
 *     encapsulation         u16 BE length + UTF-8 bytes (0 = absent)
 *     app_protocol          u16 BE length + UTF-8 bytes
 *     websocket_extensions  u16 BE length + UTF-8 bytes
 */
#define TLS_APP_LAYER_MAGIC             0x544C5341u  /* 'TLSA' */
#define TLS_APP_LAYER_VERSION           1u
#define TLS_APP_LAYER_HDR_LEN           6u

#ifdef __cplusplus
}
#endif

#endif /* __PCAPNG_TLS_PACKET_STATE_H__ */
