/** @file
 *
 * pcapng EPB custom option layout for per-packet TLS decryption state (TLSP).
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

#ifdef __cplusplus
}
#endif

#endif /* __PCAPNG_TLS_PACKET_STATE_H__ */
