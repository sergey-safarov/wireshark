/** @file
 *
 * SRTP/SRTCP AES-CM decryption helpers (RFC 3711).
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __SRTPDECRYPT_H__
#define __SRTPDECRYPT_H__

#include <wireshark.h>
#include <epan/wmem_scopes.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SRTPDECRYPT_AES_CM_128_KEY_LEN   16
#define SRTPDECRYPT_AES_CM_SALT_LEN      14
#define SRTPDECRYPT_AES_CM_SESSION_SALT  14
#define SRTPDECRYPT_HMAC_SHA1_KEY_LEN    20

/** Opaque per-direction AES-CM SRTP context (session keys + ROC state). */
typedef struct srtpdecrypt_ctx srtpdecrypt_ctx_t;

/**
 * Create an AES-CM SRTP decrypt context from master key and salt.
 *
 * @param master_key 16-byte master key
 * @param master_key_len key length (must be 16 for AES-128-CM)
 * @param master_salt 14-byte master salt
 * @param master_salt_len salt length (must be 14)
 * @param auth_tag_len authentication tag length in bytes (10 or 4)
 * @param scope allocator for the context (typically wmem_file_scope())
 * @return new context or NULL on failure
 */
WS_DLL_PUBLIC srtpdecrypt_ctx_t *
srtpdecrypt_ctx_new(const uint8_t *master_key, unsigned master_key_len,
                    const uint8_t *master_salt, unsigned master_salt_len,
                    unsigned auth_tag_len, wmem_allocator_t *scope);

/**
 * Decrypt an SRTP packet in place into a newly allocated buffer.
 *
 * Input is a full RTP packet (header + encrypted payload [+ MKI] + auth tag).
 * On success, *out_len is the clear RTP packet length (header + clear payload,
 * without MKI/auth tag). Caller owns *out via the provided scope.
 *
 * @param ctx decrypt context (ROC updated on success)
 * @param data encrypted SRTP packet
 * @param data_len length of data
 * @param mki_len MKI length (usually 0)
 * @param out receives pointer to cleartext RTP packet
 * @param out_len receives cleartext length
 * @param scope allocator for *out
 * @return true on successful decrypt (and optional auth check)
 */
WS_DLL_PUBLIC bool
srtpdecrypt_decrypt_rtp(srtpdecrypt_ctx_t *ctx,
                        const uint8_t *data, unsigned data_len,
                        unsigned mki_len,
                        uint8_t **out, unsigned *out_len,
                        wmem_allocator_t *scope);

/**
 * Decrypt an SRTCP packet similarly to srtpdecrypt_decrypt_rtp().
 */
WS_DLL_PUBLIC bool
srtpdecrypt_decrypt_rtcp(srtpdecrypt_ctx_t *ctx,
                         const uint8_t *data, unsigned data_len,
                         unsigned mki_len,
                         uint8_t **out, unsigned *out_len,
                         wmem_allocator_t *scope);

#ifdef __cplusplus
}
#endif

#endif /* __SRTPDECRYPT_H__ */
