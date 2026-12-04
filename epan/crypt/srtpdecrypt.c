/* srtpdecrypt.c
 *
 * SRTP/SRTCP AES-CM decryption (RFC 3711).
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <string.h>
#include <wsutil/wsgcrypt.h>
#include <epan/wmem_scopes.h>

#include "srtpdecrypt.h"

#define SRTP_LABEL_ENCRYPTION   0x00
#define SRTP_LABEL_AUTHENTICATION 0x01
#define SRTP_LABEL_SALTING      0x02

#define SRTCP_E_BIT             0x80000000U

struct srtpdecrypt_ssrc_state {
	uint32_t ssrc;
	uint32_t roc;
	uint16_t s_l;
	bool     initialized;
};

struct srtpdecrypt_ctx {
	uint8_t  session_key[SRTPDECRYPT_AES_CM_128_KEY_LEN];
	uint8_t  session_salt[SRTPDECRYPT_AES_CM_SESSION_SALT];
	uint8_t  session_auth_key[SRTPDECRYPT_HMAC_SHA1_KEY_LEN];
	unsigned auth_tag_len;
	/* Simple ROC state keyed by SSRC (file-scoped list). */
	wmem_list_t *ssrc_states;
	wmem_allocator_t *scope;
};

static bool
aes_encrypt_block(const uint8_t *key, const uint8_t iv[16], uint8_t out[16])
{
	gcry_cipher_hd_t hd;
	gcry_error_t err;

	err = gcry_cipher_open(&hd, GCRY_CIPHER_AES128, GCRY_CIPHER_MODE_ECB, 0);
	if (err) {
		return false;
	}
	err = gcry_cipher_setkey(hd, key, SRTPDECRYPT_AES_CM_128_KEY_LEN);
	if (err) {
		gcry_cipher_close(hd);
		return false;
	}
	err = gcry_cipher_encrypt(hd, out, 16, iv, 16);
	gcry_cipher_close(hd);
	return err == 0;
}

/* RFC 3711 AES-CM PRF / key derivation (key_derivation_rate = 0). */
static bool
srtp_kdf(const uint8_t *master_key, const uint8_t *master_salt,
	 uint8_t label, uint8_t *out, unsigned out_len)
{
	uint8_t x[16];
	uint8_t tmp[16];
	unsigned generated = 0;
	unsigned counter = 0;

	/* IV = (master_salt || 0x00 0x00) XOR (label || 0^7 || counter) with
	 * key_id = label || 0x00*6, x = key_id * 2^16 (RFC 3711 §4.3.1/4.3.3). */
	memset(x, 0, sizeof(x));
	memcpy(x, master_salt, SRTPDECRYPT_AES_CM_SALT_LEN);
	x[7] ^= label;

	while (generated < out_len) {
		uint8_t iv[16];
		unsigned n;

		memcpy(iv, x, 16);
		iv[14] ^= (uint8_t)((counter >> 8) & 0xff);
		iv[15] ^= (uint8_t)(counter & 0xff);

		if (!aes_encrypt_block(master_key, iv, tmp)) {
			return false;
		}
		n = out_len - generated;
		if (n > 16) {
			n = 16;
		}
		memcpy(out + generated, tmp, n);
		generated += n;
		counter++;
	}
	return true;
}

static bool
aes_cm_crypt(const uint8_t *session_key, const uint8_t *session_salt,
	     uint32_t ssrc, uint32_t roc, uint16_t seq,
	     uint8_t *data, unsigned data_len)
{
	uint8_t iv[16];
	uint8_t keystream[16];
	unsigned offset = 0;
	unsigned counter = 0;
	gcry_cipher_hd_t hd;
	gcry_error_t err;

	/* IV = (k_s * 2^16) XOR (SSRC * 2^64) XOR (i * 2^16), i = ROC||SEQ */
	memset(iv, 0, sizeof(iv));
	memcpy(iv, session_salt, SRTPDECRYPT_AES_CM_SESSION_SALT);
	iv[4]  ^= (uint8_t)((ssrc >> 24) & 0xff);
	iv[5]  ^= (uint8_t)((ssrc >> 16) & 0xff);
	iv[6]  ^= (uint8_t)((ssrc >> 8) & 0xff);
	iv[7]  ^= (uint8_t)(ssrc & 0xff);
	iv[8]  ^= (uint8_t)((roc >> 24) & 0xff);
	iv[9]  ^= (uint8_t)((roc >> 16) & 0xff);
	iv[10] ^= (uint8_t)((roc >> 8) & 0xff);
	iv[11] ^= (uint8_t)(roc & 0xff);
	iv[12] ^= (uint8_t)((seq >> 8) & 0xff);
	iv[13] ^= (uint8_t)(seq & 0xff);

	err = gcry_cipher_open(&hd, GCRY_CIPHER_AES128, GCRY_CIPHER_MODE_ECB, 0);
	if (err) {
		return false;
	}
	err = gcry_cipher_setkey(hd, session_key, SRTPDECRYPT_AES_CM_128_KEY_LEN);
	if (err) {
		gcry_cipher_close(hd);
		return false;
	}

	while (offset < data_len) {
		uint8_t ctr_iv[16];
		unsigned n;
		unsigned i;

		memcpy(ctr_iv, iv, 16);
		ctr_iv[14] ^= (uint8_t)((counter >> 8) & 0xff);
		ctr_iv[15] ^= (uint8_t)(counter & 0xff);

		err = gcry_cipher_encrypt(hd, keystream, 16, ctr_iv, 16);
		if (err) {
			gcry_cipher_close(hd);
			return false;
		}

		n = data_len - offset;
		if (n > 16) {
			n = 16;
		}
		for (i = 0; i < n; i++) {
			data[offset + i] ^= keystream[i];
		}
		offset += n;
		counter++;
	}

	gcry_cipher_close(hd);
	return true;
}

static struct srtpdecrypt_ssrc_state *
find_or_add_ssrc_state(srtpdecrypt_ctx_t *ctx, uint32_t ssrc)
{
	wmem_list_frame_t *frame;
	struct srtpdecrypt_ssrc_state *st;

	for (frame = wmem_list_head(ctx->ssrc_states); frame;
	     frame = wmem_list_frame_next(frame)) {
		st = (struct srtpdecrypt_ssrc_state *)wmem_list_frame_data(frame);
		if (st->ssrc == ssrc) {
			return st;
		}
	}

	st = wmem_new0(ctx->scope, struct srtpdecrypt_ssrc_state);
	st->ssrc = ssrc;
	wmem_list_append(ctx->ssrc_states, st);
	return st;
}

/* Estimate ROC from SEQ using the algorithm in RFC 3711 Appendix A. */
static uint32_t
estimate_roc(struct srtpdecrypt_ssrc_state *st, uint16_t seq)
{
	uint32_t roc;
	uint16_t s_l;

	if (!st->initialized) {
		return 0;
	}

	roc = st->roc;
	s_l = st->s_l;

	if (s_l < 32768) {
		if (seq - s_l > 32768) {
			roc = st->roc - 1;
		}
	} else {
		if (s_l - 32768 > seq) {
			roc = st->roc + 1;
		}
	}
	return roc;
}

static void
update_roc(struct srtpdecrypt_ssrc_state *st, uint16_t seq, uint32_t roc)
{
	if (!st->initialized) {
		st->roc = roc;
		st->s_l = seq;
		st->initialized = true;
		return;
	}
	if (roc > st->roc || (roc == st->roc && seq > st->s_l)) {
		st->roc = roc;
		st->s_l = seq;
	}
}

static bool
verify_auth_rtp(srtpdecrypt_ctx_t *ctx, const uint8_t *packet,
		unsigned auth_data_len, uint32_t roc, const uint8_t *tag)
{
	uint8_t digest[20];
	uint8_t roc_be[4];
	gcry_md_hd_t hd;
	gcry_error_t err;
	uint8_t *hash;

	if (ctx->auth_tag_len == 0) {
		return true;
	}

	err = gcry_md_open(&hd, GCRY_MD_SHA1, GCRY_MD_FLAG_HMAC);
	if (err) {
		return false;
	}
	err = gcry_md_setkey(hd, ctx->session_auth_key, SRTPDECRYPT_HMAC_SHA1_KEY_LEN);
	if (err) {
		gcry_md_close(hd);
		return false;
	}

	gcry_md_write(hd, packet, auth_data_len);
	roc_be[0] = (uint8_t)((roc >> 24) & 0xff);
	roc_be[1] = (uint8_t)((roc >> 16) & 0xff);
	roc_be[2] = (uint8_t)((roc >> 8) & 0xff);
	roc_be[3] = (uint8_t)(roc & 0xff);
	gcry_md_write(hd, roc_be, 4);
	hash = gcry_md_read(hd, GCRY_MD_SHA1);
	memcpy(digest, hash, sizeof(digest));
	gcry_md_close(hd);

	return memcmp(digest, tag, ctx->auth_tag_len) == 0;
}

srtpdecrypt_ctx_t *
srtpdecrypt_ctx_new(const uint8_t *master_key, unsigned master_key_len,
		    const uint8_t *master_salt, unsigned master_salt_len,
		    unsigned auth_tag_len, wmem_allocator_t *scope)
{
	srtpdecrypt_ctx_t *ctx;

	if (!master_key || master_key_len != SRTPDECRYPT_AES_CM_128_KEY_LEN ||
	    !master_salt || master_salt_len != SRTPDECRYPT_AES_CM_SALT_LEN ||
	    !scope) {
		return NULL;
	}

	ctx = wmem_new0(scope, srtpdecrypt_ctx_t);
	ctx->scope = scope;
	ctx->auth_tag_len = auth_tag_len;
	ctx->ssrc_states = wmem_list_new(scope);

	if (!srtp_kdf(master_key, master_salt, SRTP_LABEL_ENCRYPTION,
		      ctx->session_key, sizeof(ctx->session_key)) ||
	    !srtp_kdf(master_key, master_salt, SRTP_LABEL_AUTHENTICATION,
		      ctx->session_auth_key, sizeof(ctx->session_auth_key)) ||
	    !srtp_kdf(master_key, master_salt, SRTP_LABEL_SALTING,
		      ctx->session_salt, sizeof(ctx->session_salt))) {
		return NULL;
	}

	return ctx;
}

bool
srtpdecrypt_decrypt_rtp(srtpdecrypt_ctx_t *ctx,
			const uint8_t *data, unsigned data_len,
			unsigned mki_len,
			uint8_t **out, unsigned *out_len,
			wmem_allocator_t *scope)
{
	unsigned header_len;
	unsigned trailer_len;
	unsigned cipher_len;
	uint32_t ssrc;
	uint16_t seq;
	uint32_t roc;
	struct srtpdecrypt_ssrc_state *st;
	uint8_t *plain;
	const uint8_t *tag;

	if (!ctx || !data || !out || !out_len || !scope) {
		return false;
	}
	if (data_len < 12) {
		return false;
	}
	if ((data[0] >> 6) != 2) {
		return false;
	}

	header_len = 12 + ((data[0] & 0x0f) * 4);
	if (data[0] & 0x10) {
		/* extension */
		unsigned ext_len;
		if (data_len < header_len + 4) {
			return false;
		}
		ext_len = ((unsigned)data[header_len + 2] << 8) | data[header_len + 3];
		header_len += 4 + ext_len * 4;
	}

	trailer_len = mki_len + ctx->auth_tag_len;
	if (data_len < header_len + trailer_len) {
		return false;
	}

	cipher_len = data_len - header_len - trailer_len;
	seq = ((uint16_t)data[2] << 8) | data[3];
	ssrc = ((uint32_t)data[8] << 24) | ((uint32_t)data[9] << 16) |
	       ((uint32_t)data[10] << 8) | data[11];

	st = find_or_add_ssrc_state(ctx, ssrc);
	roc = estimate_roc(st, seq);
	tag = data + data_len - ctx->auth_tag_len;

	if (ctx->auth_tag_len > 0) {
		if (!verify_auth_rtp(ctx, data, data_len - ctx->auth_tag_len - mki_len,
				     roc, tag)) {
			/* Try adjacent ROC values once for first packets / wrap. */
			bool ok = false;
			uint32_t try_roc;
			for (try_roc = roc - 1; try_roc != roc + 2; try_roc++) {
				if (try_roc == roc) {
					continue;
				}
				if (verify_auth_rtp(ctx, data, data_len - ctx->auth_tag_len - mki_len,
						    try_roc, tag)) {
					roc = try_roc;
					ok = true;
					break;
				}
			}
			if (!ok) {
				return false;
			}
		}
	}

	plain = (uint8_t *)wmem_alloc(scope, header_len + cipher_len);
	memcpy(plain, data, header_len + cipher_len);

	if (cipher_len > 0) {
		if (!aes_cm_crypt(ctx->session_key, ctx->session_salt,
				  ssrc, roc, seq, plain + header_len, cipher_len)) {
			return false;
		}
	}

	update_roc(st, seq, roc);
	*out = plain;
	*out_len = header_len + cipher_len;
	return true;
}

bool
srtpdecrypt_decrypt_rtcp(srtpdecrypt_ctx_t *ctx,
			 const uint8_t *data, unsigned data_len,
			 unsigned mki_len,
			 uint8_t **out, unsigned *out_len,
			 wmem_allocator_t *scope)
{
	unsigned trailer_len;
	unsigned idx_offset;
	uint32_t srtcp_index;
	uint32_t ssrc;
	uint8_t *plain;
	unsigned cipher_start = 8;
	unsigned cipher_len;
	uint8_t iv[16];
	uint8_t keystream[16];
	unsigned offset;
	unsigned counter;
	gcry_cipher_hd_t hd;
	gcry_error_t err;
	uint8_t digest[20];
	gcry_md_hd_t md;
	uint8_t *hash;

	if (!ctx || !data || !out || !out_len || !scope) {
		return false;
	}
	/* SRTCP: RTCP header(>=8) + encrypted body + SRTCP index(4) + MKI + tag */
	trailer_len = 4 + mki_len + ctx->auth_tag_len;
	if (data_len < 8 + trailer_len) {
		return false;
	}

	idx_offset = data_len - trailer_len;
	srtcp_index = ((uint32_t)data[idx_offset] << 24) |
		      ((uint32_t)data[idx_offset + 1] << 16) |
		      ((uint32_t)data[idx_offset + 2] << 8) |
		      data[idx_offset + 3];

	ssrc = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
	       ((uint32_t)data[6] << 8) | data[7];

	if (ctx->auth_tag_len > 0) {
		err = gcry_md_open(&md, GCRY_MD_SHA1, GCRY_MD_FLAG_HMAC);
		if (err) {
			return false;
		}
		err = gcry_md_setkey(md, ctx->session_auth_key, SRTPDECRYPT_HMAC_SHA1_KEY_LEN);
		if (err) {
			gcry_md_close(md);
			return false;
		}
		gcry_md_write(md, data, data_len - ctx->auth_tag_len - mki_len);
		hash = gcry_md_read(md, GCRY_MD_SHA1);
		memcpy(digest, hash, sizeof(digest));
		gcry_md_close(md);
		if (memcmp(digest, data + data_len - ctx->auth_tag_len, ctx->auth_tag_len) != 0) {
			return false;
		}
	}

	plain = (uint8_t *)wmem_alloc(scope, idx_offset);
	memcpy(plain, data, idx_offset);

	if (srtcp_index & SRTCP_E_BIT) {
		uint32_t idx = srtcp_index & ~SRTCP_E_BIT;

		cipher_len = idx_offset - cipher_start;
		memset(iv, 0, sizeof(iv));
		memcpy(iv, ctx->session_salt, SRTPDECRYPT_AES_CM_SESSION_SALT);
		iv[4]  ^= (uint8_t)((ssrc >> 24) & 0xff);
		iv[5]  ^= (uint8_t)((ssrc >> 16) & 0xff);
		iv[6]  ^= (uint8_t)((ssrc >> 8) & 0xff);
		iv[7]  ^= (uint8_t)(ssrc & 0xff);
		/* S * 2^16 occupies bytes 10-13 (RFC 3711 §4.1). */
		iv[10] ^= (uint8_t)((idx >> 24) & 0xff);
		iv[11] ^= (uint8_t)((idx >> 16) & 0xff);
		iv[12] ^= (uint8_t)((idx >> 8) & 0xff);
		iv[13] ^= (uint8_t)(idx & 0xff);

		err = gcry_cipher_open(&hd, GCRY_CIPHER_AES128, GCRY_CIPHER_MODE_ECB, 0);
		if (err) {
			return false;
		}
		err = gcry_cipher_setkey(hd, ctx->session_key, SRTPDECRYPT_AES_CM_128_KEY_LEN);
		if (err) {
			gcry_cipher_close(hd);
			return false;
		}

		offset = 0;
		counter = 0;
		while (offset < cipher_len) {
			uint8_t ctr_iv[16];
			unsigned n;
			unsigned i;

			memcpy(ctr_iv, iv, 16);
			ctr_iv[14] ^= (uint8_t)((counter >> 8) & 0xff);
			ctr_iv[15] ^= (uint8_t)(counter & 0xff);
			err = gcry_cipher_encrypt(hd, keystream, 16, ctr_iv, 16);
			if (err) {
				gcry_cipher_close(hd);
				return false;
			}
			n = cipher_len - offset;
			if (n > 16) {
				n = 16;
			}
			for (i = 0; i < n; i++) {
				plain[cipher_start + offset + i] ^= keystream[i];
			}
			offset += n;
			counter++;
		}
		gcry_cipher_close(hd);
	}

	*out = plain;
	*out_len = idx_offset;
	return true;
}
