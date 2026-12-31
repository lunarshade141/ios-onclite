/*
 * Self-contained WPA2-PSK cryptography: SHA-1, HMAC-SHA1, PBKDF2-HMAC-SHA1,
 * IEEE 802.11 PRF-SHA1, and RFC 3394 AES-128 Key Unwrap.
 * Adapted directly from ios-topaz patch 0129 (zero corecrypto dependency).
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef KERNEL
#include <libkern/libkern.h>
#else
#include <string.h>
#endif

#include "onclite_wcnss_crypto.h"

struct wcnss_sha1 {
	uint32_t h[5];
	uint64_t n;
	uint8_t  b[64];
	uint32_t bl;
};

static inline uint32_t
rol32(uint32_t v, int s)
{
	return (v << s) | (v >> (32 - s));
}

static void
sha1_block(struct wcnss_sha1 *c, const uint8_t *p)
{
	uint32_t w[80], a = c->h[0], b = c->h[1], d = c->h[2], e = c->h[3], f = c->h[4];
	for (int i = 0; i < 16; i++) {
		w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
		       ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
	}
	for (int i = 16; i < 80; i++) {
		w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
	}
	for (int i = 0; i < 80; i++) {
		uint32_t k, x;
		if (i < 20) {
			x = (b & d) | (~b & e); k = 0x5a827999u;
		} else if (i < 40) {
			x = b ^ d ^ e; k = 0x6ed9eba1u;
		} else if (i < 60) {
			x = (b & d) | (b & e) | (d & e); k = 0x8f1bbcdcu;
		} else {
			x = b ^ d ^ e; k = 0xca62c1d6u;
		}
		uint32_t t = rol32(a, 5) + x + f + k + w[i];
		f = e; e = d; d = rol32(b, 30); b = a; a = t;
	}
	c->h[0] += a; c->h[1] += b; c->h[2] += d; c->h[3] += e; c->h[4] += f;
}

static void
sha1_init(struct wcnss_sha1 *c)
{
	c->h[0] = 0x67452301u; c->h[1] = 0xefcdab89u; c->h[2] = 0x98badcfeu;
	c->h[3] = 0x10325476u; c->h[4] = 0xc3d2e1f0u;
	c->n = 0;
	c->bl = 0;
}

static void
sha1_update(struct wcnss_sha1 *c, const uint8_t *p, size_t len)
{
	c->n += len;
	while (len > 0) {
		uint32_t take = (uint32_t)((64u - c->bl) < len ? (64u - c->bl) : len);
		memcpy(c->b + c->bl, p, take);
		c->bl += take;
		p += take;
		len -= take;
		if (c->bl == 64u) {
			sha1_block(c, c->b);
			c->bl = 0;
		}
	}
}

static void
sha1_final(struct wcnss_sha1 *c, uint8_t out[20])
{
	uint64_t bits = c->n * 8u;
	uint8_t pad = 0x80u, z = 0, l[8];
	sha1_update(c, &pad, 1);
	while (c->bl != 56u) {
		sha1_update(c, &z, 1);
	}
	for (int i = 0; i < 8; i++) {
		l[i] = (uint8_t)(bits >> (56 - 8 * i));
	}
	sha1_update(c, l, 8);
	for (int i = 0; i < 5; i++) {
		out[4 * i]     = (uint8_t)(c->h[i] >> 24);
		out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
		out[4 * i + 2] = (uint8_t)(c->h[i] >> 8);
		out[4 * i + 3] = (uint8_t)c->h[i];
	}
}

void
wcnss_hmac_sha1(const uint8_t *key, size_t klen,
    const uint8_t *a, size_t al,
    const uint8_t *b, size_t bl,
    const uint8_t *c3, size_t cl,
    uint8_t out[20])
{
	uint8_t k[64], ipad[64], opad[64], inner[20];
	struct wcnss_sha1 s;
	memset(k, 0, sizeof(k));
	if (klen > 64u) {
		sha1_init(&s);
		sha1_update(&s, key, klen);
		sha1_final(&s, k);
	} else {
		memcpy(k, key, klen);
	}
	for (int i = 0; i < 64; i++) {
		ipad[i] = (uint8_t)(k[i] ^ 0x36u);
		opad[i] = (uint8_t)(k[i] ^ 0x5cu);
	}
	sha1_init(&s);
	sha1_update(&s, ipad, 64);
	if (al) sha1_update(&s, a, al);
	if (bl) sha1_update(&s, b, bl);
	if (cl) sha1_update(&s, c3, cl);
	sha1_final(&s, inner);
	sha1_init(&s);
	sha1_update(&s, opad, 64);
	sha1_update(&s, inner, 20);
	sha1_final(&s, out);
}

void
wcnss_pbkdf2_pmk(const uint8_t *pass, size_t plen,
    const uint8_t *ssid, size_t slen, uint8_t pmk[32])
{
	for (uint32_t blk = 1; blk <= 2; blk++) {
		uint8_t cnt[4] = {
			(uint8_t)(blk >> 24), (uint8_t)(blk >> 16),
			(uint8_t)(blk >> 8), (uint8_t)blk
		};
		uint8_t u[20], t[20];
		wcnss_hmac_sha1(pass, plen, ssid, slen, cnt, 4, NULL, 0, u);
		memcpy(t, u, 20);
		for (int i = 1; i < 4096; i++) {
			wcnss_hmac_sha1(pass, plen, u, 20, NULL, 0, NULL, 0, u);
			for (int j = 0; j < 20; j++) {
				t[j] ^= u[j];
			}
		}
		memcpy(pmk + 20 * (blk - 1), t, blk == 1 ? 20 : 12);
	}
}

void
wcnss_prf_sha1(const uint8_t *key, size_t klen, const char *label,
    const uint8_t *data, size_t dlen, uint8_t *out, size_t olen)
{
	uint8_t buf[160], h[20];
	size_t ll = strlen(label);
	if (ll + 2u + dlen > sizeof(buf)) {
		memset(out, 0, olen);
		return;
	}
	for (uint8_t i = 0; olen > 0; i++) {
		memcpy(buf, label, ll);
		buf[ll] = 0;
		memcpy(buf + ll + 1, data, dlen);
		buf[ll + 1 + dlen] = i;
		wcnss_hmac_sha1(key, klen, buf, ll + 2u + dlen, NULL, 0, NULL, 0, h);
		size_t take = olen < 20u ? olen : 20u;
		memcpy(out, h, take);
		out += take;
		olen -= take;
	}
}

static const uint8_t aes_sbox[256] = {
	0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
	0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
	0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
	0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
	0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
	0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
	0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
	0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
	0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
	0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
	0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
	0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
	0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
	0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
	0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
	0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};

static uint8_t
aes_xt(uint8_t x)
{
	return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0u));
}

static uint8_t
aes_mul(uint8_t a, uint8_t b)
{
	uint8_t r = 0;
	while (b) {
		if (b & 1u) r ^= a;
		a = aes_xt(a);
		b >>= 1;
	}
	return r;
}

static void
aes128_expand(const uint8_t key[16], uint8_t rk[176])
{
	uint8_t rcon = 1;
	memcpy(rk, key, 16);
	for (int i = 16; i < 176; i += 4) {
		uint8_t t[4];
		memcpy(t, rk + i - 4, 4);
		if (i % 16 == 0) {
			uint8_t x = t[0];
			t[0] = (uint8_t)(aes_sbox[t[1]] ^ rcon);
			t[1] = aes_sbox[t[2]];
			t[2] = aes_sbox[t[3]];
			t[3] = aes_sbox[x];
			rcon = aes_xt(rcon);
		}
		for (int j = 0; j < 4; j++) {
			rk[i + j] = (uint8_t)(rk[i - 16 + j] ^ t[j]);
		}
	}
}

static void
aes128_decrypt(const uint8_t rk[176], uint8_t s[16])
{
	uint8_t inv[256];
	for (int i = 0; i < 256; i++) {
		inv[aes_sbox[i]] = (uint8_t)i;
	}
	for (int j = 0; j < 16; j++) {
		s[j] ^= rk[160 + j];
	}
	for (int r = 9; r >= 0; r--) {
		uint8_t t[16];
		for (int c = 0; c < 4; c++) {
			for (int row = 0; row < 4; row++) {
				t[4 * ((c + row) % 4) + row] = inv[s[4 * c + row]];
			}
		}
		for (int j = 0; j < 16; j++) {
			t[j] ^= rk[16 * r + j];
		}
		if (r == 0) {
			memcpy(s, t, 16);
			break;
		}
		for (int c = 0; c < 4; c++) {
			uint8_t *q = t + 4 * c, a0 = q[0], a1 = q[1], a2 = q[2], a3 = q[3];
			s[4 * c]     = (uint8_t)(aes_mul(a0, 14) ^ aes_mul(a1, 11) ^ aes_mul(a2, 13) ^ aes_mul(a3, 9));
			s[4 * c + 1] = (uint8_t)(aes_mul(a0, 9)  ^ aes_mul(a1, 14) ^ aes_mul(a2, 11) ^ aes_mul(a3, 13));
			s[4 * c + 2] = (uint8_t)(aes_mul(a0, 13) ^ aes_mul(a1, 9)  ^ aes_mul(a2, 14) ^ aes_mul(a3, 11));
			s[4 * c + 3] = (uint8_t)(aes_mul(a0, 11) ^ aes_mul(a1, 13) ^ aes_mul(a2, 9)  ^ aes_mul(a3, 14));
		}
	}
}

bool
wcnss_aes128_unwrap(const uint8_t kek[16], const uint8_t *in, size_t len, uint8_t *out)
{
	uint8_t rk[176], a[8], b[16];
	size_t n;
	if (len < 24u || (len % 8u) != 0u) {
		return false;
	}
	n = len / 8u - 1u;
	aes128_expand(kek, rk);
	memcpy(a, in, 8);
	memcpy(out, in + 8, len - 8);
	for (int j = 5; j >= 0; j--) {
		for (size_t i = n; i >= 1; i--) {
			uint64_t t = (uint64_t)n * (uint64_t)j + (uint64_t)i;
			memcpy(b, a, 8);
			for (int k = 7; k >= 0; k--) {
				b[k] ^= (uint8_t)(t & 0xffu);
				t >>= 8;
			}
			memcpy(b + 8, out + 8 * (i - 1), 8);
			aes128_decrypt(rk, b);
			memcpy(a, b, 8);
			memcpy(out + 8 * (i - 1), b + 8, 8);
		}
	}
	for (int i = 0; i < 8; i++) {
		if (a[i] != 0xa6u) {
			return false;
		}
	}
	return true;
}
