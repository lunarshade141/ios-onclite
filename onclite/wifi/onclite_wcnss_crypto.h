/*
 * Self-contained WPA2-PSK cryptography for WCN3680B kernel station
 * (adapted from ios-topaz 0129; host-testable with zero XNU dependencies).
 */
#ifndef _ONCLITE_WCNSS_CRYPTO_H_
#define _ONCLITE_WCNSS_CRYPTO_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void wcnss_hmac_sha1(const uint8_t *key, size_t klen,
    const uint8_t *a, size_t al,
    const uint8_t *b, size_t bl,
    const uint8_t *c, size_t cl,
    uint8_t out[20]);

void wcnss_pbkdf2_pmk(const uint8_t *pass, size_t plen,
    const uint8_t *ssid, size_t slen, uint8_t pmk[32]);

void wcnss_prf_sha1(const uint8_t *key, size_t klen, const char *label,
    const uint8_t *data, size_t dlen, uint8_t *out, size_t olen);

bool wcnss_aes128_unwrap(const uint8_t kek[16], const uint8_t *in,
    size_t len, uint8_t *out);

#endif /* _ONCLITE_WCNSS_CRYPTO_H_ */
