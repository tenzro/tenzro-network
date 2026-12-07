/* The hashes and the signature checks the library needs, supplied by the platform. 0 on success. */
#ifndef TENZRO_PORT_HASH_H
#define TENZRO_PORT_HASH_H

#include <stddef.h>
#include <stdint.h>

int tz_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
int tz_sha512(const uint8_t *data, size_t len, uint8_t out[64]);

/*
 * The two checks a release document takes (include/tenzro/update.h), both
 * required. Each returns 0 when `signature` is valid by `public_key` over
 * `message` under the context string `context` (the pure, non-prehash
 * interface of the standard), and non-zero otherwise. A platform with no
 * verifier links port/pq_verify_absent.c: the updater then takes no document.
 */

/* ML-DSA-65 (FIPS 204, ML-DSA.Verify): a 1952-byte key, a 3309-byte signature. */
int tz_ml_dsa_65_verify(const uint8_t public_key[1952],
                        const uint8_t *context, size_t context_len,
                        const uint8_t *message, size_t message_len,
                        const uint8_t signature[3309]);

/* SLH-DSA-SHAKE-192s (FIPS 205, slh_verify): a 48-byte key, a 16224-byte signature. */
int tz_slh_dsa_shake_192s_verify(const uint8_t public_key[48],
                                 const uint8_t *context, size_t context_len,
                                 const uint8_t *message, size_t message_len,
                                 const uint8_t signature[16224]);

#endif
