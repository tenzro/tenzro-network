/* Hashes through the PSA Crypto API (Mbed TLS, as shipped with ESP-IDF). */
#include "tz_hash.h"

#include "psa/crypto.h"

static int hash(psa_algorithm_t alg, const uint8_t *data, size_t len,
                uint8_t *out, size_t out_len)
{
    size_t written = 0;
    if (psa_crypto_init() != PSA_SUCCESS) {
        return -1;
    }
    if (psa_hash_compute(alg, data, len, out, out_len, &written) != PSA_SUCCESS) {
        return -1;
    }
    return written == out_len ? 0 : -1;
}

int tz_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    return hash(PSA_ALG_SHA_256, data, len, out, 32);
}

int tz_sha512(const uint8_t *data, size_t len, uint8_t out[64])
{
    return hash(PSA_ALG_SHA_512, data, len, out, 64);
}
