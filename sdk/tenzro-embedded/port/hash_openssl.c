/* Hashes through OpenSSL, for the host tests. */
#include "tz_hash.h"

#include <openssl/sha.h>

int tz_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    return SHA256(data, len, out) != NULL ? 0 : -1;
}

int tz_sha512(const uint8_t *data, size_t len, uint8_t out[64])
{
    return SHA512(data, len, out) != NULL ? 0 : -1;
}
