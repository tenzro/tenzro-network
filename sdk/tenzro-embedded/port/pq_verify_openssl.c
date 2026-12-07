/* ML-DSA-65 and SLH-DSA-SHAKE-192s checks through OpenSSL 3.5 or later, for the host tests. */
#include "tz_hash.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

static int verify(const char *algorithm, const uint8_t *public_key, size_t public_key_len,
                  const uint8_t *context, size_t context_len,
                  const uint8_t *message, size_t message_len,
                  const uint8_t *signature, size_t signature_len)
{
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_SIGNATURE *alg = NULL;
    OSSL_PARAM params[2];
    int ok = 0;

    key = EVP_PKEY_new_raw_public_key_ex(NULL, algorithm, NULL, public_key, public_key_len);
    if (key == NULL || (ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL)) == NULL ||
        (alg = EVP_SIGNATURE_fetch(NULL, algorithm, NULL)) == NULL) {
        goto done;
    }
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                  (void *)context, context_len);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_verify_message_init(ctx, alg, params) <= 0) {
        goto done;
    }
    ok = EVP_PKEY_verify(ctx, signature, signature_len, message, message_len) == 1;
done:
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok ? 0 : -1;
}

int tz_ml_dsa_65_verify(const uint8_t public_key[1952],
                        const uint8_t *context, size_t context_len,
                        const uint8_t *message, size_t message_len,
                        const uint8_t signature[3309])
{
    return verify("ML-DSA-65", public_key, 1952, context, context_len, message, message_len,
                  signature, 3309);
}

int tz_slh_dsa_shake_192s_verify(const uint8_t public_key[48],
                                 const uint8_t *context, size_t context_len,
                                 const uint8_t *message, size_t message_len,
                                 const uint8_t signature[16224])
{
    return verify("SLH-DSA-SHAKE-192s", public_key, 48, context, context_len, message,
                  message_len, signature, 16224);
}
