/*
 * For a platform with no ML-DSA-65 and no SLH-DSA-SHAKE-192s verifier: both
 * checks fail, so tz_update_target_of takes no document. A port that has the
 * verifiers supplies these two functions in place of this file.
 */
#include "tz_hash.h"

int tz_ml_dsa_65_verify(const uint8_t public_key[1952],
                        const uint8_t *context, size_t context_len,
                        const uint8_t *message, size_t message_len,
                        const uint8_t signature[3309])
{
    (void)public_key;
    (void)context;
    (void)context_len;
    (void)message;
    (void)message_len;
    (void)signature;
    return -1;
}

int tz_slh_dsa_shake_192s_verify(const uint8_t public_key[48],
                                 const uint8_t *context, size_t context_len,
                                 const uint8_t *message, size_t message_len,
                                 const uint8_t signature[16224])
{
    (void)public_key;
    (void)context;
    (void)context_len;
    (void)message;
    (void)message_len;
    (void)signature;
    return -1;
}
