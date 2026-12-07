# ESP-IDF component: the library with hashes from the PSA Crypto API.
# The PSA Crypto API of ESP-IDF's Mbed TLS has no ML-DSA-65 and no SLH-DSA verifier, so
# port/pq_verify_absent.c is linked and the updater takes no document; a board port that
# has the two verifiers lists its own file in its place.
idf_component_register(
    SRCS "src/sign.c" "src/update.c" "src/tz_json.c" "port/hash_psa.c" "port/pq_verify_absent.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "port" "src"
    PRIV_REQUIRES mbedtls
)
