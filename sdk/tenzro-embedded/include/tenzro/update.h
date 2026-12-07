/*
 * Signed firmware updates with roll back, on the release channel's format
 * `tenzro-update/3` (docs/UPDATE-MANIFEST.md): a targets document, signed by
 * the release keys in an envelope, names each platform's image by length and
 * SHA-256. A release is authorised by two signatures, both required:
 * ML-DSA-65 (FIPS 204) and SLH-DSA-SHAKE-192s (FIPS 205). A device takes an
 * image only from a targets document both release keys signed, whose version
 * is above the one it installed last, with an entry for its own platform; it
 * then writes the image to its spare slot, checks the digest as it writes,
 * and boots it on trial. The bootloader goes back to the old image unless
 * the new one marks itself good after reaching a node.
 *
 * The two signature checks come from the port (port/tz_hash.h). A port
 * without one of them takes no document.
 */
#ifndef TENZRO_UPDATE_H
#define TENZRO_UPDATE_H

#include <stddef.h>
#include <stdint.h>

#include "tenzro/sign.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The name a firmware image carries in a targets document. */
#define TZ_FIRMWARE_NAME "firmware"
/* Longest release, platform and image path a device takes. */
#define TZ_UPDATE_RELEASE_MAX 32
#define TZ_UPDATE_PLATFORM_MAX 64
#define TZ_UPDATE_PATH_MAX 128
/* The release keys and their signatures. */
#define TZ_ML_DSA_65_KEY_LEN 1952
#define TZ_ML_DSA_65_SIG_LEN 3309
#define TZ_SLH_DSA_KEY_LEN 48
#define TZ_SLH_DSA_SIG_LEN 16224
/* Longest signed bytes of a targets document a device takes, with the domain before them. */
#define TZ_UPDATE_DOCUMENT_MAX 4096
/*
 * The scratch tz_update_target_of needs: the signed bytes of the document,
 * and after them one signature at a time while it is checked.
 */
#define TZ_UPDATE_SCRATCH_MAX (TZ_UPDATE_DOCUMENT_MAX + TZ_SLH_DSA_SIG_LEN)

/* The release keys a device trusts: one of each scheme, both required. */
typedef struct {
    /* ML-DSA-65 public key, TZ_ML_DSA_65_KEY_LEN bytes. */
    const uint8_t *ml_dsa;
    /* SLH-DSA-SHAKE-192s public key, TZ_SLH_DSA_KEY_LEN bytes. */
    const uint8_t *slh_dsa;
} tz_update_release_keys;

/* The image a targets document names for this device. */
typedef struct {
    /* The document's version: stored once the image is good, the floor for the next one. */
    uint64_t version;
    /* The release, `major.minor.patch`. */
    char release[TZ_UPDATE_RELEASE_MAX + 1];
    /* Where the image is, under the channel's base URL. */
    char path[TZ_UPDATE_PATH_MAX + 1];
    uint64_t length;
    uint8_t sha256[32];
} tz_update_target;

/*
 * Checks a targets envelope (`envelope`, the file as served) against the
 * release keys `keys` and finds the image for `platform` (named as the
 * channel names it, e.g. `xtensa-esp32s3`). The document is taken only when
 * the envelope carries a valid ML-DSA-65 signature by `keys->ml_dsa` and a
 * valid SLH-DSA-SHAKE-192s signature by `keys->slh_dsa`, both over the
 * channel's domain and the payload; no other signature counts.
 * `installed_version` is the version of the document the running image came
 * from (0 on a device that never updated): a document not above it is
 * refused. `scratch` holds the decoded document while it is read.
 */
tz_status tz_update_target_of(const char *envelope, size_t envelope_len,
                              const tz_update_release_keys *keys,
                              const char *platform, uint64_t installed_version,
                              uint8_t *scratch, size_t scratch_len,
                              tz_update_target *target);

#ifdef __cplusplus
}
#endif

#endif
