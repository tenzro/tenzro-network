/*
 * Checks the library against the shared signing vectors: every line of
 * sdk/fixtures/signing/composite.txt must come out byte for byte.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/sha.h>

#include "tenzro/sign.h"
#include "tenzro/update.h"

#define MAX_FIELDS 15
#define MAX_LINE 262144

static size_t unhex(const char *hex, uint8_t *out, size_t capacity)
{
    size_t n = strlen(hex) / 2;
    size_t i;
    if (strlen(hex) % 2 != 0 || n > capacity) {
        fprintf(stderr, "bad hex field\n");
        exit(2);
    }
    for (i = 0; i < n; i++) {
        unsigned int byte;
        if (sscanf(hex + 2 * i, "%2x", &byte) != 1) {
            fprintf(stderr, "bad hex field\n");
            exit(2);
        }
        out[i] = (uint8_t)byte;
    }
    return n;
}

/* Splits on '|', keeping empty fields. */
static int split(char *line, char *fields[MAX_FIELDS])
{
    int n = 0;
    char *p = line;
    fields[n++] = p;
    while ((p = strchr(p, '|')) != NULL && n < MAX_FIELDS) {
        *p++ = '\0';
        fields[n++] = p;
    }
    return n;
}

static int check_voucher(char *f[MAX_FIELDS])
{
    uint8_t escrow[32], cumulative[16], binding[32];
    uint8_t want[TZ_ESCROW_VOUCHER_LEN], got[TZ_ESCROW_VOUCHER_LEN];
    uint64_t chain_id = strtoull(f[1], NULL, 10);

    if (unhex(f[2], escrow, sizeof(escrow)) != 32 ||
        unhex(f[3], cumulative, sizeof(cumulative)) != 16 ||
        unhex(f[4], binding, sizeof(binding)) != 32 ||
        unhex(f[5], want, sizeof(want)) != sizeof(want)) {
        return 1;
    }
    tz_escrow_voucher_bytes(chain_id, escrow, cumulative, binding, got);
    return memcmp(want, got, sizeof(want)) != 0;
}

static int check_representative(char *f[MAX_FIELDS])
{
    static uint8_t message[MAX_LINE / 2];
    uint8_t want[TZ_REPRESENTATIVE_MAX], got[TZ_REPRESENTATIVE_MAX];
    size_t message_len = unhex(f[2], message, sizeof(message));
    size_t want_len = unhex(f[3], want, sizeof(want));
    size_t got_len = 0;

    return tz_message_representative(f[1], message, message_len, got, sizeof(got),
                                     &got_len) != TZ_OK ||
           got_len != want_len || memcmp(want, got, want_len) != 0;
}

static int check_reading(char *f[MAX_FIELDS])
{
    uint8_t payload[32], want[32], got[32];
    uint64_t measured_at_ms = strtoull(f[3], NULL, 10);

    if (unhex(f[2], payload, sizeof(payload)) != 32 ||
        unhex(f[4], want, sizeof(want)) != 32) {
        return 1;
    }
    if (tz_sensor_reading_digest(f[1], payload, measured_at_ms, got) != TZ_OK) {
        return 1;
    }
    return memcmp(want, got, 32) != 0;
}

static int check_evidence(char *f[MAX_FIELDS])
{
    static uint8_t ml_dsa[TZ_MLDSA65_SIGNATURE_LEN];
    static char got[TZ_READING_EVIDENCE_MAX];
    uint8_t payload[32];
    uint64_t measured_at_ms = strtoull(f[3], NULL, 10);
    size_t got_len = 0;

    if (unhex(f[2], payload, sizeof(payload)) != 32 ||
        unhex(f[4], ml_dsa, sizeof(ml_dsa)) != TZ_MLDSA65_SIGNATURE_LEN) {
        return 1;
    }
    if (tz_sensor_reading_evidence(f[1], payload, measured_at_ms, ml_dsa, got,
                                   sizeof(got), &got_len) != TZ_OK) {
        return 1;
    }
    if (got_len != strlen(f[5]) || strcmp(got, f[5]) != 0) {
        return 1;
    }
    /* One byte short of the text and its NUL is refused, and nothing longer is written. */
    return tz_sensor_reading_evidence(f[1], payload, measured_at_ms, ml_dsa, got,
                                      got_len, &got_len) != TZ_ERR_SPACE;
}

static int check_transaction(char *f[MAX_FIELDS])
{
    tz_tx_header h;
    uint8_t amount[16], want[32], got[32];
    char type[TZ_TRANSFER_TYPE_MAX];
    size_t type_len = 0;

    h.chain_id = strtoull(f[1], NULL, 10);
    h.nonce = strtoull(f[4], NULL, 10);
    h.gas_limit = strtoull(f[5], NULL, 10);
    h.gas_price = strtoull(f[6], NULL, 10);
    h.timestamp_ms = strtoll(f[7], NULL, 10);
    h.valid_until_ms = strtoll(f[8], NULL, 10);
    if (unhex(f[2], h.from, 32) != 32 || unhex(f[3], h.to, 32) != 32 ||
        unhex(f[9], amount, 16) != 16 || unhex(f[12], want, 32) != 32) {
        return 1;
    }
    /* The type the library writes is the ledger's, byte for byte. */
    if (tz_transfer_type(amount, type, sizeof(type), &type_len) != TZ_OK ||
        type_len != strlen(f[11]) || strcmp(type, f[11]) != 0) {
        return 1;
    }
    if (tz_transaction_hash(&h, type, type_len, f[10][0] != '\0' ? f[10] : NULL, got) != TZ_OK) {
        return 1;
    }
    return memcmp(want, got, 32) != 0;
}

static int check_request(char *f[MAX_FIELDS])
{
    static uint8_t ml_dsa[TZ_MLDSA65_SIGNATURE_LEN];
    static uint8_t public_key[TZ_MLDSA65_PUBLIC_KEY_LEN];
    static char got[TZ_TRANSFER_REQUEST_MAX];
    tz_tx_header h;
    uint8_t amount[16];
    uint64_t id = strtoull(f[1], NULL, 10);
    size_t got_len = 0;

    h.chain_id = strtoull(f[2], NULL, 10);
    h.nonce = strtoull(f[5], NULL, 10);
    h.gas_limit = strtoull(f[6], NULL, 10);
    h.gas_price = strtoull(f[7], NULL, 10);
    h.timestamp_ms = strtoll(f[8], NULL, 10);
    h.valid_until_ms = strtoll(f[9], NULL, 10);
    if (unhex(f[3], h.from, 32) != 32 || unhex(f[4], h.to, 32) != 32 ||
        unhex(f[10], amount, 16) != 16 ||
        unhex(f[11], public_key, sizeof(public_key)) != TZ_MLDSA65_PUBLIC_KEY_LEN ||
        unhex(f[12], ml_dsa, sizeof(ml_dsa)) != TZ_MLDSA65_SIGNATURE_LEN) {
        return 1;
    }
    if (tz_transfer_request(id, &h, amount, public_key, ml_dsa, got, sizeof(got),
                            &got_len) != TZ_OK ||
        got_len != strlen(f[13]) || strcmp(got, f[13]) != 0) {
        return 1;
    }
    /* A buffer without room for the NUL is refused. */
    if (tz_transfer_request(id, &h, amount, public_key, ml_dsa, got, got_len,
                            &got_len) != TZ_ERR_SPACE) {
        return 1;
    }
    /* A time before 1970 cannot be submitted. */
    h.timestamp_ms = -1;
    return tz_transfer_request(id, &h, amount, public_key, ml_dsa, got,
                               sizeof(got), &got_len) != TZ_ERR_ARGUMENT;
}

static int check_account(char *f[MAX_FIELDS])
{
    static uint8_t public_key[TZ_MLDSA65_PUBLIC_KEY_LEN];
    uint8_t want[32], got[32];

    if (unhex(f[1], public_key, sizeof(public_key)) != TZ_MLDSA65_PUBLIC_KEY_LEN ||
        unhex(f[2], want, 32) != 32) {
        return 1;
    }
    return tz_account_slot(public_key, got) != TZ_OK || memcmp(got, want, 32) != 0;
}

static int check_enrolment(char *f[MAX_FIELDS])
{
    static char got[TZ_ENROLMENT_COMMAND_MAX];
    static uint8_t public_key[TZ_MLDSA65_PUBLIC_KEY_LEN];
    size_t len = 0;

    if (unhex(f[4], public_key, sizeof(public_key)) != TZ_MLDSA65_PUBLIC_KEY_LEN ||
        tz_enrolment_command(f[1], f[2], f[3], public_key, got, sizeof(got), &len) != TZ_OK ||
        len != strlen(f[5]) || strcmp(got, f[5]) != 0) {
        return 1;
    }
    /* A field a shell would split or expand is refused. */
    return tz_enrolment_command("a b", f[2], f[3], public_key, got, sizeof(got), &len) != TZ_ERR_ARGUMENT ||
           tz_enrolment_command(f[1], "did:$(x)", f[3], public_key, got, sizeof(got), &len) != TZ_ERR_ARGUMENT ||
           tz_enrolment_command(f[1], f[2], "a;b", public_key, got, sizeof(got), &len) != TZ_ERR_ARGUMENT ||
           tz_enrolment_command(f[1], f[2], "", public_key, got, sizeof(got), &len) != TZ_ERR_ARGUMENT ||
           tz_enrolment_command(f[1], f[2], f[3], public_key, got, len, &len) != TZ_ERR_SPACE;
}

/* The requests a device reads its account and finality with, and the node's answers as the node writes them. */
static int check_reads(void)
{
    static const uint8_t slot[32] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
                                     0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0xff};
    char out[TZ_READ_REQUEST_MAX];
    uint8_t value[16], want[16];
    uint64_t ordered = 0, certified = 0;
    size_t len = 0;
    static const char *bad[] = {
        "{\"jsonrpc\":\"2.0\",\"id\":8,\"result\":\"0x1\"}",              /* another request's answer */
        "{\"jsonrpc\":\"2.0\",\"id\":7}",                                  /* no result */
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"0x\"}",                /* no digits */
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"12\"}",                /* not hex */
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"0x1g\"}",              /* not hex */
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"0x100000000000000000000000000000000\"}", /* 129 bits */
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"0x1\",\"result\":\"0x2\"}", /* a member twice */
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"0x1\"} x",            /* trailing bytes */
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"0x1\"",               /* cut short */
        "{\"jsonrpc\":\"2.0\",\"id\":\"7\",\"result\":\"0x1\"}",            /* the id as a string */
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":7}",                      /* a number */
    };
    const char *ok;
    size_t i;

    if (tz_read_request(7, TZ_READ_BALANCE, slot, out, sizeof(out), &len) != TZ_OK ||
        strcmp(out, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tenzro_getBalance\","
                    "\"params\":[\"0x0102030405060708090a0b0c0d0e0f10111213ff\"]}") != 0 ||
        len != strlen(out)) {
        return 1;
    }
    if (tz_read_request(8, TZ_READ_NONCE, slot, out, sizeof(out), &len) != TZ_OK ||
        strstr(out, "\"method\":\"tenzro_getNonce\"") == NULL ||
        tz_read_request(9, TZ_READ_FINALITY, NULL, out, sizeof(out), &len) != TZ_OK ||
        strcmp(out, "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tenzro_getFinality\",\"params\":[]}") != 0 ||
        tz_read_request(9, TZ_READ_FINALITY, slot, out, sizeof(out), &len) != TZ_ERR_ARGUMENT ||
        tz_read_request(9, TZ_READ_BALANCE, NULL, out, sizeof(out), &len) != TZ_ERR_ARGUMENT ||
        tz_read_request(7, TZ_READ_BALANCE, slot, out, 20, &len) != TZ_ERR_SPACE) {
        return 1;
    }
    /* A balance as the node writes it (format!("0x{:x}", u128)): u128::MAX. */
    ok = " { \"jsonrpc\" : \"2.0\", \"result\" : \"0xffffffffffffffffffffffffffffffff\", \"id\" : 7 }\n";
    memset(want, 0xff, 16);
    if (tz_read_quantity(ok, strlen(ok), 7, value) != TZ_OK || memcmp(value, want, 16) != 0) {
        return 1;
    }
    ok = "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"0x1A2\"}";
    memset(want, 0, 16);
    want[0] = 0xa2;
    want[1] = 0x01;
    if (tz_read_quantity(ok, strlen(ok), 7, value) != TZ_OK || memcmp(value, want, 16) != 0) {
        return 1;
    }
    ok = "{\"jsonrpc\":\"2.0\",\"id\":7,\"error\":{\"code\":-32602,\"message\":\"Invalid address: \\\"x\\\"\"}}";
    if (tz_read_quantity(ok, strlen(ok), 7, value) != TZ_ERR_REFUSED) {
        return 1;
    }
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        if (tz_read_quantity(bad[i], strlen(bad[i]), 7, value) != TZ_ERR_RESPONSE) {
            fprintf(stderr, "reply %u was read\n", (unsigned)i);
            return 1;
        }
    }
    /* Finality as the node writes it: the heights, then the certificate. */
    ok = "{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"ordered\":18446744073709551615,\"certified\":120,"
         "\"certificate\":{\"epoch\":3,\"index\":40,\"first_height\":100,\"last_height\":120,"
         "\"state_height\":120,\"state_root\":\"0xab\",\"signers\":4}}}";
    if (tz_read_finality(ok, strlen(ok), 9, &ordered, &certified) != TZ_OK ||
        ordered != UINT64_MAX || certified != 120) {
        return 1;
    }
    ok = "{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"ordered\":5,\"certified\":0,\"certificate\":null}}";
    if (tz_read_finality(ok, strlen(ok), 9, &ordered, &certified) != TZ_OK || ordered != 5 || certified != 0) {
        return 1;
    }
    {
        static const char *bad_finality[] = {
            "{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"ordered\":5}}",
            "{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"ordered\":5,\"certified\":-1}}",
            "{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"ordered\":5,\"certified\":18446744073709551616}}",
            "{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"ordered\":05,\"certified\":1}}",
            "{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"ordered\":5,\"certified\":1,\"x\":[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]}}",
        };
        for (i = 0; i < sizeof(bad_finality) / sizeof(bad_finality[0]); i++) {
            if (tz_read_finality(bad_finality[i], strlen(bad_finality[i]), 9, &ordered, &certified) != TZ_ERR_RESPONSE) {
                fprintf(stderr, "finality reply %u was read\n", (unsigned)i);
                return 1;
            }
        }
    }
    return 0;
}

static tz_status status_named(const char *name)
{
    if (strcmp(name, "ok") == 0) {
        return TZ_OK;
    }
    if (strcmp(name, "rollback") == 0) {
        return TZ_ERR_ROLLBACK;
    }
    if (strcmp(name, "no_target") == 0) {
        return TZ_ERR_NO_TARGET;
    }
    if (strcmp(name, "signature") == 0) {
        return TZ_ERR_SIGNATURE;
    }
    return TZ_ERR_RESPONSE;
}

/* Set by the `absent` argument: the binary is linked with port/pq_verify_absent.c. */
static int verifiers_absent;

/*
 * Whether byte `at` of an envelope lies in the signature of an entry neither release key
 * made: the verifier skips such an entry, so changing it must not change the answer.
 */
static int in_other_signature(const char *env, size_t at, const char *ml_dsa_keyid,
                              const char *slh_dsa_keyid)
{
    const char *sig = NULL, *p;

    for (p = env; (p = strstr(p, "\"sig\":\"")) != NULL && (size_t)(p - env) < at; p += 7) {
        sig = p + 7;
    }
    if (sig == NULL || at < (size_t)(sig - env) || strchr(sig, '"') == NULL ||
        at >= (size_t)(strchr(sig, '"') - env)) {
        return 0;
    }
    /* The entry's keyid sits before its sig. */
    for (p = sig; p > env && strncmp(p, "\"keyid\":\"", 9) != 0; p--) {
    }
    return strncmp(p + 9, ml_dsa_keyid, 64) != 0 && strncmp(p + 9, slh_dsa_keyid, 64) != 0;
}

/* The id an envelope lists a key under, as lower-case hex. */
static void keyid_of(const char *scheme, const uint8_t *key, size_t key_len, char out[65])
{
    static uint8_t named[32 + TZ_ML_DSA_65_KEY_LEN];
    uint8_t digest[32];
    size_t n = strlen(scheme), i;

    memcpy(named, scheme, n);
    named[n] = '\n';
    memcpy(named + n + 1, key, key_len);
    SHA256(named, n + 1 + key_len, digest);
    for (i = 0; i < 32; i++) {
        snprintf(out + 2 * i, 3, "%02x", digest[i]);
    }
}

/* update|ml_dsa_key|slh_dsa_key|platform|installed_version|envelope|status|version|release|path|length|sha256 */
static int check_update(char *f[MAX_FIELDS])
{
    static uint8_t scratch[TZ_UPDATE_SCRATCH_MAX];
    static uint8_t ml_dsa[TZ_ML_DSA_65_KEY_LEN];
    tz_update_target t;
    tz_update_release_keys keys, missing;
    uint8_t slh_dsa[TZ_SLH_DSA_KEY_LEN], sha[32];
    uint64_t installed = strtoull(f[4], NULL, 10);
    tz_status want = status_named(f[6]), got;
    char *env = f[5];
    size_t len = strlen(env);

    if (unhex(f[1], ml_dsa, sizeof(ml_dsa)) != TZ_ML_DSA_65_KEY_LEN ||
        unhex(f[2], slh_dsa, sizeof(slh_dsa)) != TZ_SLH_DSA_KEY_LEN) {
        return 1;
    }
    keys.ml_dsa = ml_dsa;
    keys.slh_dsa = slh_dsa;
    got = tz_update_target_of(env, len, &keys, f[3], installed, scratch, sizeof(scratch), &t);
    if (verifiers_absent) {
        /* With no verifier nothing is taken: what would be taken is refused for its signatures. */
        if (got == TZ_OK || (want == TZ_OK && got != TZ_ERR_SIGNATURE)) {
            fprintf(stderr, "update without verifiers: %d\n", (int)got);
            return 1;
        }
        return 0;
    }
    if (got != want) {
        fprintf(stderr, "update: %d, wanted %d\n", (int)got, (int)want);
        return 1;
    }
    /* A device with one of the two keys missing takes nothing. */
    missing = keys;
    missing.ml_dsa = NULL;
    if (tz_update_target_of(env, len, &missing, f[3], installed, scratch, sizeof(scratch), &t) != TZ_ERR_ARGUMENT) {
        return 1;
    }
    missing = keys;
    missing.slh_dsa = NULL;
    if (tz_update_target_of(env, len, &missing, f[3], installed, scratch, sizeof(scratch), &t) != TZ_ERR_ARGUMENT) {
        return 1;
    }
    if (want != TZ_OK) {
        return 0;
    }
    if (unhex(f[11], sha, 32) != 32 || t.version != strtoull(f[7], NULL, 10) ||
        strcmp(t.release, f[8]) != 0 || strcmp(t.path, f[9]) != 0 ||
        t.length != strtoull(f[10], NULL, 10) || memcmp(t.sha256, sha, 32) != 0) {
        return 1;
    }
    /* Any byte of the envelope changed, a release key's signature fails or the envelope no longer reads. */
    {
        size_t i;
        char ml_dsa_keyid[65], slh_dsa_keyid[65];

        keyid_of("ML-DSA-65", ml_dsa, sizeof(ml_dsa), ml_dsa_keyid);
        keyid_of("SLH-DSA-SHAKE-192s", slh_dsa, sizeof(slh_dsa), slh_dsa_keyid);
        for (i = 0; i < len; i += 7) {
            char saved = env[i];
            if (in_other_signature(env, i, ml_dsa_keyid, slh_dsa_keyid)) {
                continue;
            }
            env[i] = (char)(saved == 'A' ? 'B' : 'A');
            got = tz_update_target_of(env, len, &keys, f[3], installed, scratch, sizeof(scratch), &t);
            env[i] = saved;
            if (got == TZ_OK) {
                fprintf(stderr, "update: a changed byte %u was taken\n", (unsigned)i);
                return 1;
            }
        }
    }
    /* Too little scratch for the document, or for a signature after it, is refused, not overrun. */
    return tz_update_target_of(env, len, &keys, f[3], installed, scratch, 64, &t) != TZ_ERR_RESPONSE ||
           tz_update_target_of(env, len, &keys, f[3], installed, scratch, TZ_UPDATE_DOCUMENT_MAX, &t) != TZ_ERR_RESPONSE;
}

static int check_refusals(void)
{
    uint8_t out[TZ_REPRESENTATIVE_MAX];
    uint8_t digest[32] = {0};
    size_t len = 0;
    char long_context[257];
    char long_did[TZ_DEVICE_DID_MAX + 2];

    memset(long_context, 'a', 256);
    long_context[256] = '\0';
    memset(long_did, 'd', TZ_DEVICE_DID_MAX + 1);
    long_did[TZ_DEVICE_DID_MAX + 1] = '\0';
    if (tz_sensor_reading_digest("", digest, 0, digest) != TZ_ERR_ARGUMENT ||
        tz_sensor_reading_digest(long_did, digest, 0, digest) != TZ_ERR_ARGUMENT ||
        tz_sensor_reading_digest(NULL, digest, 0, digest) != TZ_ERR_ARGUMENT) {
        return 1;
    }
    {
        static char text[TZ_READING_EVIDENCE_MAX];
        static uint8_t signature[TZ_MLDSA65_SIGNATURE_LEN];
        if (tz_sensor_reading_evidence("did:\"x", digest, 0, signature, text, sizeof(text), &len) != TZ_ERR_ARGUMENT ||
            tz_sensor_reading_evidence("did:\\x", digest, 0, signature, text, sizeof(text), &len) != TZ_ERR_ARGUMENT ||
            tz_sensor_reading_evidence("did:\nx", digest, 0, signature, text, sizeof(text), &len) != TZ_ERR_ARGUMENT ||
            tz_sensor_reading_evidence("did:x", digest, 0, NULL, text, sizeof(text), &len) != TZ_ERR_ARGUMENT ||
            tz_sensor_reading_evidence(long_did, digest, 0, signature, text, sizeof(text), &len) != TZ_ERR_ARGUMENT) {
            return 1;
        }
    }
    return tz_message_representative("", NULL, 0, out, sizeof(out), &len) != TZ_ERR_ARGUMENT ||
           tz_message_representative(long_context, NULL, 0, out, sizeof(out), &len) != TZ_ERR_ARGUMENT ||
           tz_message_representative(TZ_CONTEXT_TRANSACTION, NULL, 1, out, sizeof(out), &len) != TZ_ERR_ARGUMENT ||
           tz_message_representative(TZ_CONTEXT_TRANSACTION, NULL, 0, out, 16, &len) != TZ_ERR_SPACE;
}

int main(int argc, char **argv)
{
    static char line[MAX_LINE];
    int checked = 0, failed = 0;
    FILE *in;

    if (argc == 3 && strcmp(argv[2], "absent") == 0) {
        verifiers_absent = 1;
    } else if (argc != 2) {
        fprintf(stderr, "usage: vectors <composite.txt> [absent]\n");
        return 2;
    }
    if ((in = fopen(argv[1], "r")) == NULL) {
        fprintf(stderr, "usage: vectors <composite.txt> [absent]\n");
        return 2;
    }
    while (fgets(line, sizeof(line), in) != NULL) {
        char *fields[MAX_FIELDS];
        int n, bad;

        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '#' || line[0] == '\0') {
            continue;
        }
        n = split(line, fields);
        if (n == 6 && strcmp(fields[0], "voucher") == 0) {
            bad = check_voucher(fields);
        } else if (n == 5 && strcmp(fields[0], "reading") == 0) {
            bad = check_reading(fields);
        } else if (n == 14 && strcmp(fields[0], "request") == 0) {
            bad = check_request(fields);
        } else if (n == 13 && strcmp(fields[0], "transaction") == 0) {
            bad = check_transaction(fields);
        } else if (n == 6 && strcmp(fields[0], "evidence") == 0) {
            bad = check_evidence(fields);
        } else if (n == 4 && strcmp(fields[0], "representative") == 0) {
            bad = check_representative(fields);
        } else if (n == 3 && strcmp(fields[0], "account") == 0) {
            bad = check_account(fields);
        } else if (n == 6 && strcmp(fields[0], "enrolment") == 0) {
            bad = check_enrolment(fields);
        } else if (n == 12 && strcmp(fields[0], "update") == 0) {
            bad = check_update(fields);
        } else {
            fprintf(stderr, "unknown vector line: %s\n", fields[0]);
            fclose(in);
            return 2;
        }
        checked++;
        if (bad) {
            failed++;
            fprintf(stderr, "vector %d (%s) differs\n", checked, fields[0]);
        }
    }
    fclose(in);
    if (check_reads()) {
        failed++;
        fprintf(stderr, "a read request or a node's answer came out wrong\n");
    }
    if (check_refusals()) {
        failed++;
        fprintf(stderr, "a malformed call was not refused\n");
    }
    printf("%d vectors checked, %d failed\n", checked, failed);
    return checked == 0 || failed != 0;
}
