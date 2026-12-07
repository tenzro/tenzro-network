# Release signing keys

The keys that sign Tenzro releases, with their fingerprints. This file is one of several independent
places the fingerprint is published; see [VERIFY-DOWNLOAD.md](VERIFY-DOWNLOAD.md) for how to use it.

## Current key

| | |
|---|---|
| Purpose | signs `SHA256SUMS` of each release; nothing else is signed (the provenance is unsigned and archives have no signature of their own) |
| Algorithm | ECDSA P-256 with SHA-256; signatures are base64 DER, as `cosign verify-blob` expects |
| Held in | a TPM 2.0 chip; created non-exportable (fixed to the TPM and its parent, sensitive data generated inside) |
| Authorisation | a passphrase typed by the release signer at each signing; never stored, scripted or logged |
| Transparency log | no Rekor entry: verify with `--insecure-ignore-tlog=true`. The release log of [UPDATE-MANIFEST.md](UPDATE-MANIFEST.md#release-log) is built and checked by `tenzro`; none is published yet, and machines ask for it only when their trusted keys name its key |
| Fingerprint (SHA-256 of DER SubjectPublicKeyInfo) | `c88aaee70b3c0bf17a994bad44963a6a72359b2e1497df9a15a40ed099aeb72d` |
| Status | current |

Public key (`tenzro-release.pub`):

```
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE3/NYEWx6w1OdV23xU656MhkpzxNM
PAP5jhmCYs7mWBx/W6lVL7cgwsTRlzcNq8iMIyU2lPMsmGNC7nZkxpaTZA==
-----END PUBLIC KEY-----
```

Check a copy of the key against the fingerprint:

```bash
openssl pkey -pubin -in tenzro-release.pub -outform DER | sha256sum
```

The fingerprint is also published at <https://tenzro.com/docs/verify-your-download> and
<https://downloads.tenzro.com/RELEASE-KEY.txt>. All published copies must agree.

## Revoked and retired keys

None.

A bare cosign key has no revocation mechanism. If this key is ever retired or suspected, the notice will be
added here and at the other places above, with the date and the fingerprint of the key that replaces it,
and the replacement will be announced in a statement signed by this key where it is still trusted. Users
who keep their own copy of `tenzro-release.pub` and are told of a changed key should stop and ask.

## Rotation

Archives signed with this key remain verifiable with
it after a rotation.

## Update metadata keys

The key above is the download check of `SHA256SUMS` in cosign's own format (ECDSA P-256). It is
not what `tenzro update` trusts, and no update document is signed with it. Release notices are signed with an ML-DSA-65 key from the same trusted keys file.

`tenzro update` takes a release only when its documents carry ML-DSA-65 **and**
SLH-DSA-SHAKE-192s signatures by the keys of the machine's trusted keys file, both always; the
timestamp carries ML-DSA-65 alone ([UPDATE-MANIFEST.md](UPDATE-MANIFEST.md#envelope)). The
built-in root lists no key: a machine without a trusted keys file refuses every release. No
ML-DSA-65 or SLH-DSA release key has been published yet; when one is, its public key and key id
are listed here.

| Role | Scheme | Made with | Entry in the trusted keys file |
|---|---|---|---|
| Release (`targets`, `libraries`, root) | ML-DSA-65 | `tenzro release ml-dsa keygen` | `targets_ml_dsa` |
| Release (`targets`, `libraries`, root) | SLH-DSA-SHAKE-192s | `tenzro release slh-dsa keygen` | `targets_slh_dsa` |
| Timestamp | ML-DSA-65 | `tenzro release ml-dsa keygen` | `timestamp_ml_dsa` |
| Release log | ML-DSA-65 (signed note) | `tenzro release log keygen` | `release_log` |

The key files are readable by their owner only and the release holders keep theirs offline.

## Going to 2-of-3 with a public log

Three release holders, A, B and C. `<channel>` is the update channel directory of the release
that is live; machines hold trusted keys file number 1 with A's keys.

1. **B and C each make their two release keys** and send the public keys the commands print:
   `tenzro release ml-dsa keygen --out release-ml-dsa.key` and
   `tenzro release slh-dsa keygen --out release-slh-dsa.key`.
2. **A makes the log key** and notes the public key it prints:
   `tenzro release log keygen --out release-log.key --origin <log name>`.
3. **The live release is made to satisfy the new keys first**, so no machine is left refusing it.
   B adds both signatures to `targets.json` (and to `libraries.json` with `--doc libraries` when
   the release has one): `tenzro release ml-dsa sign --key release-ml-dsa.key --doc targets
   <channel>/targets.json` and `tenzro release slh-dsa sign --key release-slh-dsa.key --doc
   targets <channel>/targets.json`. Then a new timestamp is made and signed:
   `update-channel.py timestamp`, `tenzro release ml-dsa sign --key timestamp-ml-dsa.key --doc
   timestamp <channel>/timestamp.json`.
4. **A starts the log** with the live release and signs its first checkpoint:
   `tenzro release log append --log <channel>/log --release <x.y.z> --commit <id> --sha256sums
   <dist>/SHA256SUMS --targets <channel>/targets.json [--libraries <channel>/libraries.json]`,
   `tenzro release log checkpoint --log <channel>/log --key release-log.key`,
   `tenzro release log verify --key <log public key> --log <channel>/log`.
5. **A writes the next trusted keys file**, `trusted-keys-2.json`:

   ```json
   { "version": 2,
     "targets_ml_dsa":  ["<A>", "<B>", "<C>"], "targets_ml_dsa_threshold": 2,
     "targets_slh_dsa": ["<A>", "<B>", "<C>"], "targets_slh_dsa_threshold": 2,
     "timestamp_ml_dsa": ["<timestamp key>"],
     "release_log": "<log public key>" }
   ```

6. **The file is signed as a root document**: `update-channel.py root --channel <channel> --keys
   trusted-keys-2.json` writes `2.root.json` unsigned; A and B each run `tenzro release ml-dsa
   sign` and `tenzro release slh-dsa sign` on it with `--doc root`. A's signatures are the
   threshold of the keys trusted now; A's and B's are the threshold of the new ones.
7. **The channel is uploaded**: `targets.json`, `libraries.json`, `timestamp.json`, `log/` and
   `2.root.json`. Each machine follows the change at its next `tenzro update check`, keeps the
   new file, and from then on takes a release only with two holders' signatures of each scheme
   and its record in the log.
8. **Every release after that**: A signs in the release run (`scripts/supply-chain/release.sh`),
   a second holder adds both signatures, the timestamp is made and signed, the release is
   appended to the log and the checkpoint signed, and the channel is uploaded with `log/`.
