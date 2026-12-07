# tenzro-kotlin-sdk

A minimal Kotlin/JVM library for Tenzro account keys on Android and the JVM. Status: 0.1.0,
early.

## What it does

- `AccountSigning`: the signature format Tenzro accounts sign with (ML-DSA-65): the message
  representative `M'` for a protocol context, the account address of an ML-DSA-65 key, and a check
  of a signature. `AccountSignature` is the wire form `{"ml_dsa":"hex"[,"slh_dsa":"hex"]}`.
- `TenzroSigner` and `SoftwareMlDsaSigner`: an account key made from a 32-byte seed (Bouncy
  Castle, pinned). A passkey's PRF output or a hardware key (the Android Keystore's P-256 key
  attests and unseals) only unlocks the seed; neither signs for the account.

Tests hold the format and the signer to the shared vectors in `../fixtures/signing/composite.txt`.

## Not done

- The SLH-DSA leg of root objects.
- A JSON-RPC client, passkey unlock, and an Android library (AAR) build.

## Build

```sh
gradle test
```

Needs Gradle 9 and a JDK 17 or newer.
