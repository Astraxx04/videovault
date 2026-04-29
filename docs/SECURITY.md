# VideoVault Security Model

---

## Threat model

VideoVault is designed for the following scenario:

**Trusted local machine, untrusted storage medium.**

You control the machine on which you run `videovault encode`. The output MKV is stored on or transmitted through an untrusted medium (cloud storage, video-hosting platform, USB drive, email). An adversary may:

- Read the MKV in full.
- Copy, duplicate, or replay the MKV.
- Corrupt individual bytes of the MKV (storage errors, adversarial bit-flips).
- Know that the file is a VideoVault archive (the magic bytes are public).

The adversary does **not** have access to:

- Your passphrase or any key material.
- The original plaintext file.
- Memory on your machine during encoding/decoding.
- Timing information about your keystrokes.

---

## What is protected

| Property | Mechanism |
|---|---|
| **Confidentiality** of file content | AES-256-GCM encryption |
| **Confidentiality** of filename | Encrypted in the header body |
| **Confidentiality** of original file size | Encrypted in the header body |
| **Integrity** of every 4 KiB chunk | AES-GCM authentication tag per shard |
| **Integrity** of the file header | AES-GCM + outer CRC-32C |
| **Ordering** of shards | Shard global index used as AEAD Additional Authenticated Data |
| **End-to-end integrity** | SHA-256 of the original file verified after full decryption |
| **Corruption recovery** (up to 4 chunks per 10-chunk group) | Reed-Solomon 10+4 ECC |
| **Passphrase brute-force resistance** | Argon2id with 64 MiB memory cost |

---

## What is NOT protected (public metadata)

The following fields are readable without a passphrase and are considered public:

| Field | Where |
|---|---|
| `"VVAULT01"` magic bytes | Frame 0 payload, after the KDF params |
| Format version (= 1) | Public prefix |
| Flags (`FlagCompressed`, `FlagRGBMode`) | Public prefix |
| Random 32-byte Argon2id salt | Public prefix |
| KDF parameters (time, memory, threads) | Public prefix |
| Total frame count | Frame header rows |
| Frame index within the video | Frame header rows |

The salt and KDF parameters must be public so that a receiver with only the passphrase (and no other state) can derive the key.

---

## Cryptographic choices

### Argon2id — key derivation

**Why Argon2id, not PBKDF2 or scrypt?**

Argon2id (RFC 9106) is the current best practice for password-based key derivation. It combines:
- Memory hardness (Argon2i) — raises the cost for GPU/ASIC attackers
- Data-independent memory access (Argon2d) — prevents side-channel cache timing

Default parameters (`time=3, memory=64 MiB, threads=4`) target ~200 ms on commodity hardware, raising the cost of offline dictionary attacks to ~200 ms per attempt. Attackers with GPU clusters face the same per-attempt memory cost, limiting parallelism.

The 32-byte random salt is generated fresh for every encode. Two encodings of the same file with the same passphrase produce entirely different ciphertexts.

### AES-256-GCM — authenticated encryption

**Why AES-256-GCM?**

AES-256-GCM is an AEAD (Authenticated Encryption with Associated Data) scheme. Every shard is encrypted and authenticated in a single operation:
- A 256-bit key leaves no realistic attack surface against brute force.
- GCM's authentication tag detects any modification to the ciphertext, nonce, or AAD.
- Hardware AES acceleration (AES-NI) makes encryption fast even on embedded devices.

**Nonce generation**: each `Seal` call generates a fresh 12-byte random nonce. The probability of a nonce collision within a single file is negligible (birthday bound: `n² / 2^96`; for a 1 TB file with 250 million shards, collision probability ≈ 10⁻¹⁰).

**AAD (Additional Authenticated Data)**: the global shard index (4 bytes, big-endian) is passed as AAD. This means:
- An attacker cannot reorder shards across frames without detection.
- An attacker cannot transplant shards from one VideoVault file into another.

### CRC-32C — per-shard integrity hint for ECC

Inside each encrypted shard (before encryption), a 4-byte CRC-32C covers the 4 KiB chunk. After ECC reconstruction, any data shard whose CRC does not match is promoted to an erasure for a second-pass reconstruction attempt. This turns random bit-flip corruption into a detected-and-recoverable event rather than silent data corruption.

The Castagnoli polynomial is used throughout (not the IEEE polynomial). The two are not interchangeable; mixing them produces undetected failures.

### Reed-Solomon 10+4 — forward error correction

ECC is applied to the plaintext before encryption. This means:
- Corruption in the video file (storage errors, re-encoding artifacts) is correctable without the passphrase.
- `videovault verify` can check frame integrity without decrypting.
- Up to 4 out of every 14 encrypted shards per group may be fully lost or corrupted and the data is still recovered.

The shard-level CRC (described above) converts byte-level corruption into shard-level erasures, which Reed-Solomon handles more efficiently than unknown errors.

---

## Explicit non-goals

| Non-goal | Explanation |
|---|---|
| **Hiding that encryption occurred** | The MagicBytes and frame structure are recognisable. VideoVault does not provide steganographic deniability. |
| **Post-quantum security** | AES-GCM and Argon2id are not quantum-resistant. A sufficiently powerful quantum computer with Grover's algorithm could halve the effective key length of AES-256 to 128 bits — still secure, but worth noting for long-term storage (> 10 years). |
| **Protection against a compromised local machine** | If the machine running `videovault` is compromised, the passphrase, key, and plaintext are all exposed at runtime. VideoVault is not a secure enclave. |
| **Anonymity** | VideoVault does not hide metadata about when a file was created, who created it, or that a VideoVault archive was produced. |
| **Key compromise recovery** | There is no key rotation, key escrow, or recovery mechanism. A lost passphrase means the file is permanently unrecoverable. |
| **Protection against the key fingerprint** | The key fingerprint (`xxxx:xxxx:xxxx:xxxx`) is derived from the encryption key and is displayed during encode. It reveals nothing about the passphrase, but two files encoded with the same passphrase and salt would share a fingerprint. The salt is re-randomised per encode so this is not a practical concern. |

---

## Passphrase guidance

- Use a long, random passphrase (≥ 6 words from a wordlist, or ≥ 20 random characters).
- Never reuse the same passphrase for multiple archives if you want forward secrecy (a compromised passphrase exposes all archives).
- VideoVault does not enforce complexity requirements — that is the user's responsibility.

---

## File format security properties

- **No key material stored in the file**: the salt is stored, but the derived key is not. The key is re-derived from the passphrase on every decode.
- **Wrong-passphrase detection**: the AES-GCM authentication on the encrypted header body fails immediately if the passphrase is wrong. The error message explicitly says "incorrect passphrase or corrupted header" rather than providing an oracle.
- **No silent corruption**: the SHA-256 of the original file is verified after full decryption. If any shard was silently wrong-keyed despite passing AEAD (not possible in practice), the final hash check catches it.

---

*Cross-references: [README.md](../README.md) · [FORMAT.md](FORMAT.md) · [EXAMPLES.md](EXAMPLES.md)*
