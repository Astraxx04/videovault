# VideoVault Binary Format Specification

Version 1 — matches `container.CurrentVersion = 1`.

All multi-byte integers are **big-endian**. All CRCs use **CRC-32C (Castagnoli polynomial)** — never the IEEE polynomial.

---

## 1. Video container

A VideoVault MKV is a standard Matroska container holding a single FFV1 lossless video track:

| Property | Value |
|---|---|
| Container | Matroska (`.mkv`) |
| Codec | FFV1 level 3 |
| Pixel format | `gray` (8-bit grayscale, 1 byte/pixel) |
| Frame size | 1920 × 1080 pixels = 2,073,600 bytes/frame |
| Frame rate | 30 fps (nominal; not timing-sensitive) |
| Slices CRC | enabled (`-slicecrc 1`) |

The video plays in any FFV1-capable player. Without the passphrase, frames look like noise.

Frame layout:

```
Offset (bytes)   Size (bytes)   Region
──────────────   ────────────   ──────────────────────────────────
0                15 360         Sync rows      (8 rows × 1920 B)
15 360           15 360         Header rows    (8 rows × 1920 B)
30 720           2 042 880      Payload region (1064 rows × 1920 B)
─────────────────────────────────────────────────────────────────
Total            2 073 600      = FrameWidth × FrameHeight
```

---

## 2. Sync rows

The first 8 rows of every frame carry a deterministic sync pattern used to detect frame alignment and corruption.

**Pattern**: alternating 64-byte runs of `0x00` and `0xFF`, with the phase shifted 16 bytes to the right per successive row:

```
Row 0: 00000...00 FFFFF...FF 00000...00  (shift = 0)
Row 1: 0000...00 FFFFF...FF 00000...00 F (shift = 16)
Row 2: 000...00 FFFFF...FF 00000...00 FF (shift = 32)
...
```

**Tolerance**: up to 64 bit-flips in the 15,360-byte sync region are accepted (`syncTolerance = 64`).

---

## 3. Header rows

Rows 8–15 (immediately after the sync rows) carry four 4-byte fields, each repeated **32 times** in the first 128 bytes of its row and zero-padded to 1920 bytes. Majority voting across the 32 copies recovers the correct value even when ~14 copies are corrupted.

| Header row | Field | Size |
|---|---|---|
| Row 8 | `Index` (frame index, 0-based) | uint32 |
| Row 9 | `TotalFrames` | uint32 |
| Row 10 | `PayloadLen` (valid bytes in payload region) | uint32 |
| Row 11 | `HeaderCRC` = CRC-32C(Index ‖ TotalFrames ‖ PayloadLen) | uint32 |
| Rows 12–15 | (reserved, zero) | — |

The parser rejects any frame whose `HeaderCRC` does not match.

---

## 4. Frame types

### Manifest frame (index 0 and index TotalFrames-1)

The first and last frames of every VideoVault MKV are manifest frames. They carry the **encrypted file header** in their payload region. Having two copies enables recovery when one is corrupted: `pipeline.Decode` tries frame 0 first and falls back to the last frame on any parse or decryption failure (excluding wrong-passphrase errors, which are fatal).

### Data frame (indices 1 … TotalFrames-2)

Data frames carry the encrypted, ECC-encoded file content packed sequentially into the payload region. Each payload holds up to 494 encrypted shards:

```
PayloadBytes / encryptedShardSize = 2 042 880 / 4128 = 494
```

---

## 5. Encrypted shard layout (data frames)

Each shard written into a data-frame payload is:

```
Offset   Size   Field
──────   ────   ─────────────────────────────────────────────────
0        12     AES-GCM nonce (random, per-seal)
12       4100   AES-GCM ciphertext of (CRC-32C[4] ‖ chunk data[4096])
4112     16     AES-GCM authentication tag
────────────────────────────────────────────────────────────────
Total    4128   = ChunkSize(4096) + CRC(4) + AEAD overhead(28)
```

The shard's **global index** (sequential across all data frames) is used as the Additional Authenticated Data (AAD) during `Seal`/`Open`. This binds each shard to its position; reordering shards is detected as authentication failure.

Inside the ciphertext, the 4-byte CRC-32C prefix covers the 4096-byte chunk. After ECC reconstruction, a CRC mismatch on a data shard is treated as an additional erasure.

---

## 6. Reed-Solomon ECC layout

Chunks are grouped before ECC encoding. The default parameters are:

| Parameter | Value | Constant |
|---|---|---|
| Data shards per group | 10 | `DefaultECCParams().DataShards` |
| Parity shards per group | 4 | `DefaultECCParams().ParityShards` |
| Max recoverable erasures | 4 | equal to parity shards |
| Overhead | ~29% | 4/(10+4) |

The final group is zero-padded to exactly `DataShards` chunks. Groups are independent; corruption in one group does not affect others.

Manifest frames use a more resilient split:

| Parameter | Value |
|---|---|
| Data shards | 8 |
| Parity shards | 8 |
| Max recoverable erasures | 8 |

---

## 7. Encrypted file header (manifest payload)

The manifest payload has three sections:

```
Offset                 Size   Section
──────                 ────   ──────────────────────────────────────────
0                      60     Public prefix (no passphrase needed)
60                     4      Sealed-body length (uint32, big-endian)
64                     N      AES-GCM sealed header body
64+N                   4      CRC-32C of (public prefix ‖ sealed-len ‖ sealed body)
```

### 7a. Public prefix (60 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | `Version` = `0x0001` (uint16) |
| 2 | 2 | `Flags` (uint16, see §8) |
| 4 | 32 | `Salt` (random 32-byte Argon2id salt) |
| 36 | 1 | `KDFParams.Time` (uint8) |
| 37 | 4 | `KDFParams.Memory` (KiB, uint32 big-endian) |
| 41 | 1 | `KDFParams.Threads` (uint8) |
| 42 | 4 | `KDFParams.KeyLen` (bytes, uint32 big-endian) |
| 46 | 1 | reserved |
| 47 | 13 | reserved |

> **Note**: the public prefix is readable with `videovault inspect` without a passphrase.

### 7b. Header body (encrypted)

After AES-GCM decryption, the body is:

```
Offset                  Size    Field
──────                  ────    ──────────────────────────────────────────
0                       8       MagicBytes = "VVAULT01"
8                       2       Version (uint16)
10                      2       Flags (uint16)
12                      8       OriginalSize (uint64) — bytes after any decompression
20                      8       CompressedSize (uint64) — bytes that were chunked
28                      32      OriginalSHA256 (SHA-256 of the uncompressed original)
60                      4       ChunkCount (uint32)
64                      1       ECCDataShards (uint8)
65                      1       ECCParityShards (uint8)
66                      2       FilenameLen (uint16)
68                      N       Filename (UTF-8, up to 1024 bytes)
68+N                    4       CRC-32C of all preceding bytes
```

The body CRC is verified after decryption and before using any field.

---

## 8. Flags

| Bit | Constant | Meaning |
|---|---|---|
| 0 | `FlagCompressed` | Payload was zstd-compressed before chunking |
| 1 | `FlagRGBMode` | Video uses RGB (3 bytes/pixel) — stretch goal, not in v1 |

---

## 9. Magic constant

`MagicBytes = "VVAULT01"` (8 ASCII bytes). Any file not starting with these bytes after decryption is rejected.

---

## 10. Key derivation

```
key = Argon2id(
    passphrase = <user input>,
    salt       = Salt[32],
    time       = KDFParams.Time,
    memory     = KDFParams.Memory KiB,
    threads    = KDFParams.Threads,
    keyLen     = KDFParams.KeyLen,  // always 32
)
```

Default parameters: `time=3, memory=65536 (64 MiB), threads=4, keyLen=32`.

The key fingerprint shown before encode is `KeyFingerprint(key)`:

```
xxxx:xxxx:xxxx:xxxx   (hex nibbles, 4 groups of 4, always 19 chars)
```

It is derived from the key itself; two identical passphrases on the same salt produce the same fingerprint.

---

*Cross-references: [README.md](../README.md) · [SECURITY.md](SECURITY.md) · [EXAMPLES.md](EXAMPLES.md)*
