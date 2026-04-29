# VideoVault

VideoVault encrypts arbitrary files into an **animated, playable MP4** using LSB steganography and decrypts them back. The output looks like motion-graphics video content; the encrypted data is hidden in the least-significant bits of each pixel channel. Without the passphrase the video is indistinguishable from regular video.

> **Status**: v0.1.0 — functional, tested end-to-end with ffmpeg.

---

## What is this for

- **Cold storage**: encrypt sensitive files (tax returns, keys, source code) into a format that lives happily on any cloud storage or file-sharing service.
- **Plausible-deniability transport**: a `.mp4` file attracts far less scrutiny than a `.enc` blob — the video actually plays as a colorful animated pattern.
- **ECC-protected archives**: up to 4 corrupted 4 KiB chunks per 10-chunk group are automatically recovered, making VideoVault more robust than a plain encrypted ZIP.

## What it is NOT for

- High-throughput automation over very large files — v0.1 loads the whole file into memory; practical limit is ~256 MB.
- Quantum-safe encryption — AES-GCM and Argon2id are not post-quantum. See [docs/SECURITY.md](docs/SECURITY.md).

---

## Requirements

- **Go 1.21+** (tested on 1.25)
- **ffmpeg** with `libx264rgb` support — `brew install ffmpeg` / `apt install ffmpeg`

Check that ffmpeg is present:

```sh
ffmpeg -encoders 2>/dev/null | grep x264
```

---

## Installation

```sh
# From source
git clone https://github.com/Astraxx04/videovault
cd videovault
make build          # → bin/videovault

# Or install to ~/go/bin
make install
```

---

## Quick Start

```sh
# 1. Encrypt a file
videovault encode secret.pdf
# Prompts for passphrase (×2), shows key fingerprint, asks to confirm.
# Produces secret.mp4 — a playable animated video.

# 2. Decrypt it back
videovault decode secret.mp4

# 3. Inspect public metadata without the passphrase
videovault inspect secret.mp4
```

### All commands

| Command | Description |
|---|---|
| `encode <file>` | Encrypt a file into an animated VideoVault MP4 |
| `decode <video>` | Decrypt a VideoVault MP4 back to the original file |
| `inspect <video>` | Show public metadata (salt, KDF params, flags) without decrypting |
| `verify <video>` | Check frame sync and header integrity without decrypting |
| `version` | Print version string |

### encode flags

| Flag | Default | Description |
|---|---|---|
| `-o, --out <path>` | `<input stem>.mp4` | Output MP4 path |
| `--no-compress` | off | Disable zstd compression attempt |

### decode flags

| Flag | Default | Description |
|---|---|---|
| `-o, --out <path>` | filename from header | Output file path |

---

## How it works

### Encoding pipeline

```
Input file
  │  read + SHA-256
  ▼
zstd compress        (skipped if savings < 5%)
  │
  ▼
Split → 4 KiB chunks
  │
  ▼
Reed-Solomon 10+4    (ECC: tolerates 4 corrupted shards per group)
  │
  ▼
AES-256-GCM          (each shard encrypted; shard index as AAD)
  │
  ▼
Framing              (pack shards into 1920×1080 logical frames)
  │
  ▼
LSB steganography    (embed logical frame into animated RGB24 cover)
  │  stdin pipe
  ▼
ffmpeg libx264rgb    (lossless H.264 RGB → MP4)
```

Decoding runs the pipeline in reverse. The key is re-derived from the passphrase every run via Argon2id — no key material is ever stored.

### Cover video

Each output frame is a plasma-style animation: three overlapping sine waves produce smoothly cycling colors. The encrypted data is embedded in the lowest bit of each R, G, B channel byte — a single-level change out of 256 that is invisible to the eye.

---

## Security summary

| Property | Implementation |
|---|---|
| KDF | Argon2id — time=3, memory=64 MiB, threads=4, 32-byte random salt per encode |
| Cipher | AES-256-GCM — authenticated; any tampering detected before decryption |
| AAD | Shard index bound to ciphertext — reordering detected |
| Integrity | SHA-256 of original file verified after full decryption |
| ECC | Reed-Solomon 10+4 — recovers up to 4 corrupted 4 KiB shards per group |
| Steganography | 1 LSB per channel byte — 777,600 data bytes per 1920×1080 frame |

Public metadata (salt, KDF parameters, flags, frame count) is readable without a passphrase. Filename and original file size are encrypted.

See [docs/SECURITY.md](docs/SECURITY.md) for the full threat model.

---

## Acknowledgments

- [klauspost/reedsolomon](https://github.com/klauspost/reedsolomon) — Reed-Solomon erasure coding
- [klauspost/compress](https://github.com/klauspost/compress) — zstd compression
- [FFmpeg](https://ffmpeg.org/) — lossless H.264 RGB encoding
- [spf13/cobra](https://github.com/spf13/cobra) — CLI framework

---

## License

MIT — see [LICENSE](LICENSE).

---

*Wire format: [docs/FORMAT.md](docs/FORMAT.md) · Security model: [docs/SECURITY.md](docs/SECURITY.md) · Usage examples: [docs/EXAMPLES.md](docs/EXAMPLES.md)*
