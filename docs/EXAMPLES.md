# VideoVault — Usage Examples

All examples assume `videovault` is on your PATH and `ffmpeg` is installed.

---

## 1. Encrypting a file for cold storage

**Scenario**: you have a PDF of your tax return and want to store it encrypted on a cloud drive.

```sh
# Encrypt
videovault encode tax_return_2025.pdf

# Prompts:
#   Enter passphrase:
#   Confirm passphrase:
#   Key fingerprint: a3f1:9c2e:7b40:1d85
#   Continue? [y/N] y
#   [key derivation] 1/1
#   [writing] 1/3
#   videovault: encoded → tax_return_2025.pdf.mkv

# Upload tax_return_2025.pdf.mkv to your cloud drive.
# Delete the original if desired.
```

Later, to recover it:

```sh
videovault decode tax_return_2025.pdf.mkv -o tax_return_2025.pdf

# Prompts:
#   Enter passphrase:
#   videovault: decoded → tax_return_2025.pdf
```

---

## 2. Sharing a file via a video-hosting platform

**Scenario**: you need to send a confidential ZIP archive to a colleague. You share files via a video-hosting service.

```sh
# Encrypt
videovault encode confidential_designs.zip -o designs_for_alice.mkv

# Key fingerprint: 55ab:f012:3c89:77de
# Continue? [y/N] y
# videovault: encoded → designs_for_alice.mkv

# Upload designs_for_alice.mkv to the video platform.
# Share the URL and the passphrase with your colleague out-of-band
# (e.g., via an encrypted message).
```

Your colleague decodes it:

```sh
videovault decode designs_for_alice.mkv

# Enter passphrase: ••••••••••••••
# videovault: decoded → confidential_designs.zip
# (filename is read from the encrypted header)
```

---

## 3. Inspecting a file without the passphrase

**Scenario**: you find an MKV file that might be a VideoVault archive and want to check its metadata before attempting decryption.

```sh
videovault inspect unknown.mkv
```

Sample output:

```
Version     : 1
Flags       : 0x0001 [compressed]
Total frames: 47
Salt        : 9a4f2b1e3c8d7a0f6e5b4c3d2a1f8e9b0c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3
KDF         : Argon2id  time=3  memory=65536 KiB  threads=4
(Filename and original size are encrypted — passphrase required)
```

The `[compressed]` flag indicates the original file was compressible and the zstd-compressed version was stored. The salt and KDF parameters confirm this is a valid VideoVault archive.

---

## 4. Verifying frame integrity after storage

**Scenario**: you retrieved an MKV from long-term storage and want to check that no frames were corrupted before spending time decrypting.

```sh
videovault verify archive.mkv
```

Sample output (all OK):

```
frame     0: OK
frame     1: OK
frame     2: OK

3 frame(s) checked, 0 error(s)
```

Sample output (one frame corrupted):

```
frame     0: OK
frame     1: SYNC_FAIL
frame     2: OK

3 frame(s) checked, 1 error(s)
Error: 1 frame(s) failed validation
```

A `SYNC_FAIL` means the sync-row pattern is unrecognisable. A `HEADER_FAIL` means the sync matched but the header CRC is wrong. Either condition triggers ECC recovery during `decode`; if fewer than 4 shards per 10-chunk group are affected, the file is still recoverable.

---

## 5. Batch-encrypting a directory

**Scenario**: you have a directory of source files to archive before decommissioning a project.

```sh
#!/usr/bin/env bash
# batch_encrypt.sh
# Usage: batch_encrypt.sh <dir> <passphrase_file>

DIR="$1"
PASS_FILE="$2"   # file containing the passphrase, one line

find "$DIR" -type f | while read -r file; do
    out="${file}.mkv"
    echo "Encrypting $file → $out"
    # Pipe passphrase to avoid interactive prompt; requires a wrapper that
    # reads from stdin — videovault currently prompts via /dev/tty so this
    # approach works only with a terminal emulator or a pty wrapper.
    videovault encode "$file" -o "$out" --no-compress
done
```

> **Note**: VideoVault v1 always prompts interactively for the passphrase. For scripted use, wrap the binary with `expect` or `sshpass`-style tools, or pipe through a PTY.

---

## 6. Choosing compression behaviour

By default, VideoVault attempts zstd compression and skips it if the compressed size is not at least 5% smaller than the original. You can override this:

```sh
# Force no compression (e.g., for a file you know is already compressed)
videovault encode large_dataset.tar.gz --no-compress

# Default: try compression, skip if < 5% savings
videovault encode document.docx
```

After encoding, `videovault inspect` shows whether compression was applied (`[compressed]` flag).

---

## 7. Key fingerprint — verifying the correct passphrase

During encoding, VideoVault shows a key fingerprint before writing any data:

```
Key fingerprint: a3f1:9c2e:7b40:1d85
Continue? [y/N]
```

You can record this fingerprint alongside the file. When decoding on a different machine, you can re-encode the same file with the same passphrase and compare fingerprints — they will match only if both the passphrase and the encoded salt are the same. This is useful to confirm you typed the passphrase correctly before a long decode.

> The fingerprint does not reveal the passphrase or the encryption key.

---

*Cross-references: [README.md](../README.md) · [FORMAT.md](FORMAT.md) · [SECURITY.md](SECURITY.md)*
