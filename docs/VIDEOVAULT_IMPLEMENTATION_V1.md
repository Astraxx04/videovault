# VideoVault — Implementation Guide for Claude Code

> A task-by-task implementation plan for building VideoVault: a Go CLI tool that encodes encrypted files into video and decodes them back. Each task is self-contained, with acceptance criteria, file paths, dependencies, and detailed specifications. Feed tasks to Claude Code in order; mark them complete as you go.

---

## How to Use This Document

1. **Read Sections 1–3 first** for product context, glossary, and architecture overview. Without this context Claude Code will make poor implementation choices.
2. **Tasks are numbered** (T01, T02, ...) and ordered by dependency. Do them in sequence unless explicitly marked parallelizable.
3. **Each task has**: goal, files to create/modify, dependencies on prior tasks, detailed spec, acceptance criteria, and a suggested prompt for Claude Code.
4. **Don't skip the test tasks.** They catch integration bugs early. The cost of skipping them compounds across days.
5. **When pasting a task to Claude Code**, include the "Suggested Prompt" section plus any referenced sections (e.g., header format spec, ECC parameters).

---

## 1. Product Context

VideoVault converts arbitrary files into encrypted video files. The video is playable in any video player (it will look like grayscale noise) but is meaningless without the user's passphrase. Decoding reconstructs the exact original bytes.

**Use cases:**
- Encrypted archival on physical media (Blu-ray, tape, external drives)
- Sharing files through video-only channels
- Steganographic-flavored secure storage where files don't look like files

**Non-goals:**
- Surviving aggressive platform re-encoding (e.g., YouTube)
- Streaming or partial decode
- GUI

**Design principles:**
- **Self-describing**: the video carries its own metadata; decoder needs only the key
- **Lossless**: round-trip is byte-for-byte exact
- **Resilient**: bounded corruption is automatically recovered via Reed-Solomon
- **Authenticated**: tampering is detected, not silently accepted

---

## 2. Glossary

| Term | Meaning |
|---|---|
| **Chunk** | A 4 KiB block of compressed plaintext, the unit of encryption |
| **Shard** | A chunk after ECC encoding; chunks are grouped into ECC groups |
| **ECC group** | 10 data shards + 4 parity shards (default), allowing recovery of up to 4 lost shards |
| **Frame** | A single video frame, containing a sync row, header row, and payload region |
| **Manifest frame** | Frame 0 (and final frame), containing the encrypted file header |
| **Header** | File-level metadata: salt, KDF params, original size, hash, filename, etc. |
| **KDF** | Key Derivation Function (Argon2id), turns passphrase + salt into AES key |
| **AEAD** | Authenticated Encryption with Associated Data (AES-GCM), provides confidentiality + integrity |
| **AAD** | Associated data fed to AEAD for binding without encryption (we use chunk index) |
| **FFV1** | Lossless video codec; pixels survive encode/decode unchanged |

---

## 3. Architecture Overview

```
ENCODE: file → compress → chunk → encrypt → ECC → pixelize → frame → ffmpeg → video
DECODE: video → ffmpeg → frame → unpixelize → ECC → decrypt → decompress → file
```

**Module dependency graph (lower depends on upper, no cycles):**

```
                    container/header
                          │
        ┌────────┬────────┼────────┬─────────┐
        │        │        │        │         │
     crypto  compress  chunker   ecc    pixelcodec
        │        │        │        │         │
        └────────┴────┬───┴────────┴─────────┘
                      │
                   framing
                      │
                   videoio
                      │
                   pipeline
                      │
                     cmd
```

**Key parameters (defaults; some configurable):**

| Parameter | Default | Notes |
|---|---|---|
| Frame resolution | 1920×1080 | One frame holds ~2 MB raw |
| Frame rate | 30 fps | Constant rate for simple decoder timing |
| Pixel format | grayscale (1 byte/px) | RGB mode (3 bytes/px) is a stretch goal |
| Chunk size | 4096 bytes | Matches one ECC data shard |
| ECC ratio | 10 data + 4 parity | ~28% overhead, recovers 4 shards |
| Manifest ECC ratio | 8 data + 8 parity | 50% overhead, more redundant |
| KDF | Argon2id | time=3, memory=64MB, threads=4 |
| AEAD | AES-256-GCM | 12-byte nonce per chunk |
| Compression | zstd level 3 | Auto-skipped for high-entropy input |
| Video codec | FFV1 level 3 | Lossless, in MKV container |

---

## 4. Project Structure (target)

```
videovault/
├── cmd/videovault/main.go
├── internal/
│   ├── crypto/         # KDF + AEAD + secure zeroing
│   ├── compress/       # zstd wrapper
│   ├── chunker/        # streaming chunker
│   ├── ecc/            # Reed-Solomon wrapper
│   ├── pixelcodec/     # bytes ↔ pixel matrices
│   ├── framing/        # frame builder + parser + sync
│   ├── videoio/        # ffmpeg subprocess wrappers
│   ├── container/      # file-level header struct
│   └── pipeline/       # end-to-end encode/decode orchestration
├── pkg/videovault/     # public library API
├── test/
│   ├── fixtures/
│   ├── integration_test.go
│   └── corruption_test.go
├── go.mod
├── go.sum
└── README.md
```

---

## 5. Tasks

### T01 — Project Scaffold

**Goal**: Initialize the Go module, directory structure, and tooling.

**Files to create:**
- `go.mod` (module path: `github.com/<your-handle>/videovault`)
- `cmd/videovault/main.go` (stub: prints "videovault v0.0.0")
- `.gitignore` (Go defaults + `*.mkv`, `*.tmp`, `bin/`)
- `Makefile` with targets: `build`, `test`, `lint`, `clean`, `run`
- `README.md` placeholder
- Empty directories with `.gitkeep` files for each `internal/*` package

**Dependencies**: none.

**Detailed spec:**
- Use Go 1.22 or newer
- The `Makefile`'s `build` target produces `bin/videovault`
- `lint` target uses `go vet ./...` (golangci-lint as a stretch)
- The main.go stub must compile and print a version string

**Acceptance criteria:**
- `make build` produces a working binary
- `./bin/videovault` prints the version
- `go vet ./...` passes with no findings

**Suggested Prompt for Claude Code:**
> Create the initial Go project scaffold for VideoVault per Section 4 of the implementation guide. Initialize a go.mod with module path github.com/myuser/videovault and Go version 1.22. Create the directory structure listed in Section 4 with .gitkeep files in empty package directories. Create a minimal cmd/videovault/main.go that prints "videovault v0.0.0" and a Makefile with targets: build (produces bin/videovault), test (runs go test ./...), lint (runs go vet ./...), clean (removes bin/), and run. Create a .gitignore appropriate for Go projects, also ignoring *.mkv and *.tmp files.

---

### T02 — Container Header Definition

**Goal**: Define the file-level header struct, its serialization format, and round-trip tests.

**Files to create:**
- `internal/container/header.go`
- `internal/container/header_test.go`

**Dependencies**: T01.

**Detailed spec:**

The header is the metadata block embedded in Frame 0 (and duplicated in the final frame). Layout (big-endian throughout):

| Offset | Field | Size | Description |
|---|---|---|---|
| 0 | Magic | 8 | ASCII `"VVAULT01"` |
| 8 | Version | 2 | uint16 format version (currently `1`) |
| 10 | Flags | 2 | Bit 0: compressed; Bit 1: RGB mode; Bits 2-15: reserved (must be 0) |
| 12 | Salt | 32 | KDF salt, plaintext (needed before key derivation) |
| 44 | Argon2 time | 4 | uint32 |
| 48 | Argon2 memory | 4 | uint32 (KiB) |
| 52 | Argon2 threads | 4 | uint32 |
| 56 | Original size | 8 | uint64, bytes of original plaintext |
| 64 | Original SHA-256 | 32 | hash of original plaintext |
| 96 | Chunk count | 4 | uint32 |
| 100 | ECC data shards | 2 | uint16 |
| 102 | ECC parity shards | 2 | uint16 |
| 104 | Filename length | 2 | uint16, max 1024 |
| 106 | Filename | variable | UTF-8 (this field will later be encrypted as part of the encrypted-header blob; for now it's plaintext in the struct) |
| ... | Header CRC | 4 | CRC-32C (Castagnoli) of all preceding bytes |

Provide:
- `type Header struct { ... }` with all fields
- `func (h *Header) Marshal() ([]byte, error)` — serializes to bytes including CRC
- `func Unmarshal(data []byte) (*Header, error)` — parses, verifies magic + CRC + version
- Constants for `MagicBytes`, `CurrentVersion`, `MaxFilenameLength`
- A `FlagCompressed` and `FlagRGBMode` constant (bit positions)

**Important**: Keep the header struct itself simple; we'll layer encryption on top later (in T11). For now, Marshal/Unmarshal handle plaintext serialization with CRC validation.

**Acceptance criteria:**
- Round-trip test: `Unmarshal(h.Marshal())` returns equal struct
- Tampering with a single byte and re-Unmarshaling returns a CRC error
- Wrong magic returns a clear "not a VideoVault file" error
- Future version number returns a clear "unsupported version" error
- Filename longer than 1024 bytes is rejected on Marshal

**Suggested Prompt for Claude Code:**
> Implement internal/container/header.go per the spec in Task T02 of the implementation guide. Create a Header struct with all fields, a Marshal method that produces a big-endian byte serialization with a trailing CRC-32C (Castagnoli polynomial), and an Unmarshal function that parses bytes, validates the magic bytes, version, and CRC. Use encoding/binary for byte operations and hash/crc32 with the Castagnoli table. Include constants for magic bytes ("VVAULT01"), current version (1), max filename length (1024), and flag bit positions. Then write internal/container/header_test.go with tests for: round-trip equality, byte tampering detection, wrong-magic rejection, future-version rejection, and oversized-filename rejection. Use table-driven tests where appropriate.

---

### T03 — Crypto Module: Key Derivation

**Goal**: Argon2id-based key derivation from passphrase + salt.

**Files to create:**
- `internal/crypto/kdf.go`
- `internal/crypto/kdf_test.go`

**Dependencies**: T01.

**External dependency to add**: `golang.org/x/crypto/argon2`

**Detailed spec:**

```go
type KDFParams struct {
    Time    uint32 // iterations, default 3
    Memory  uint32 // KiB, default 64*1024
    Threads uint8  // default 4
    KeyLen  uint32 // always 32 for AES-256
}

func DefaultKDFParams() KDFParams { ... }

func DeriveKey(passphrase []byte, salt []byte, params KDFParams) ([]byte, error)
func GenerateSalt() ([]byte, error)  // 32 random bytes from crypto/rand
func KeyFingerprint(key []byte) string  // first 8 bytes as "xxxx:xxxx:xxxx:xxxx" hex
```

**Validation:**
- Salt must be exactly 32 bytes
- Passphrase must be non-empty
- Threads must be ≥ 1
- Memory must be ≥ 8192 (8 MiB minimum)

**Acceptance criteria:**
- Same passphrase + salt + params always produces the same key
- Different salts produce different keys
- Different passphrases produce different keys
- `GenerateSalt` produces 32 unique bytes across calls (statistically)
- `KeyFingerprint` is deterministic and 19 chars (`xxxx:xxxx:xxxx:xxxx`)

**Suggested Prompt for Claude Code:**
> Implement internal/crypto/kdf.go per Task T03 of the implementation guide. Use golang.org/x/crypto/argon2 (the IDKey variant for Argon2id). Provide a KDFParams struct, DefaultKDFParams returning {Time:3, Memory:65536, Threads:4, KeyLen:32}, a DeriveKey function with input validation (32-byte salt, non-empty passphrase, threads ≥ 1, memory ≥ 8192), a GenerateSalt function using crypto/rand, and a KeyFingerprint function returning the first 8 bytes of the key formatted as "xxxx:xxxx:xxxx:xxxx" in lowercase hex. Then write kdf_test.go testing determinism, salt variation, passphrase variation, salt randomness across 100 calls, and fingerprint format.

---

### T04 — Crypto Module: AES-GCM AEAD

**Goal**: Authenticated encryption per chunk with chunk-index AAD binding.

**Files to create:**
- `internal/crypto/aead.go`
- `internal/crypto/aead_test.go`
- `internal/crypto/zeroize.go`

**Dependencies**: T03.

**Detailed spec:**

```go
type Cipher struct {
    aead cipher.AEAD
}

func NewCipher(key []byte) (*Cipher, error)  // key must be 32 bytes

// Encrypts plaintext. Output layout: [12-byte nonce][ciphertext][16-byte tag]
// chunkIndex is fed as AAD so reordering is detected.
func (c *Cipher) Seal(plaintext []byte, chunkIndex uint32) ([]byte, error)

// Decrypts. Input must be in the format produced by Seal. AAD must match.
func (c *Cipher) Open(ciphertext []byte, chunkIndex uint32) ([]byte, error)

// Zeroes the underlying key material when called.
func (c *Cipher) Close()
```

**`zeroize.go`:**

```go
// Zero overwrites the slice with zeros. Use runtime.KeepAlive after to prevent
// dead-store elimination (best-effort; Go has no formal memory-zeroing guarantee).
func Zero(b []byte)
```

**Acceptance criteria:**
- Seal then Open with same chunkIndex returns original plaintext
- Open with wrong chunkIndex returns an authentication error
- Open with tampered ciphertext (single byte flip) returns an authentication error
- NewCipher with non-32-byte key returns an error
- Each Seal call uses a fresh random nonce (no reuse across 1000 calls with same plaintext)
- Empty plaintext is valid (produces nonce + tag, no ciphertext bytes)

**Suggested Prompt for Claude Code:**
> Implement internal/crypto/aead.go and zeroize.go per Task T04 of the implementation guide. Use crypto/aes and crypto/cipher (NewGCM). Define a Cipher struct wrapping cipher.AEAD. NewCipher validates 32-byte key length. Seal generates a random 12-byte nonce via crypto/rand, encrypts plaintext with chunkIndex (encoded as 4 big-endian bytes) as AAD, and returns nonce||ciphertext||tag. Open splits the input into nonce + ciphertext+tag, decrypts with matching AAD. Close zeros the key material. zeroize.go provides a Zero function using a loop and runtime.KeepAlive. Write aead_test.go with round-trip tests, AAD mismatch detection, tampering detection, key length validation, nonce uniqueness across 1000 calls, and empty plaintext handling.

---

### T05 — Compression Module

**Goal**: zstd wrapper with auto-skip for high-entropy input.

**Files to create:**
- `internal/compress/zstd.go`
- `internal/compress/zstd_test.go`

**Dependencies**: T01.

**External dependency to add**: `github.com/klauspost/compress/zstd`

**Detailed spec:**

```go
// Compress returns compressed bytes and a bool indicating whether compression
// was actually beneficial (>= 5% size reduction). If not beneficial, returns
// the original input and false.
func Compress(data []byte) (out []byte, used bool, err error)

func Decompress(data []byte) ([]byte, error)
```

Use zstd encoder with `WithEncoderLevel(zstd.SpeedDefault)` (level 3 equivalent).

**Acceptance criteria:**
- Highly compressible input (e.g., 100KB of repeated bytes) compresses to <10% and `used=true`
- High-entropy input (random bytes from crypto/rand) returns original bytes and `used=false`
- Round-trip Compress/Decompress on `used=true` output reproduces original
- Empty input compresses (returns valid empty zstd frame) and round-trips

**Suggested Prompt for Claude Code:**
> Implement internal/compress/zstd.go per Task T05 using github.com/klauspost/compress/zstd. Provide Compress(data) returning (compressed, used, err) where used is true only if compressed.length <= 0.95 * data.length. Provide Decompress(data) for the reverse. Use zstd.SpeedDefault encoder level. Encoder/decoder should be created per-call (simpler than pooling for v1). Write zstd_test.go testing: highly-compressible input (100KB of zeros) yields used=true and large size reduction; random bytes yield used=false and original returned; round-trip equality when used=true; empty input handling.

---

### T06 — Chunker

**Goal**: Split a byte stream into fixed-size 4 KiB chunks with the final chunk padded.

**Files to create:**
- `internal/chunker/chunker.go`
- `internal/chunker/chunker_test.go`

**Dependencies**: T01.

**Detailed spec:**

```go
const ChunkSize = 4096

type Chunk struct {
    Index   uint32
    Data    []byte // exactly ChunkSize bytes (last chunk is zero-padded)
    PadLen  uint16 // for the last chunk only; otherwise 0
}

// Split returns chunks plus the original byte length (so padding can be stripped).
func Split(data []byte) (chunks []Chunk, originalSize uint64)

// Join concatenates chunks, stripping padding from the last chunk based on originalSize.
func Join(chunks []Chunk, originalSize uint64) ([]byte, error)
```

`Join` validates:
- Chunk indices form a contiguous sequence starting at 0
- The total byte count after stripping padding equals originalSize

**Acceptance criteria:**
- Split then Join returns original bytes for inputs of size 0, 1, 4095, 4096, 4097, and 1 MiB
- Padded last chunk has correct PadLen
- Join with missing chunk index returns clear error
- Join with size mismatch returns clear error

**Suggested Prompt for Claude Code:**
> Implement internal/chunker/chunker.go per Task T06. Define ChunkSize = 4096, Chunk struct, Split, and Join functions per the spec. Padding bytes should be 0x00. Write chunker_test.go with table-driven tests for sizes 0, 1, 4095, 4096, 4097, 8192, and 1048576 verifying round-trip equality and correct PadLen on the final chunk. Add error-case tests for missing indices and size mismatches in Join.

---

### T07 — ECC Module

**Goal**: Reed-Solomon encoding with CRC-based erasure detection.

**Files to create:**
- `internal/ecc/reedsolomon.go`
- `internal/ecc/reedsolomon_test.go`

**Dependencies**: T06.

**External dependency to add**: `github.com/klauspost/reedsolomon`

**Detailed spec:**

```go
type ECCParams struct {
    DataShards   int // default 10
    ParityShards int // default 4
}

func DefaultECCParams() ECCParams { return ECCParams{10, 4} }
func ManifestECCParams() ECCParams { return ECCParams{8, 8} }

type Shard struct {
    Data []byte // ChunkSize + 4 bytes (CRC prefix)
}

// Encode takes DataShards chunks of ChunkSize bytes each. It prepends a
// 4-byte CRC-32C to each shard, then computes ParityShards parity shards.
// Returns DataShards + ParityShards total shards.
func Encode(chunks [][]byte, params ECCParams) ([]Shard, error)

// Decode takes (DataShards + ParityShards) shards in order. Shards with
// nil Data are treated as erasures. Shards with corrupted CRCs are also
// treated as erasures. Reconstructs and returns the DataShards data chunks
// (CRC stripped). Returns error if too many shards are unrecoverable.
func Decode(shards []Shard, params ECCParams) ([][]byte, error)
```

**Acceptance criteria:**
- Encode 10 chunks → 14 shards, each ChunkSize+4 bytes
- Decode with all 14 shards intact returns exact original data
- Decode with up to 4 nil shards still returns original data
- Decode with up to 4 CRC-corrupted shards still returns original data
- Decode with 5 missing shards returns "unrecoverable" error
- Manifest params (8+8) tolerate 8 erasures

**Suggested Prompt for Claude Code:**
> Implement internal/ecc/reedsolomon.go per Task T07 using github.com/klauspost/reedsolomon. Each shard is the chunk data prepended with a 4-byte CRC-32C (Castagnoli) so erasures can be detected post-hoc. Encode validates DataShards chunks of length 4096, prepends CRCs, then calls reedsolomon.New(...).Encode. Decode iterates shards: if Data is nil OR CRC doesn't match the trailing data, mark that shard's data as nil for the library's Reconstruct call. After reconstruction, verify all data shards have valid CRCs and strip them before returning. Provide DefaultECCParams (10+4) and ManifestECCParams (8+8). Write reedsolomon_test.go covering: clean round-trip, erasure recovery up to limit, CRC-corruption recovery, exceeding the recovery limit, and the manifest params.

---

### T08 — Pixel Codec (Grayscale)

**Goal**: Convert byte arrays to/from grayscale pixel matrices for 1920×1080 frames.

**Files to create:**
- `internal/pixelcodec/grayscale.go`
- `internal/pixelcodec/grayscale_test.go`

**Dependencies**: T01.

**Detailed spec:**

```go
const (
    FrameWidth      = 1920
    FrameHeight     = 1080
    BytesPerFrameGray = FrameWidth * FrameHeight // 2,073,600
)

// PackGrayscale takes up to BytesPerFrameGray bytes and returns a flat pixel
// buffer of exactly BytesPerFrameGray bytes (zero-padded if input is shorter).
// Pixel ordering is row-major: pixel(x, y) = buf[y*FrameWidth + x].
func PackGrayscale(data []byte) ([]byte, error)

// UnpackGrayscale takes a BytesPerFrameGray pixel buffer and a length, and
// returns the first `length` bytes (un-padding).
func UnpackGrayscale(pixels []byte, length int) ([]byte, error)
```

**Validation:**
- PackGrayscale rejects input longer than BytesPerFrameGray
- UnpackGrayscale rejects pixel buffer of wrong length or `length` greater than buffer size

**Acceptance criteria:**
- Round-trip with various data lengths (1, BytesPerFrameGray-1, BytesPerFrameGray)
- Padding bytes after data are 0x00
- Pixel ordering is documented and verified by inspecting a known input

**Suggested Prompt for Claude Code:**
> Implement internal/pixelcodec/grayscale.go per Task T08. Define the constants and the two functions. PackGrayscale copies input into a fresh BytesPerFrameGray buffer (zero-padded). UnpackGrayscale validates buffer length and returns the prefix slice. Both functions return descriptive errors on validation failure. Write grayscale_test.go covering round-trips at boundary lengths, padding correctness, and validation errors.

---

### T09 — Frame Builder & Parser

**Goal**: Assemble pixel matrices into structured video frames with sync markers and headers.

**Files to create:**
- `internal/framing/sync.go`
- `internal/framing/builder.go`
- `internal/framing/parser.go`
- `internal/framing/framing_test.go`

**Dependencies**: T07, T08.

**Detailed spec:**

**`sync.go`:**
```go
const (
    SyncRowCount    = 8  // top 8 pixel rows are sync
    HeaderRowCount  = 8  // next 8 rows are frame header
    PayloadRowStart = SyncRowCount + HeaderRowCount  // 16
    PayloadRowCount = FrameHeight - PayloadRowStart  // 1064
    PayloadBytes    = PayloadRowCount * FrameWidth   // 2,042,880
)

// SyncPattern returns the deterministic pattern for sync rows:
// alternating 0x00 / 0xFF in a known sequence the decoder can match.
func SyncPattern() []byte  // length = SyncRowCount * FrameWidth
```

The pattern: each row alternates 64-byte runs of 0x00 and 0xFF, with each row's offset shifted by 16 bytes from the previous, creating a diagonal-stripe visual signature unlikely to appear in random data.

**`builder.go`:**
```go
type Frame struct {
    Index        uint32  // 0-based frame number
    TotalFrames  uint32
    PayloadLen   uint32  // bytes in payload region (rest is zero-padded)
    Payload      []byte  // up to PayloadBytes
}

// Build serializes a Frame into a BytesPerFrameGray pixel buffer:
// [sync rows][header rows][payload + zero padding]
// The header rows encode (Index, TotalFrames, PayloadLen) using a small
// repetition code: each 4-byte field is repeated 32 times across the row,
// then the next field, etc., followed by a CRC-32C also repeated.
func Build(f Frame) ([]byte, error)
```

The header repetition code is simpler than a full Reed-Solomon and sufficient because the header is tiny (16 bytes total) and decoded with majority voting across repetitions.

**`parser.go`:**
```go
// Parse takes a BytesPerFrameGray pixel buffer and reconstructs a Frame.
// Returns error if sync pattern doesn't match or header CRC fails after
// majority voting.
func Parse(pixels []byte) (Frame, error)

// MatchesSync returns true if the buffer's first SyncRowCount rows match
// the expected sync pattern (allowing up to a small Hamming distance for
// robustness; default tolerance: 64 bit-flips).
func MatchesSync(pixels []byte) bool
```

**Acceptance criteria:**
- Build then Parse round-trips Frame fields exactly
- Modifying a single payload byte does not break parsing (payload integrity is the ECC layer's job)
- Modifying the sync row beyond tolerance causes MatchesSync to return false
- Parse with a wrong-CRC header (after majority voting) returns an error
- Header recovers correctly when up to ~30% of header bytes are corrupted (thanks to repetition)

**Suggested Prompt for Claude Code:**
> Implement internal/framing per Task T09. Start with sync.go defining the constants and SyncPattern function (deterministic, see spec for stripe pattern). Then builder.go with the Frame struct and Build function: write sync rows, header rows (each of the 4 fields - Index, TotalFrames, PayloadLen, CRC32C - repeated 32 times across a row of 1920 bytes; CRC is over the previous 12 bytes once-deduplicated), and payload region with zero padding. Then parser.go with Parse and MatchesSync: MatchesSync compares first SyncRowCount*FrameWidth bytes to SyncPattern() with Hamming distance tolerance of 64 bits; Parse extracts header fields by majority voting (mode of the 32 repetitions for each 4-byte field), validates CRC, then extracts payload[0:PayloadLen]. Write framing_test.go covering round-trip, payload-byte tolerance, sync corruption, header repetition recovery, and CRC validation.

---

### T10 — Video I/O: Encoder

**Goal**: Wrap ffmpeg as a subprocess to encode raw frames into an FFV1 MKV video.

**Files to create:**
- `internal/videoio/encoder.go`
- `internal/videoio/encoder_test.go`
- `internal/videoio/ffmpeg.go` (shared helpers)

**Dependencies**: T09.

**Detailed spec:**

**`ffmpeg.go`:**
```go
// CheckFFmpeg verifies ffmpeg is on PATH and supports FFV1.
// Returns a descriptive error if missing or unsupported.
func CheckFFmpeg() error

// FFmpegPath returns the resolved path (cached).
func FFmpegPath() (string, error)
```

**`encoder.go`:**
```go
type Encoder struct {
    cmd    *exec.Cmd
    stdin  io.WriteCloser
    stderr bytes.Buffer
}

// NewEncoder starts ffmpeg writing to outputPath. Frames are written via
// WriteFrame in raw grayscale at FrameWidth x FrameHeight, 30 fps.
// ffmpeg command:
//   ffmpeg -y -f rawvideo -pix_fmt gray -s 1920x1080 -r 30 -i - 
//          -c:v ffv1 -level 3 -coder 1 -context 1 -g 1 -slicecrc 1 outputPath
func NewEncoder(outputPath string) (*Encoder, error)

// WriteFrame writes one frame's pixel buffer (must be exactly BytesPerFrameGray bytes).
func (e *Encoder) WriteFrame(pixels []byte) error

// Close finalizes the video. Returns ffmpeg stderr if it exited with non-zero status.
func (e *Encoder) Close() error
```

**Acceptance criteria:**
- CheckFFmpeg returns error when ffmpeg is absent (test by overriding PATH)
- NewEncoder returns clear error if output path is unwritable
- After writing N frames and Close, the resulting MKV file plays in any FFV1-capable player and has exactly N frames (verified via `ffprobe`)
- WriteFrame rejects buffers of wrong size
- Close returns ffmpeg's stderr when exit status is non-zero

**Suggested Prompt for Claude Code:**
> Implement internal/videoio per Task T10. ffmpeg.go: CheckFFmpeg runs `ffmpeg -version` and `ffmpeg -codecs` looking for "ffv1" with encoder support; FFmpegPath uses exec.LookPath, cached via sync.Once. encoder.go: NewEncoder uses os/exec to start ffmpeg with the exact command in the spec, captures stderr to a buffer, returns an Encoder. WriteFrame validates buffer length and writes to ffmpeg's stdin. Close calls stdin.Close, then cmd.Wait, returning a wrapped error containing stderr if non-zero exit. Write encoder_test.go (skip if ffmpeg unavailable via t.Skip) verifying: bad output path errors out cleanly; writing 5 dummy frames produces a valid MKV (verify via exec.Command("ffprobe", ...) counting nb_frames); wrong-size buffer is rejected.

---

### T11 — Video I/O: Decoder

**Goal**: Wrap ffmpeg to extract raw frames from an MKV video.

**Files to create:**
- `internal/videoio/decoder.go`
- `internal/videoio/decoder_test.go`

**Dependencies**: T10.

**Detailed spec:**

```go
type Decoder struct {
    cmd    *exec.Cmd
    stdout io.ReadCloser
    stderr bytes.Buffer
}

// NewDecoder starts ffmpeg reading inputPath, outputting raw grayscale frames
// to stdout. ffmpeg command:
//   ffmpeg -i inputPath -f rawvideo -pix_fmt gray -
func NewDecoder(inputPath string) (*Decoder, error)

// ReadFrame reads exactly BytesPerFrameGray bytes from ffmpeg's stdout.
// Returns io.EOF when no more frames.
func (d *Decoder) ReadFrame() ([]byte, error)

// Close terminates ffmpeg and returns any error.
func (d *Decoder) Close() error
```

**Acceptance criteria:**
- ReadFrame returns full BytesPerFrameGray bytes per frame
- io.EOF after the last frame
- Reading from a non-existent file returns clear error
- Reading the video produced by T10's encoder yields back the exact frames written

**Suggested Prompt for Claude Code:**
> Implement internal/videoio/decoder.go per Task T11. NewDecoder starts ffmpeg with the command in the spec, capturing stdout. ReadFrame uses io.ReadFull to get exactly BytesPerFrameGray bytes; if it reads zero bytes returns io.EOF, partial reads return io.ErrUnexpectedEOF. Close calls stdout.Close then cmd.Wait. Write decoder_test.go: create a video using the T10 encoder with 5 known frames, decode and verify each frame's bytes match exactly; non-existent file error case; reading past EOF returns io.EOF.

---

### T12 — Header Encryption Wrapper

**Goal**: Encrypt the header's sensitive fields before writing to the manifest frame.

**Files to create:**
- `internal/container/encrypted_header.go`
- `internal/container/encrypted_header_test.go`

**Dependencies**: T02, T04.

**Detailed spec:**

The full header has two sections: a **public prefix** (magic, version, salt, KDF params — needed to derive the key) and an **encrypted body** (everything else, including the original filename which must not leak).

```go
// EncryptedHeaderBytes returns the manifest-frame payload:
// [public prefix][encrypted body][CRC]
// The public prefix is plaintext. The encrypted body is the AEAD-sealed
// remaining fields with chunkIndex=0 as AAD. CRC covers everything.
func EncryptedHeaderBytes(h *Header, cipher *crypto.Cipher) ([]byte, error)

// ParseEncryptedHeader reads the public prefix to get salt+KDF params (so
// caller can prompt for passphrase and derive key), then accepts a cipher
// to decrypt the body. Returns the fully-populated Header.
//
// Two-phase: first call ReadPublicPrefix(data) to get what's needed for KDF,
// then DecryptBody(data, cipher) to get the full Header.
func ReadPublicPrefix(data []byte) (PublicPrefix, error)
func DecryptBody(data []byte, cipher *crypto.Cipher) (*Header, error)

type PublicPrefix struct {
    Version       uint16
    Flags         uint16
    Salt          []byte
    KDFParams     crypto.KDFParams
}
```

**Acceptance criteria:**
- EncryptedHeaderBytes then DecryptBody returns equal Header
- Wrong key in DecryptBody returns AEAD authentication error
- Tampering with public prefix is caught by CRC
- Tampering with encrypted body is caught by AEAD tag
- ReadPublicPrefix succeeds without a key

**Suggested Prompt for Claude Code:**
> Implement internal/container/encrypted_header.go per Task T12. The public prefix layout (40 bytes) is: 8 magic + 2 version + 2 flags + 32 salt + 4 Argon2.Time + 4 Argon2.Memory + 4 Argon2.Threads + 4 prefix-CRC32C. The encrypted body wraps the remaining Header fields (originalSize, hash, chunkCount, eccParams, filenameLen, filename) serialized with encoding/binary, then sealed with cipher.Seal at chunkIndex=0. Final layout: [public prefix][uint32 sealed-body-length][sealed body][CRC32C of everything]. Provide the three functions per spec. Write encrypted_header_test.go for full round-trip with correct cipher, wrong-key failure (use a different cipher), prefix tampering detection, body tampering detection, and ReadPublicPrefix-without-cipher success.

---

### T13 — Encode Pipeline

**Goal**: End-to-end orchestration from input file to output video.

**Files to create:**
- `internal/pipeline/encode.go`
- `internal/pipeline/encode_test.go`

**Dependencies**: T03, T04, T05, T06, T07, T08, T09, T10, T12.

**Detailed spec:**

```go
type EncodeOptions struct {
    InputPath    string
    OutputPath   string
    Passphrase   []byte
    KDFParams    crypto.KDFParams  // zero value uses DefaultKDFParams
    ECCParams    ecc.ECCParams     // zero value uses DefaultECCParams
    Compress     bool              // attempt compression; auto-skip if not beneficial
    ProgressFunc func(stage string, done, total int)  // optional
}

func Encode(opts EncodeOptions) error
```

**Pipeline stages (each a goroutine connected by channels):**
1. **Read & hash**: stream the file, computing SHA-256 incrementally
2. **Compress** (optional): zstd the buffered file content
3. **Chunk**: split into 4 KiB chunks
4. **Encrypt**: AES-GCM each chunk with its index as AAD
5. **ECC group**: collect every 10 chunks into an ECC group, generate 4 parity shards
6. **Pack into frames**: each frame holds floor(PayloadBytes / shardSize) shards (shard size is 4 KiB + 4 byte CRC + 32 byte nonce/tag wrapping). Compute total frames in advance.
7. **Write manifest frame** (frame 0): encrypted header
8. **Write data frames**
9. **Write manifest frame again** (final frame): for redundancy
10. **Close encoder**, report success

**Memory bounds**: For files larger than 256 MB, skip the in-memory buffer; stream chunks directly. (For v1 simplicity, you can require in-memory; mark streaming as a TODO.)

**Acceptance criteria:**
- Encode a known test file end-to-end produces a valid MKV
- Output file's manifest frame parses correctly with the right key
- Frame count matches the calculated total
- Encoding is deterministic given fixed nonces (test with mocked random source)
- ProgressFunc is called at each stage if provided

**Suggested Prompt for Claude Code:**
> Implement internal/pipeline/encode.go per Task T13. The Encode function orchestrates the pipeline. For v1, load the file fully into memory (add TODO for streaming). Steps in order: open input, compute SHA-256 and read all bytes; if Compress is requested call compress.Compress; chunker.Split into chunks; derive key via crypto.DeriveKey; create cipher; build the Header struct (set OriginalSize, OriginalSHA256, ChunkCount, ECC params, filename = filepath.Base of input path, flags); call container.EncryptedHeaderBytes for the manifest; encrypt each chunk via cipher.Seal with chunk index as uint32 AAD; group every DataShards encrypted chunks (pad final group with zero chunks if needed) and run ecc.Encode to get shards; calculate total frames as 1 + ceil(totalShards / shardsPerFrame) + 1 for the duplicate manifest; create encoder via videoio.NewEncoder; build manifest frame 0, write it; iterate shards packing them into frames (use framing.Build), write each; build duplicate manifest as the final frame; close encoder. Use ProgressFunc callbacks if non-nil. Don't actually use channels/goroutines in v1 — sequential is fine for clarity. Write encode_test.go using a small fixture file: encode it, then use ffprobe to verify frame count; verify file exists and is a valid MKV.

---

### T14 — Decode Pipeline

**Goal**: End-to-end orchestration from input video to recovered file.

**Files to create:**
- `internal/pipeline/decode.go`
- `internal/pipeline/decode_test.go`

**Dependencies**: T11, T13.

**Detailed spec:**

```go
type DecodeOptions struct {
    InputPath    string
    OutputPath   string
    Passphrase   []byte
    ProgressFunc func(stage string, done, total int)
}

func Decode(opts DecodeOptions) error
```

**Pipeline stages:**
1. Open the video via `videoio.NewDecoder`
2. Read frame 0, parse it via `framing.Parse`
3. Extract the manifest payload, call `container.ReadPublicPrefix` to get salt + KDF params
4. Derive key from passphrase + salt
5. Create cipher, call `container.DecryptBody` to get full Header
6. Read remaining frames, parse each, collect payloads
7. Reassemble shards: split each frame's payload back into shards (size: 4 KiB + 4-byte CRC = 4100 bytes each plus the 28-byte AEAD overhead per chunk applied earlier)
8. Group shards into ECC groups, decode each (using CRC-based erasure detection)
9. Decrypt each chunk with `cipher.Open` and matching index as AAD
10. Decompress if `FlagCompressed` is set
11. Verify SHA-256 matches `Header.OriginalSHA256`; abort with error if not
12. Strip padding using `Header.OriginalSize`
13. Write to output path

If the first manifest frame fails to parse, fall back to the last frame.

**Acceptance criteria:**
- Decoding a video produced by Encode reconstructs the exact original bytes
- SHA-256 verification catches any silent corruption
- Wrong passphrase returns clear authentication error (not a cryptic one)
- Missing input file returns clear error

**Suggested Prompt for Claude Code:**
> Implement internal/pipeline/decode.go per Task T14. Decode opens the video, reads frames sequentially. For frame 0: parse with framing.Parse, call container.ReadPublicPrefix on the payload, derive key with the user's passphrase + salt + KDF params, create cipher, call container.DecryptBody to get the full Header. If frame 0 fails, buffer all frames, try the last one as fallback (logging a warning). Iterate the data frames (between manifest frames), parse each, append payload bytes to a shard buffer. Calculate shard layout: each chunk after encryption is len(plaintext) + 28 bytes (12 nonce + 16 tag); after ECC each shard adds 4-byte CRC. Split the shard buffer by shard size. Group into ECC groups and decode each with ecc.Decode. Concatenate decoded chunks. Decrypt each chunk via cipher.Open with chunk index as AAD. Decompress if FlagCompressed. Compute SHA-256 and compare to Header.OriginalSHA256, returning an error like "integrity check failed: file may be corrupted" if mismatch. Strip to OriginalSize. Write to OutputPath. Wrong passphrase produces an error like "incorrect passphrase or corrupted header". Write decode_test.go that calls Encode then Decode on fixture files, verifying byte equality and SHA match.

---

### T15 — CLI: Cobra Setup

**Goal**: Build the user-facing CLI with cobra.

**Files to create/modify:**
- `cmd/videovault/main.go` (replace scaffold)
- `cmd/videovault/encode.go`
- `cmd/videovault/decode.go`
- `cmd/videovault/inspect.go`
- `cmd/videovault/verify.go`
- `cmd/videovault/passphrase.go` (helpers for secure passphrase input)

**Dependencies**: T13, T14.

**External dependency to add**: `github.com/spf13/cobra`, `golang.org/x/term`

**Detailed spec:**

**Commands:**

```
videovault encode <input> [--out <path>] [--no-compress]
videovault decode <input> [--out <path>]
videovault inspect <video>
videovault verify <video>
videovault version
```

**Common behavior:**
- Passphrase is read from stdin via `golang.org/x/term.ReadPassword` (no echo)
- Encode: prompt twice (with confirmation), display key fingerprint, allow the user to abort
- Decode: prompt once
- Default `--out` for encode: `<input>.mkv`
- Default `--out` for decode: read filename from header
- All errors print to stderr; exit code 1 on failure
- Progress is shown to stderr as `[stage] done/total` lines, throttled to ≤10 updates/sec

**`inspect` output:**
- Public prefix info only (version, flags, KDF params, salt as hex)
- Frame count from ffprobe
- "Filename and size are encrypted" notice

**`verify` output:**
- Reads all frames, checks sync patterns and header CRCs
- Reports any sync mismatches or header errors per frame
- Does NOT decrypt

**Acceptance criteria:**
- `videovault encode test.txt` creates `test.txt.mkv` after passphrase prompt
- `videovault decode test.txt.mkv` recovers `test.txt` after passphrase prompt
- `videovault inspect test.txt.mkv` shows metadata without prompting
- `videovault --help` and per-command help text are clear
- Exit codes: 0 on success, 1 on user error or processing failure, 2 on usage error

**Suggested Prompt for Claude Code:**
> Implement the CLI per Task T15 using github.com/spf13/cobra. main.go creates the root command "videovault" with version subcommand and registers encode/decode/inspect/verify. passphrase.go provides ReadPassphrase(prompt string) ([]byte, error) using golang.org/x/term.ReadPassword on stdin file descriptor with prompt printed to stderr; provide ReadPassphraseConfirmed for the encode flow (prompts twice, errors if mismatch). encode.go wires `videovault encode` to the pipeline.Encode function, with --out and --no-compress flags. After deriving the key, print the fingerprint to stderr and ask "Continue? [y/N]". decode.go wires to pipeline.Decode. inspect.go reads frame 0 of the input video via videoio.NewDecoder, parses the frame, calls container.ReadPublicPrefix, prints fields. verify.go iterates all frames calling framing.MatchesSync and framing.Parse, summarizing pass/fail per frame. Use cobra's RunE so errors propagate. Set os.Exit codes via cobra's standard mechanism. Make sure all errors go to stderr with a "videovault: " prefix.

---

### T16 — Integration Test Suite

**Goal**: End-to-end tests covering realistic scenarios.

**Files to create:**
- `test/integration_test.go`
- `test/fixtures/` (small text file, small binary, ~5MB random binary, an image)

**Dependencies**: T15.

**Detailed spec:**

Test cases:
1. **Round-trip text file**: encode then decode a small UTF-8 text file, verify byte equality
2. **Round-trip binary**: encode then decode a binary file (use a real .png or a generated random binary)
3. **Round-trip larger file**: 5 MB random binary, verify byte equality and SHA-256 match
4. **Round-trip empty file**: 0 bytes input
5. **Wrong passphrase**: decode with the wrong passphrase fails with a clear error
6. **Compression-skip**: encoding an already-compressed file (e.g., a .zip fixture) results in `FlagCompressed=false` in header
7. **Inspect**: after encode, `inspect` shows correct metadata
8. **Verify**: after encode, `verify` reports all frames OK

Tests should:
- Skip cleanly if ffmpeg is not installed (`t.Skip("ffmpeg not available")`)
- Use `t.TempDir()` for output paths
- Use `testing.Short()` to skip the 5 MB test in `-short` mode

**Acceptance criteria:**
- All tests pass on Linux and macOS in CI
- Tests are independent (no ordering dependencies)
- Total runtime under 30 seconds in non-short mode

**Suggested Prompt for Claude Code:**
> Implement test/integration_test.go per Task T16. Create test fixtures programmatically in TestMain or per-test if simple (small text, deterministic random binary via math/rand seeded with a constant). For each test case: skip if videoio.CheckFFmpeg returns error; use t.TempDir for output paths; call pipeline.Encode then pipeline.Decode and bytes.Equal the result. The wrong-passphrase test should expect a non-nil error with message containing "passphrase" or "authentication". The compression-skip test creates a fixture by zstd-compressing some data first (so it's already high-entropy), encodes it, then opens the output's frame 0 and checks the flags. The inspect/verify tests can call into the cmd package functions if they're exported, or shell out via exec to the built binary (prefer the latter for true integration testing). Use testing.Short() to skip the 5 MB test.

---

### T17 — Corruption Recovery Tests

**Goal**: Verify ECC actually recovers from realistic corruption patterns.

**Files to create:**
- `test/corruption_test.go`

**Dependencies**: T16.

**Detailed spec:**

Test cases:
1. **Single byte flip in payload**: should decode successfully (CRC catches it, ECC recovers)
2. **Single full chunk corrupted (4 KiB zeroed)**: should decode (1 of 4 erasures used)
3. **Four chunks in same ECC group corrupted**: should still decode (at the limit)
4. **Five chunks in same ECC group corrupted**: should fail with clear "unrecoverable" error
5. **Manifest frame 0 corrupted**: should fall back to final manifest frame and succeed
6. **Both manifest frames corrupted**: should fail with clear "header unrecoverable" error
7. **Random byte-level corruption at 1% rate**: should decode successfully (well within ECC)
8. **Random corruption at 30% rate**: should fail (beyond ECC capacity)

Corruption is applied by:
- Reading the encoded MKV
- Decoding back to raw frames via ffmpeg
- Modifying specific bytes
- Re-encoding to MKV (lossless FFV1, so modifications survive)

Or simpler: write a helper that takes the raw frame buffer pre-encoding and corrupts it before ffmpeg, then encode + decode.

**Acceptance criteria:**
- All tests pass
- Tests clearly document which corruption pattern they simulate
- Failures produce useful error messages (not "index out of range")

**Suggested Prompt for Claude Code:**
> Implement test/corruption_test.go per Task T17. Create a helper that performs a corrupt-then-decode flow: encode a fixture, decode the MKV to raw frames in-memory using videoio.NewDecoder, apply a corruption function to specified frames/bytes, re-encode using videoio.NewEncoder to a temp file, then call pipeline.Decode and return the result. Implement test cases for each scenario in the spec. For "random corruption at X%" tests, use math/rand with a fixed seed for determinism. Verify recoverable cases reproduce the original bytes exactly, and unrecoverable cases return descriptive errors.

---

### T18 — README and Documentation

**Goal**: Polished README explaining what VideoVault is, how to use it, and how it works.

**Files to create/modify:**
- `README.md` (replace placeholder)
- `docs/FORMAT.md` — detailed binary format spec
- `docs/SECURITY.md` — threat model and crypto choices
- `docs/EXAMPLES.md` — usage walkthroughs

**Dependencies**: T15.

**README must include:**
- One-paragraph elevator pitch
- "What is this for / not for" section
- Installation: `go install`, `make build`, ffmpeg requirement
- Quick start: 3 commands showing encode + decode
- Diagram of the pipeline (ASCII art is fine)
- Brief security summary with link to SECURITY.md
- License (MIT recommended)
- Acknowledgments (klauspost/reedsolomon, ffmpeg)

**Acceptance criteria:**
- A new user can install and run a successful round-trip from README alone
- All command examples actually work as written
- Cross-links between README, FORMAT.md, SECURITY.md, EXAMPLES.md

**Suggested Prompt for Claude Code:**
> Write README.md, docs/FORMAT.md, docs/SECURITY.md, and docs/EXAMPLES.md per Task T18. README is the entry point — keep it skimmable. FORMAT.md should be exhaustive: byte-by-byte header layout, frame layout with ASCII diagrams, ECC parameters, all magic constants. SECURITY.md should state the threat model (untrusted video file, trusted local machine), explain crypto choices (Argon2id rationale, AES-GCM rationale, AAD usage), list explicit non-goals (side channels, key compromise, quantum), and describe what metadata is and isn't visible. EXAMPLES.md walks through 3-4 scenarios: encrypting a tax return for cold storage, sharing a file via a video platform, batch-encoding a directory. Reference the implementation guide (this file) for developers.

---

### T19 — Stretch: RGB Mode

**Goal**: Optional 3× density via RGB pixel encoding.

**Files to create:**
- `internal/pixelcodec/rgb.go`
- `internal/pixelcodec/rgb_test.go`

**Files to modify:**
- `internal/framing/builder.go` (add mode parameter)
- `internal/videoio/encoder.go` (support yuv444p pixel format)
- `internal/pipeline/encode.go` (wire `--rgb` flag through)
- `cmd/videovault/encode.go` (add `--rgb` flag)

**Dependencies**: T18 (only attempt if everything else is solid).

**Detailed spec:**
- RGB mode uses `yuv444p` pixel format (full chroma resolution, no subsampling)
- 3 bytes per pixel → BytesPerFrameRGB = FrameWidth * FrameHeight * 3 = 6,220,800
- Frame layout proportionally larger but otherwise identical
- Header gains `FlagRGBMode` (already defined in T02)
- ffmpeg encoder command: `-pix_fmt yuv444p` instead of `gray`; same FFV1 options
- Decoder must check the header's flag and configure ffmpeg's output pixel format accordingly

**Acceptance criteria:**
- Round-trip equality holds in RGB mode
- File output is roughly 1/3 the frame count of grayscale mode for the same input
- All existing grayscale tests still pass

**Suggested Prompt for Claude Code:**
> Implement Task T19 (stretch goal). Add internal/pixelcodec/rgb.go mirroring grayscale.go but with 3 bytes per pixel and BytesPerFrameRGB constant. Update framing.Build and Parse to accept a Mode (grayscale or RGB) parameter; payload size scales accordingly. Update videoio.NewEncoder/Decoder to accept a pixel format argument and pass `-pix_fmt yuv444p` for RGB. In pipeline.Encode/Decode, branch on FlagRGBMode in the header. Add `--rgb` to the encode CLI command. Run all existing tests in both modes to confirm grayscale isn't broken.

---

## 6. Implementation Order Summary

| Day | Tasks |
|---|---|
| 1 | T01, T02, T03, T04, T05, T06 |
| 2 | T07, T08, T09 |
| 3 | T10, T11, T12 |
| 4 | T13, T14, T15 |
| 5 | T16, T17, T18 (T19 if time permits) |

---

## 7. Common Pitfalls and How to Avoid Them

- **Pixel buffer sizing**: ffmpeg expects exact byte counts per frame. An off-by-one in BytesPerFrameGray will produce silently misaligned output. Always use the constant; never compute on the fly.

- **AAD mismatch**: AES-GCM with mismatched AAD looks identical to a wrong key. When debugging "wrong passphrase" errors that aren't actually wrong passphrases, verify chunk indices are passed consistently to Seal and Open.

- **CRC polynomial**: Always use Castagnoli (CRC-32C). Don't mix with the default IEEE polynomial.

- **Endianness**: All multi-byte fields are big-endian. The `encoding/binary.BigEndian` package is your friend.

- **ffmpeg stderr**: ffmpeg writes useful error messages to stderr. Always capture it; surface it on failure. The biggest debugging time-sink is "ffmpeg failed" with no detail.

- **Don't trust frame timing**: Decoders can produce slightly different frame counts than expected if the input video has trailing metadata. Always honor `TotalFrames` from the parsed frame headers, not just the count of frames received.

- **Memory blowup**: A 1 GB input becomes ~30 minutes of 30fps video at 1080p, holding all frames in memory will OOM. The "load fully into memory" simplification in v1 is fine for files up to ~256 MB; document this limit.

- **Test fixtures in version control**: Don't commit large binary fixtures. Generate them in TestMain or use small ones.

- **Argon2 timing in tests**: Argon2 with default params takes ~100ms per derivation. Use weaker params (e.g., Time=1, Memory=8192) in tests via a test helper.

---

## 8. Definition of Done (v1)

- [ ] All tasks T01–T18 complete with passing tests
- [ ] `make test` passes on Linux and macOS
- [ ] `go vet ./...` clean
- [ ] README round-trip example works for a new user
- [ ] A 100 MB file round-trips byte-for-byte
- [ ] Tampered videos fail authentication, not silently corrupt
- [ ] Bounded corruption (within ECC limits) is automatically recovered
- [ ] `videovault inspect` works without a passphrase
- [ ] CLI errors are clear and actionable

---

*End of Implementation Guide*
