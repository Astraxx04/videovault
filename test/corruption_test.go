// Corruption recovery tests live in this file.
// See integration_test.go for the package-level doc comment.
//
// Corruption is applied by:
//  1. Encoding a fixture file to MKV.
//  2. Reading all frames back as raw pixel buffers via ffmpeg.
//  3. Modifying specific bytes in the pixel data.
//  4. Re-encoding the corrupted pixel data to a new MKV (FFV1 is lossless, so
//     modifications are preserved exactly).
//  5. Calling pipeline.Decode on the corrupted MKV and observing the result.
package e2etest

import (
	"bytes"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Astraxx04/videovault/internal/chunker"
	"github.com/Astraxx04/videovault/internal/framing"
	"github.com/Astraxx04/videovault/internal/pipeline"
	"github.com/Astraxx04/videovault/internal/pixelcodec"
	"github.com/Astraxx04/videovault/internal/videoio"
)

const (
	// corrTestPass is the passphrase used across all corruption tests.
	corrTestPass = "corruption-test-passphrase"

	// encShardSize = chunk data (4096) + CRC-32C prefix (4) + AEAD overhead (28).
	// Matches the internal pipeline constant encryptedShardSize.
	encShardSize = chunker.ChunkSize + 4 + 28 // 4128 bytes

	// framePayloadStart is the byte offset where the payload region begins within
	// a raw pixel buffer: (SyncRowCount + HeaderRowCount) * FrameWidth.
	framePayloadStart = framing.PayloadRowStart * pixelcodec.FrameWidth // 30 720
)

// corruptAndDecode is the core test helper.
//
//  1. Encode data → origMKV.
//  2. Read all frames back as pixel buffers.
//  3. Call corrupt(frames) to modify pixel data in-place.
//  4. Re-encode the corrupted frames → corrMKV.
//  5. Decode corrMKV and return (recovered bytes, error).
//
// corruptAndDecode fails the test on infrastructure errors (ffmpeg, I/O); only
// errors from the decode step are returned to the caller.
func corruptAndDecode(t *testing.T, data []byte, corrupt func(frames [][]byte)) ([]byte, error) {
	t.Helper()

	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.bin")
	origMKV := filepath.Join(dir, "original.mkv")
	corrMKV := filepath.Join(dir, "corrupted.mkv")
	outPath := filepath.Join(dir, "recovered.bin")

	// ── Step 1: encode ──────────────────────────────────────────────────────
	if err := os.WriteFile(inPath, data, 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}
	if err := pipeline.Encode(pipeline.EncodeOptions{
		InputPath:  inPath,
		OutputPath: origMKV,
		Passphrase: []byte(corrTestPass),
		KDFParams:  fastKDF(), // defined in integration_test.go (same package)
	}); err != nil {
		t.Fatalf("Encode: %v", err)
	}

	// ── Step 2: read all frames ─────────────────────────────────────────────
	dec, err := videoio.NewDecoder(origMKV, pixelcodec.GrayscaleMode)
	if err != nil {
		t.Fatalf("NewDecoder: %v", err)
	}
	var frames [][]byte
	for {
		px, err := dec.ReadFrame()
		if err == io.EOF {
			break
		}
		if err != nil {
			dec.Close() //nolint:errcheck
			t.Fatalf("ReadFrame: %v", err)
		}
		cp := make([]byte, len(px)) // copy so corruption is isolated
		copy(cp, px)
		frames = append(frames, cp)
	}
	dec.Close() //nolint:errcheck

	// ── Step 3: apply corruption ────────────────────────────────────────────
	corrupt(frames)

	// ── Step 4: re-encode corrupted frames ──────────────────────────────────
	enc, err := videoio.NewEncoder(corrMKV, pixelcodec.GrayscaleMode)
	if err != nil {
		t.Fatalf("NewEncoder: %v", err)
	}
	for _, px := range frames {
		if err := enc.WriteFrame(px); err != nil {
			enc.Close() //nolint:errcheck
			t.Fatalf("WriteFrame: %v", err)
		}
	}
	if err := enc.Close(); err != nil {
		t.Fatalf("encoder Close: %v", err)
	}

	// ── Step 5: decode the corrupted MKV ────────────────────────────────────
	decErr := pipeline.Decode(pipeline.DecodeOptions{
		InputPath:  corrMKV,
		OutputPath: outPath,
		Passphrase: []byte(corrTestPass),
	})
	if decErr != nil {
		return nil, decErr
	}
	out, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read recovered: %v", err)
	}
	return out, nil
}

// zeroShardInFrame zeroes the encrypted shard at shardIndex within the payload
// region of the given frame pixel buffer. Zeroing any byte of an AEAD
// ciphertext causes authentication to fail, which the pipeline converts into
// an ECC erasure.
func zeroShardInFrame(pixels []byte, shardIndex int) {
	start := framePayloadStart + shardIndex*encShardSize
	end := start + encShardSize
	clear(pixels[start:end])
}

// corruptSync flips every byte in the sync-row region of a pixel buffer,
// producing a Hamming distance far above the 64-bit tolerance and ensuring
// framing.Parse returns an error for that frame.
func corruptSync(pixels []byte) {
	syncEnd := framing.SyncRowCount * pixelcodec.FrameWidth
	for i := 0; i < syncEnd; i++ {
		pixels[i] ^= 0xFF
	}
}

// fixture returns size deterministic pseudo-random bytes (seed 2025).
// High-entropy data prevents any incidental compression from masking issues.
func fixture(size int) []byte {
	r := rand.New(rand.NewSource(2025))
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(r.Intn(256))
	}
	return b
}

// ---- Shard-level corruption tests ------------------------------------------
//
// The fixture is 40 KiB = 10 × 4096-byte chunks → 1 ECC group (DefaultECCParams
// = 10 data + 4 parity = 14 shards).  All 14 shards occupy the payload of a
// single data frame (frame index 1; manifest frames are at 0 and 2).

// TestCorruptSingleByte flips one byte inside the first encrypted shard.
// AES-GCM authentication fails → pipeline treats the shard as an ECC erasure →
// Reed-Solomon reconstructs the missing data shard from parity (1 of 4 used).
func TestCorruptSingleByte(t *testing.T) {
	skipNoFFmpeg(t)
	data := fixture(40 * 1024)

	got, err := corruptAndDecode(t, data, func(frames [][]byte) {
		frames[1][framePayloadStart+100] ^= 0xFF // flip one byte inside shard 0
	})
	if err != nil {
		t.Fatalf("unexpected decode error after single-byte flip: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Error("recovered data does not match original after single-byte flip")
	}
}

// TestCorruptSingleFullShard zeroes the entire first encrypted shard (4128 B).
// AEAD authentication fails → erasure → ECC recovers (1 of 4 parities used).
func TestCorruptSingleFullShard(t *testing.T) {
	skipNoFFmpeg(t)
	data := fixture(40 * 1024)

	got, err := corruptAndDecode(t, data, func(frames [][]byte) {
		zeroShardInFrame(frames[1], 0)
	})
	if err != nil {
		t.Fatalf("unexpected decode error after zeroing one shard: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Error("recovered data mismatch after zeroing one shard")
	}
}

// TestCorruptFourShardsAtECCLimit zeroes four shards (indices 0–3) in the
// single ECC group — exactly the maximum the 10+4 Reed-Solomon code can
// correct. The decode must succeed.
func TestCorruptFourShardsAtECCLimit(t *testing.T) {
	skipNoFFmpeg(t)
	data := fixture(40 * 1024)

	got, err := corruptAndDecode(t, data, func(frames [][]byte) {
		for i := 0; i < 4; i++ {
			zeroShardInFrame(frames[1], i)
		}
	})
	if err != nil {
		t.Fatalf("unexpected decode error at 4-shard ECC limit: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Error("recovered data mismatch at ECC limit (4 corrupted shards)")
	}
}

// TestCorruptFiveShardsExceedsECCLimit zeroes five shards (indices 0–4),
// exceeding the four-shard recovery capacity of the 10+4 code.
// pipeline.Decode must return a descriptive error.
func TestCorruptFiveShardsExceedsECCLimit(t *testing.T) {
	skipNoFFmpeg(t)
	data := fixture(40 * 1024)

	_, err := corruptAndDecode(t, data, func(frames [][]byte) {
		for i := 0; i < 5; i++ {
			zeroShardInFrame(frames[1], i)
		}
	})
	if err == nil {
		t.Fatal("expected ECC decode error with 5 corrupted shards, got nil")
	}
	msg := err.Error()
	if !strings.Contains(msg, "unrecoverable") &&
		!strings.Contains(msg, "ECC") &&
		!strings.Contains(msg, "too many") {
		t.Errorf("error should describe ECC failure, got: %v", err)
	}
}

// ---- Manifest-frame corruption tests ---------------------------------------

// TestCorruptManifestFrameZeroFallback corrupts the sync region of the first
// manifest frame (index 0), so framing.Parse rejects it.
// The pipeline should fall back to the last manifest frame (index 2) and
// recover the file without error.
func TestCorruptManifestFrameZeroFallback(t *testing.T) {
	skipNoFFmpeg(t)
	data := fixture(40 * 1024)

	got, err := corruptAndDecode(t, data, func(frames [][]byte) {
		corruptSync(frames[0]) // first manifest only
	})
	if err != nil {
		t.Fatalf("expected successful fallback to last manifest, got: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Error("recovered data mismatch after manifest-0 corruption with fallback")
	}
}

// TestCorruptBothManifestsFails corrupts the sync region of both manifest
// frames (indices 0 and last). The pipeline has no fallback and must return a
// descriptive error mentioning that the header is unrecoverable.
func TestCorruptBothManifestsFails(t *testing.T) {
	skipNoFFmpeg(t)
	data := fixture(40 * 1024)

	_, err := corruptAndDecode(t, data, func(frames [][]byte) {
		corruptSync(frames[0])
		corruptSync(frames[len(frames)-1])
	})
	if err == nil {
		t.Fatal("expected error when both manifest frames are corrupted, got nil")
	}
	msg := err.Error()
	if !strings.Contains(msg, "manifest") &&
		!strings.Contains(msg, "unrecoverable") &&
		!strings.Contains(msg, "parse") {
		t.Errorf("error should describe manifest failure, got: %v", err)
	}
}

// ---- Random-selection corruption tests -------------------------------------
//
// These tests use math/rand with fixed seeds to select which shards to corrupt,
// ensuring deterministic results across runs.

// TestCorruptRandomWithinECCLimit randomly selects 2 of the 14 shards to zero
// (a fixed seed guarantees reproducibility).  Two erasures are well within the
// four-shard parity capacity; decode must succeed.
func TestCorruptRandomWithinECCLimit(t *testing.T) {
	skipNoFFmpeg(t)
	data := fixture(40 * 1024)

	const totalShards = 14 // 10 data + 4 parity for a 40 KiB file (1 ECC group)

	got, err := corruptAndDecode(t, data, func(frames [][]byte) {
		r := rand.New(rand.NewSource(100))
		for _, idx := range r.Perm(totalShards)[:2] { // corrupt exactly 2 of 14
			zeroShardInFrame(frames[1], idx)
		}
	})
	if err != nil {
		t.Fatalf("unexpected error with 2 random corrupted shards (within ECC limit): %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Error("recovered data mismatch with 2 random corrupted shards")
	}
}

// TestCorruptRandomBeyondECCLimit randomly selects 6 of the 14 shards to zero
// (fixed seed for reproducibility).  Six erasures exceed the four-shard parity
// capacity; decode must fail.
func TestCorruptRandomBeyondECCLimit(t *testing.T) {
	skipNoFFmpeg(t)
	data := fixture(40 * 1024)

	const totalShards = 14

	_, err := corruptAndDecode(t, data, func(frames [][]byte) {
		r := rand.New(rand.NewSource(200))
		for _, idx := range r.Perm(totalShards)[:6] { // corrupt 6 of 14 (> 4 parity)
			zeroShardInFrame(frames[1], idx)
		}
	})
	if err == nil {
		t.Fatal("expected ECC decode error with 6 random corrupted shards, got nil")
	}
}
