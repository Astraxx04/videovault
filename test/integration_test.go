// Package e2etest provides end-to-end and corruption-recovery tests for the
// VideoVault pipeline. These tests exercise the full encode→decode path and
// require ffmpeg to be installed; they skip cleanly when ffmpeg is absent.
package e2etest

import (
	"bytes"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/Astraxx04/videovault/internal/container"
	vvcrypto "github.com/Astraxx04/videovault/internal/crypto"
	"github.com/Astraxx04/videovault/internal/framing"
	"github.com/Astraxx04/videovault/internal/pipeline"
	"github.com/Astraxx04/videovault/internal/pixelcodec"
	"github.com/Astraxx04/videovault/internal/videoio"
)

// fastKDF returns Argon2 params tuned for speed rather than security —
// suitable for tests where key strength is irrelevant.
func fastKDF() vvcrypto.KDFParams {
	return vvcrypto.KDFParams{Time: 1, Memory: 8192, Threads: 1, KeyLen: 32}
}

// skipNoFFmpeg skips t if ffmpeg is not installed on this machine.
func skipNoFFmpeg(t *testing.T) {
	t.Helper()
	if err := videoio.CheckFFmpeg(); err != nil {
		t.Skipf("ffmpeg not available: %v", err)
	}
}

// roundTrip encodes data to a temporary MKV with a fixed passphrase and then
// decodes it back, returning the recovered bytes. It fails the test on any error.
func roundTrip(t *testing.T, data []byte, compress bool) []byte {
	t.Helper()

	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.bin")
	mkvPath := filepath.Join(dir, "output.mkv")
	outPath := filepath.Join(dir, "recovered.bin")

	if err := os.WriteFile(inPath, data, 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	encOpts := pipeline.EncodeOptions{
		InputPath:  inPath,
		OutputPath: mkvPath,
		Passphrase: []byte("integration-test-passphrase"),
		KDFParams:  fastKDF(),
		Compress:   compress,
	}
	if err := pipeline.Encode(encOpts); err != nil {
		t.Fatalf("Encode: %v", err)
	}

	decOpts := pipeline.DecodeOptions{
		InputPath:  mkvPath,
		OutputPath: outPath,
		Passphrase: []byte("integration-test-passphrase"),
	}
	if err := pipeline.Decode(decOpts); err != nil {
		t.Fatalf("Decode: %v", err)
	}

	recovered, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read recovered: %v", err)
	}
	return recovered
}

// randBytes returns n deterministic pseudo-random bytes from the given seed.
func randBytes(seed int64, n int) []byte {
	r := rand.New(rand.NewSource(seed))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Intn(256))
	}
	return b
}

// ---- Round-trip tests -------------------------------------------------------

func TestRoundTripText(t *testing.T) {
	skipNoFFmpeg(t)

	input := []byte("Hello, VideoVault!\nThis is a UTF-8 text round-trip test — end.\n")
	got := roundTrip(t, input, false)
	if !bytes.Equal(got, input) {
		t.Errorf("text round-trip mismatch:\n  got  %q\n  want %q", got, input)
	}
}

func TestRoundTripBinary(t *testing.T) {
	skipNoFFmpeg(t)

	// 20 KiB of deterministic pseudo-random bytes spanning multiple ECC groups.
	input := randBytes(42, 20*1024)
	got := roundTrip(t, input, false)
	if !bytes.Equal(got, input) {
		t.Errorf("binary round-trip mismatch (len got=%d want=%d)", len(got), len(input))
	}
}

// TestRoundTripLargeFile encodes and decodes a 5 MB file. Skipped in -short mode.
func TestRoundTripLargeFile(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 5 MB test in -short mode")
	}
	skipNoFFmpeg(t)

	input := randBytes(99, 5*1024*1024)
	got := roundTrip(t, input, false)
	if !bytes.Equal(got, input) {
		t.Errorf("large-file round-trip mismatch (len got=%d want=%d)", len(got), len(input))
	}
}

func TestRoundTripEmptyFile(t *testing.T) {
	skipNoFFmpeg(t)

	got := roundTrip(t, []byte{}, false)
	if len(got) != 0 {
		t.Errorf("empty-file round-trip: got %d bytes, want 0", len(got))
	}
}

// ---- Error-path tests -------------------------------------------------------

// TestWrongPassphrase verifies that decoding with an incorrect passphrase fails
// with an error message that clearly indicates the cause.
func TestWrongPassphrase(t *testing.T) {
	skipNoFFmpeg(t)

	dir := t.TempDir()
	inPath := filepath.Join(dir, "secret.txt")
	mkvPath := filepath.Join(dir, "output.mkv")

	if err := os.WriteFile(inPath, []byte("secret payload"), 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	if err := pipeline.Encode(pipeline.EncodeOptions{
		InputPath:  inPath,
		OutputPath: mkvPath,
		Passphrase: []byte("correct-passphrase"),
		KDFParams:  fastKDF(),
	}); err != nil {
		t.Fatalf("Encode: %v", err)
	}

	err := pipeline.Decode(pipeline.DecodeOptions{
		InputPath:  mkvPath,
		OutputPath: filepath.Join(dir, "out.bin"),
		Passphrase: []byte("wrong-passphrase"),
	})
	if err == nil {
		t.Fatal("expected error for wrong passphrase, got nil")
	}
	if !containsAny(err.Error(), "passphrase", "authentication", "incorrect") {
		t.Errorf("error should mention passphrase/authentication, got: %v", err)
	}
}

// ---- Metadata / inspection tests --------------------------------------------

// TestCompressionSkip verifies that when the input is already high-entropy
// (pseudo-random bytes that zstd cannot compress by ≥5%), the encoder leaves
// FlagCompressed unset in the public header.
func TestCompressionSkip(t *testing.T) {
	skipNoFFmpeg(t)

	// High-entropy data: zstd will not achieve the 5% minimum savings threshold.
	input := randBytes(7, 32*1024)

	dir := t.TempDir()
	inPath := filepath.Join(dir, "random.bin")
	mkvPath := filepath.Join(dir, "output.mkv")

	if err := os.WriteFile(inPath, input, 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	// Compress:true, but savings < 5% → FlagCompressed must be 0.
	if err := pipeline.Encode(pipeline.EncodeOptions{
		InputPath:  inPath,
		OutputPath: mkvPath,
		Passphrase: []byte("pass"),
		KDFParams:  fastKDF(),
		Compress:   true,
	}); err != nil {
		t.Fatalf("Encode: %v", err)
	}

	pp := readPublicPrefix(t, mkvPath)
	if pp.Flags&container.FlagCompressed != 0 {
		t.Error("FlagCompressed should not be set for high-entropy input where zstd saves < 5%")
	}
}

// TestInspectPublicMetadata verifies that encoding embeds correct public
// metadata that is readable without a passphrase (salt, version, KDF params,
// total frame count).
func TestInspectPublicMetadata(t *testing.T) {
	skipNoFFmpeg(t)

	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.txt")
	mkvPath := filepath.Join(dir, "output.mkv")

	if err := os.WriteFile(inPath, []byte("inspect test payload — public metadata check"), 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	kdf := fastKDF()
	if err := pipeline.Encode(pipeline.EncodeOptions{
		InputPath:  inPath,
		OutputPath: mkvPath,
		Passphrase: []byte("inspect-pass"),
		KDFParams:  kdf,
	}); err != nil {
		t.Fatalf("Encode: %v", err)
	}

	// Read the public prefix from the first frame without a passphrase.
	dec, err := videoio.NewDecoder(mkvPath, pixelcodec.GrayscaleMode)
	if err != nil {
		t.Fatalf("NewDecoder: %v", err)
	}
	defer dec.Close() //nolint:errcheck

	pixels, err := dec.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}

	f, err := framing.Parse(pixels)
	if err != nil {
		t.Fatalf("framing.Parse: %v", err)
	}

	pp, err := container.ReadPublicPrefix(f.Payload)
	if err != nil {
		t.Fatalf("ReadPublicPrefix: %v", err)
	}

	if pp.Version != container.CurrentVersion {
		t.Errorf("Version: got %d, want %d", pp.Version, container.CurrentVersion)
	}

	// Salt must be present and non-zero (it is randomly generated per encode).
	if len(pp.Salt) == 0 {
		t.Error("Salt is empty")
	}
	allZero := true
	for _, b := range pp.Salt {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Error("Salt is all-zero — random salt generation may have failed")
	}

	// KDF parameters must be populated (even the fast test params are non-zero).
	if pp.KDFParams.Time == 0 || pp.KDFParams.Memory == 0 || pp.KDFParams.Threads == 0 {
		t.Errorf("KDFParams not fully populated: %+v", pp.KDFParams)
	}

	// TotalFrames must be set in the manifest frame header.
	if f.TotalFrames == 0 {
		t.Error("TotalFrames is 0 in the manifest frame")
	}
}

// TestVerifyAllFramesOK encodes a file and then walks every frame checking that
// both the sync pattern and the framing header parse without error — replicating
// the logic of the `videovault verify` command.
func TestVerifyAllFramesOK(t *testing.T) {
	skipNoFFmpeg(t)

	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.bin")
	mkvPath := filepath.Join(dir, "output.mkv")

	if err := os.WriteFile(inPath, randBytes(13, 8*1024), 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	if err := pipeline.Encode(pipeline.EncodeOptions{
		InputPath:  inPath,
		OutputPath: mkvPath,
		Passphrase: []byte("verify-pass"),
		KDFParams:  fastKDF(),
	}); err != nil {
		t.Fatalf("Encode: %v", err)
	}

	dec, err := videoio.NewDecoder(mkvPath, pixelcodec.GrayscaleMode)
	if err != nil {
		t.Fatalf("NewDecoder: %v", err)
	}
	defer dec.Close() //nolint:errcheck

	frameNum := 0
	errCount := 0

	for {
		pixels, err := dec.ReadFrame()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("ReadFrame %d: %v", frameNum, err)
		}

		if !framing.MatchesSync(pixels) {
			t.Errorf("frame %d: sync mismatch", frameNum)
			errCount++
		} else if _, parseErr := framing.Parse(pixels); parseErr != nil {
			t.Errorf("frame %d: parse error: %v", frameNum, parseErr)
			errCount++
		}
		frameNum++
	}

	if frameNum == 0 {
		t.Error("no frames found in encoded MKV")
	}
	if errCount > 0 {
		t.Errorf("%d/%d frame(s) failed sync or parse validation", errCount, frameNum)
	}
}

// ---- Helpers ----------------------------------------------------------------

// readPublicPrefix is a test helper that opens mkvPath, reads the first frame,
// and returns its PublicPrefix without requiring a passphrase.
func readPublicPrefix(t *testing.T, mkvPath string) container.PublicPrefix {
	t.Helper()

	dec, err := videoio.NewDecoder(mkvPath, pixelcodec.GrayscaleMode)
	if err != nil {
		t.Fatalf("NewDecoder: %v", err)
	}
	defer dec.Close() //nolint:errcheck

	pixels, err := dec.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}

	f, err := framing.Parse(pixels)
	if err != nil {
		t.Fatalf("framing.Parse: %v", err)
	}

	pp, err := container.ReadPublicPrefix(f.Payload)
	if err != nil {
		t.Fatalf("ReadPublicPrefix: %v", err)
	}
	return pp
}

// containsAny reports whether s contains any of the given substrings.
func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		for i := 0; i <= len(s)-len(sub); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
	}
	return false
}
