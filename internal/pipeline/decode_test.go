package pipeline

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	vvcrypto "github.com/Astraxx04/videovault/internal/crypto"
	"github.com/Astraxx04/videovault/internal/videoio"
)

// encodeDecodeRoundTrip is a shared helper: encode data to a temp MKV then
// decode it back, returning the recovered bytes.
func encodeDecodeRoundTrip(t *testing.T, data []byte, compress bool) []byte {
	t.Helper()
	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.bin")
	mkvPath := filepath.Join(dir, "output.mkv")
	outPath := filepath.Join(dir, "recovered.bin")

	if err := os.WriteFile(inPath, data, 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	encOpts := EncodeOptions{
		InputPath:  inPath,
		OutputPath: mkvPath,
		Passphrase: []byte("roundtrip-passphrase"),
		KDFParams:  vvcrypto.KDFParams{Time: 1, Memory: 8192, Threads: 1, KeyLen: 32},
		Compress:   compress,
	}
	if err := Encode(encOpts); err != nil {
		t.Fatalf("Encode: %v", err)
	}

	decOpts := DecodeOptions{
		InputPath:  mkvPath,
		OutputPath: outPath,
		Passphrase: []byte("roundtrip-passphrase"),
	}
	if err := Decode(decOpts); err != nil {
		t.Fatalf("Decode: %v", err)
	}

	recovered, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read recovered: %v", err)
	}
	return recovered
}

func skipIfNoFFmpeg(t *testing.T) {
	t.Helper()
	if err := videoio.CheckFFmpeg(); err != nil {
		t.Skipf("ffmpeg not available: %v", err)
	}
}

func TestDecodeRoundTripText(t *testing.T) {
	skipIfNoFFmpeg(t)

	input := []byte("Hello, VideoVault! This is a round-trip test.\n")
	got := encodeDecodeRoundTrip(t, input, false)
	if !bytes.Equal(got, input) {
		t.Errorf("round-trip mismatch:\n  got  %q\n  want %q", got, input)
	}
}

func TestDecodeRoundTripBinary(t *testing.T) {
	skipIfNoFFmpeg(t)

	// 12 KiB of deterministic pseudo-random bytes (spans multiple chunks).
	input := make([]byte, 12*1024)
	for i := range input {
		input[i] = byte(i * 7)
	}
	got := encodeDecodeRoundTrip(t, input, false)
	if !bytes.Equal(got, input) {
		t.Errorf("binary round-trip mismatch (len got=%d want=%d)", len(got), len(input))
	}
}

func TestDecodeRoundTripWithCompression(t *testing.T) {
	skipIfNoFFmpeg(t)

	// Highly compressible input.
	input := bytes.Repeat([]byte("videovault compression test "), 500)
	got := encodeDecodeRoundTrip(t, input, true)
	if !bytes.Equal(got, input) {
		t.Errorf("compressed round-trip mismatch")
	}
}

func TestDecodeSHA256Verified(t *testing.T) {
	skipIfNoFFmpeg(t)

	input := []byte("integrity verification test payload")
	got := encodeDecodeRoundTrip(t, input, false)

	wantHash := sha256.Sum256(input)
	gotHash := sha256.Sum256(got)
	if wantHash != gotHash {
		t.Errorf("SHA-256 mismatch after round-trip")
	}
}

func TestDecodeWrongPassphrase(t *testing.T) {
	skipIfNoFFmpeg(t)

	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.txt")
	mkvPath := filepath.Join(dir, "output.mkv")

	if err := os.WriteFile(inPath, []byte("secret content"), 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	encOpts := EncodeOptions{
		InputPath:  inPath,
		OutputPath: mkvPath,
		Passphrase: []byte("correct-passphrase"),
		KDFParams:  vvcrypto.KDFParams{Time: 1, Memory: 8192, Threads: 1, KeyLen: 32},
	}
	if err := Encode(encOpts); err != nil {
		t.Fatalf("Encode: %v", err)
	}

	decOpts := DecodeOptions{
		InputPath:  mkvPath,
		OutputPath: filepath.Join(dir, "out.bin"),
		Passphrase: []byte("wrong-passphrase"),
	}
	err := Decode(decOpts)
	if err == nil {
		t.Fatal("expected error for wrong passphrase, got nil")
	}
	errStr := err.Error()
	if !contains(errStr, "passphrase") && !contains(errStr, "authentication") {
		t.Errorf("expected passphrase/authentication error, got: %v", err)
	}
}

func TestDecodeMissingInput(t *testing.T) {
	skipIfNoFFmpeg(t)

	err := Decode(DecodeOptions{
		InputPath:  "/nonexistent/video.mkv",
		OutputPath: t.TempDir() + "/out.bin",
		Passphrase: []byte("pass"),
	})
	if err == nil {
		t.Error("expected error for missing input, got nil")
	}
}

func TestDecodeHeaderFilenameUsedAsOutput(t *testing.T) {
	skipIfNoFFmpeg(t)

	dir := t.TempDir()
	inPath := filepath.Join(dir, "named-file.txt")
	mkvPath := filepath.Join(dir, "output.mkv")

	if err := os.WriteFile(inPath, []byte("named file content"), 0644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	encOpts := EncodeOptions{
		InputPath:  inPath,
		OutputPath: mkvPath,
		Passphrase: []byte("pass"),
		KDFParams:  vvcrypto.KDFParams{Time: 1, Memory: 8192, Threads: 1, KeyLen: 32},
	}
	if err := Encode(encOpts); err != nil {
		t.Fatalf("Encode: %v", err)
	}

	// Change working directory to temp dir so header filename writes there.
	orig, _ := os.Getwd()
	os.Chdir(dir) //nolint:errcheck
	defer os.Chdir(orig) //nolint:errcheck

	// OutputPath = "" → should use header.Filename = "named-file.txt"
	decOpts := DecodeOptions{
		InputPath:  mkvPath,
		OutputPath: "",
		Passphrase: []byte("pass"),
	}
	if err := Decode(decOpts); err != nil {
		t.Fatalf("Decode with empty OutputPath: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dir, "named-file.txt")); err != nil {
		t.Errorf("expected output file named-file.txt to exist: %v", err)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		func() bool {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		}())
}
