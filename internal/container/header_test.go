package container

import (
	"strings"
	"testing"
)

// testHeader returns a fully-populated Header for use in tests.
func testHeader() *Header {
	h := &Header{
		Version:         CurrentVersion,
		Flags:           FlagCompressed,
		Argon2Time:      3,
		Argon2Memory:    65536,
		Argon2Threads:   4,
		OriginalSize:    1_234_567_890,
		ChunkCount:      300,
		ECCDataShards:   10,
		ECCParityShards: 4,
		Filename:        "archive.tar.gz",
	}
	for i := range h.Salt {
		h.Salt[i] = byte(i)
	}
	for i := range h.OriginalSHA256 {
		h.OriginalSHA256[i] = byte(0xFF - i)
	}
	return h
}

func TestRoundTrip(t *testing.T) {
	h := testHeader()
	data, err := h.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	got, err := Unmarshal(data)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if got.Version != h.Version {
		t.Errorf("Version: got %d, want %d", got.Version, h.Version)
	}
	if got.Flags != h.Flags {
		t.Errorf("Flags: got %d, want %d", got.Flags, h.Flags)
	}
	if got.Salt != h.Salt {
		t.Errorf("Salt mismatch")
	}
	if got.Argon2Time != h.Argon2Time {
		t.Errorf("Argon2Time: got %d, want %d", got.Argon2Time, h.Argon2Time)
	}
	if got.Argon2Memory != h.Argon2Memory {
		t.Errorf("Argon2Memory: got %d, want %d", got.Argon2Memory, h.Argon2Memory)
	}
	if got.Argon2Threads != h.Argon2Threads {
		t.Errorf("Argon2Threads: got %d, want %d", got.Argon2Threads, h.Argon2Threads)
	}
	if got.OriginalSize != h.OriginalSize {
		t.Errorf("OriginalSize: got %d, want %d", got.OriginalSize, h.OriginalSize)
	}
	if got.OriginalSHA256 != h.OriginalSHA256 {
		t.Errorf("OriginalSHA256 mismatch")
	}
	if got.ChunkCount != h.ChunkCount {
		t.Errorf("ChunkCount: got %d, want %d", got.ChunkCount, h.ChunkCount)
	}
	if got.ECCDataShards != h.ECCDataShards {
		t.Errorf("ECCDataShards: got %d, want %d", got.ECCDataShards, h.ECCDataShards)
	}
	if got.ECCParityShards != h.ECCParityShards {
		t.Errorf("ECCParityShards: got %d, want %d", got.ECCParityShards, h.ECCParityShards)
	}
	if got.Filename != h.Filename {
		t.Errorf("Filename: got %q, want %q", got.Filename, h.Filename)
	}
}

func TestRoundTripEmptyFilename(t *testing.T) {
	h := testHeader()
	h.Filename = ""
	data, err := h.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := Unmarshal(data)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.Filename != "" {
		t.Errorf("expected empty filename, got %q", got.Filename)
	}
}

func TestTamperingDetected(t *testing.T) {
	data, err := testHeader().Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	// Flip a byte in the middle of the payload (byte 20 is inside the Salt field).
	tampered := make([]byte, len(data))
	copy(tampered, data)
	tampered[20] ^= 0xFF

	_, err = Unmarshal(tampered)
	if err == nil {
		t.Fatal("expected CRC error for tampered data, got nil")
	}
	if !strings.Contains(err.Error(), "CRC") {
		t.Errorf("expected CRC error, got: %v", err)
	}
}

func TestWrongMagic(t *testing.T) {
	data, err := testHeader().Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	// Overwrite the magic bytes.
	copy(data[0:8], []byte("BADMAGIC"))

	_, err = Unmarshal(data)
	if err == nil {
		t.Fatal("expected error for bad magic, got nil")
	}
	if !strings.Contains(err.Error(), "not a VideoVault file") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestFutureVersionRejected(t *testing.T) {
	h := testHeader()
	h.Version = CurrentVersion + 1
	data, err := h.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	_, err = Unmarshal(data)
	if err == nil {
		t.Fatal("expected error for future version, got nil")
	}
	if !strings.Contains(err.Error(), "unsupported version") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestOversizedFilenameRejectedOnMarshal(t *testing.T) {
	h := testHeader()
	h.Filename = strings.Repeat("x", MaxFilenameLength+1)

	_, err := h.Marshal()
	if err == nil {
		t.Fatal("expected error for oversized filename, got nil")
	}
	if !strings.Contains(err.Error(), "filename too long") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestMaxFilenameAccepted(t *testing.T) {
	h := testHeader()
	h.Filename = strings.Repeat("a", MaxFilenameLength)

	data, err := h.Marshal()
	if err != nil {
		t.Fatalf("Marshal should accept exactly MaxFilenameLength bytes: %v", err)
	}
	got, err := Unmarshal(data)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if len(got.Filename) != MaxFilenameLength {
		t.Errorf("filename length: got %d, want %d", len(got.Filename), MaxFilenameLength)
	}
}

func TestDataTooShort(t *testing.T) {
	_, err := Unmarshal([]byte("tooshort"))
	if err == nil {
		t.Fatal("expected error for short data, got nil")
	}
}

func TestFlagConstants(t *testing.T) {
	// Ensure the two flags occupy distinct bits and don't overlap.
	if FlagCompressed&FlagRGBMode != 0 {
		t.Errorf("FlagCompressed and FlagRGBMode share a bit: 0x%04x & 0x%04x", FlagCompressed, FlagRGBMode)
	}
}
