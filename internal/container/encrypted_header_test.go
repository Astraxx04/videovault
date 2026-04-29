package container

import (
	"bytes"
	"strings"
	"testing"

	vvcrypto "github.com/Astraxx04/videovault/internal/crypto"
)

// fastParams returns minimal Argon2 params for tests.
func fastParams() vvcrypto.KDFParams {
	return vvcrypto.KDFParams{Time: 1, Memory: 8192, Threads: 1, KeyLen: 32}
}

// makeCipher derives a test cipher from a passphrase string using fast params.
func makeCipher(t *testing.T, passphrase string) *vvcrypto.Cipher {
	t.Helper()
	salt := make([]byte, 32)
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	key, err := vvcrypto.DeriveKey([]byte(passphrase), salt, fastParams())
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	c, err := vvcrypto.NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

// testEncryptedHeader returns a populated Header and a matching cipher.
func testEncryptedHeader(t *testing.T) (*Header, *vvcrypto.Cipher) {
	t.Helper()
	h := &Header{
		Version:         CurrentVersion,
		Flags:           FlagCompressed,
		Argon2Time:      1,
		Argon2Memory:    8192,
		Argon2Threads:   1,
		OriginalSize:    123456,
		ChunkCount:      30,
		ECCDataShards:   10,
		ECCParityShards: 4,
		Filename:        "secret.tar.gz",
	}
	for i := range h.Salt {
		h.Salt[i] = byte(i + 1)
	}
	for i := range h.OriginalSHA256 {
		h.OriginalSHA256[i] = byte(0xFF - i)
	}

	// Build a cipher using the salt stored in the header.
	key, err := vvcrypto.DeriveKey([]byte("test-passphrase"), h.Salt[:], fastParams())
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	c, err := vvcrypto.NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	t.Cleanup(c.Close)
	return h, c
}

func TestEncryptedHeaderRoundTrip(t *testing.T) {
	h, cipher := testEncryptedHeader(t)

	blob, err := EncryptedHeaderBytes(h, cipher)
	if err != nil {
		t.Fatalf("EncryptedHeaderBytes: %v", err)
	}

	// Re-derive the cipher (simulates what the decoder does).
	pp, err := ReadPublicPrefix(blob)
	if err != nil {
		t.Fatalf("ReadPublicPrefix: %v", err)
	}
	key2, err := vvcrypto.DeriveKey([]byte("test-passphrase"), pp.Salt, pp.KDFParams)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	cipher2, err := vvcrypto.NewCipher(key2)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	defer cipher2.Close()

	got, err := DecryptBody(blob, cipher2)
	if err != nil {
		t.Fatalf("DecryptBody: %v", err)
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
	if got.Flags != h.Flags {
		t.Errorf("Flags: got %d, want %d", got.Flags, h.Flags)
	}
	if !bytes.Equal(got.Salt[:], h.Salt[:]) {
		t.Errorf("Salt mismatch after round-trip")
	}
}

func TestDecryptBodyWrongKey(t *testing.T) {
	h, cipher := testEncryptedHeader(t)

	blob, err := EncryptedHeaderBytes(h, cipher)
	if err != nil {
		t.Fatalf("EncryptedHeaderBytes: %v", err)
	}

	// Use a different passphrase → different key → AEAD auth failure.
	wrongCipher := makeCipher(t, "wrong-passphrase")
	_, err = DecryptBody(blob, wrongCipher)
	if err == nil {
		t.Fatal("expected error for wrong key, got nil")
	}
	if !strings.Contains(err.Error(), "incorrect passphrase") {
		t.Errorf("expected 'incorrect passphrase' in error, got: %v", err)
	}
}

func TestReadPublicPrefixNoCipher(t *testing.T) {
	h, cipher := testEncryptedHeader(t)

	blob, err := EncryptedHeaderBytes(h, cipher)
	if err != nil {
		t.Fatalf("EncryptedHeaderBytes: %v", err)
	}

	pp, err := ReadPublicPrefix(blob)
	if err != nil {
		t.Fatalf("ReadPublicPrefix: %v", err)
	}

	if pp.Version != CurrentVersion {
		t.Errorf("Version: got %d, want %d", pp.Version, CurrentVersion)
	}
	if !bytes.Equal(pp.Salt, h.Salt[:]) {
		t.Errorf("Salt mismatch in public prefix")
	}
	if pp.KDFParams.Time != h.Argon2Time {
		t.Errorf("KDFParams.Time: got %d, want %d", pp.KDFParams.Time, h.Argon2Time)
	}
	if uint32(pp.KDFParams.Threads) != h.Argon2Threads {
		t.Errorf("KDFParams.Threads: got %d, want %d", pp.KDFParams.Threads, h.Argon2Threads)
	}
}

func TestPrefixTamperingDetected(t *testing.T) {
	h, cipher := testEncryptedHeader(t)
	blob, _ := EncryptedHeaderBytes(h, cipher)

	// Flip a byte inside the public prefix payload (before its CRC).
	tampered := append([]byte(nil), blob...)
	tampered[20] ^= 0xFF

	_, err := ReadPublicPrefix(tampered)
	if err == nil {
		t.Fatal("expected CRC error for tampered prefix, got nil")
	}
	if !strings.Contains(err.Error(), "CRC") {
		t.Errorf("expected CRC mention in error, got: %v", err)
	}
}

func TestBodyTamperingDetected(t *testing.T) {
	h, cipher := testEncryptedHeader(t)
	blob, _ := EncryptedHeaderBytes(h, cipher)

	// Flip a byte in the sealed body region (after the prefix and length field).
	tampered := append([]byte(nil), blob...)
	tampered[publicPrefixLen+4+10] ^= 0xFF

	_, err := DecryptBody(tampered, cipher)
	if err == nil {
		t.Fatal("expected error for tampered body, got nil")
	}
}

func TestOuterCRCTamperingDetected(t *testing.T) {
	h, cipher := testEncryptedHeader(t)
	blob, _ := EncryptedHeaderBytes(h, cipher)

	// Corrupt the last 4 bytes (the outer CRC).
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 0xFF

	_, err := DecryptBody(tampered, cipher)
	if err == nil {
		t.Fatal("expected CRC error for tampered outer CRC, got nil")
	}
}

func TestReadPublicPrefixBadMagic(t *testing.T) {
	h, cipher := testEncryptedHeader(t)
	blob, _ := EncryptedHeaderBytes(h, cipher)

	// Overwrite magic bytes.
	tampered := append([]byte(nil), blob...)
	copy(tampered[0:8], []byte("BADMAGIC"))

	_, err := ReadPublicPrefix(tampered)
	if err == nil {
		t.Fatal("expected error for bad magic, got nil")
	}
}
