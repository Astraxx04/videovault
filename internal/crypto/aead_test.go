package crypto

import (
	"bytes"
	"strings"
	"testing"
)

// newTestCipher creates a Cipher from a deterministic 32-byte key for tests.
func newTestCipher(t *testing.T) *Cipher {
	t.Helper()
	key := make([]byte, keyLen)
	for i := range key {
		key[i] = byte(i + 1)
	}
	c, err := NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestSealOpenRoundTrip(t *testing.T) {
	c := newTestCipher(t)
	plaintext := []byte("the quick brown fox jumps over the lazy dog")

	sealed, err := c.Seal(plaintext, 0)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	got, err := c.Open(sealed, 0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if !bytes.Equal(got, plaintext) {
		t.Errorf("round-trip mismatch: got %q, want %q", got, plaintext)
	}
}

func TestSealOpenEmptyPlaintext(t *testing.T) {
	c := newTestCipher(t)

	sealed, err := c.Seal([]byte{}, 0)
	if err != nil {
		t.Fatalf("Seal(empty): %v", err)
	}

	// Empty plaintext → output is exactly nonce + tag, no ciphertext bytes.
	if len(sealed) != nonceLen+tagLen {
		t.Errorf("sealed empty: got %d bytes, want %d", len(sealed), nonceLen+tagLen)
	}

	got, err := c.Open(sealed, 0)
	if err != nil {
		t.Fatalf("Open(empty): %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected empty plaintext, got %d bytes", len(got))
	}
}

func TestOpenWrongChunkIndex(t *testing.T) {
	c := newTestCipher(t)
	plaintext := []byte("secret data")

	sealed, err := c.Seal(plaintext, 5)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	_, err = c.Open(sealed, 6) // wrong index
	if err == nil {
		t.Fatal("expected authentication error for wrong chunk index, got nil")
	}
	if !strings.Contains(err.Error(), "authentication failed") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestOpenTamperedCiphertext(t *testing.T) {
	c := newTestCipher(t)
	sealed, err := c.Seal([]byte("important payload"), 0)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	// Flip a byte in the ciphertext body (after the nonce).
	tampered := make([]byte, len(sealed))
	copy(tampered, sealed)
	tampered[nonceLen] ^= 0xFF

	_, err = c.Open(tampered, 0)
	if err == nil {
		t.Fatal("expected authentication error for tampered ciphertext, got nil")
	}
}

func TestOpenTamperedNonce(t *testing.T) {
	c := newTestCipher(t)
	sealed, err := c.Seal([]byte("payload"), 0)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	tampered := make([]byte, len(sealed))
	copy(tampered, sealed)
	tampered[0] ^= 0xFF // flip a nonce byte

	_, err = c.Open(tampered, 0)
	if err == nil {
		t.Fatal("expected authentication error for tampered nonce, got nil")
	}
}

func TestNewCipherKeyLengthValidation(t *testing.T) {
	tests := []struct {
		name   string
		keyLen int
	}{
		{"empty key", 0},
		{"16-byte key", 16},
		{"31-byte key", 31},
		{"33-byte key", 33},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewCipher(make([]byte, tc.keyLen))
			if err == nil {
				t.Fatalf("expected error for %d-byte key, got nil", tc.keyLen)
			}
		})
	}
}

func TestNonceUniqueness(t *testing.T) {
	c := newTestCipher(t)
	plaintext := []byte("same plaintext every time")
	const n = 1000

	nonces := make(map[string]bool, n)
	for i := 0; i < n; i++ {
		sealed, err := c.Seal(plaintext, uint32(i))
		if err != nil {
			t.Fatalf("Seal call %d: %v", i, err)
		}
		nonce := string(sealed[:nonceLen])
		if nonces[nonce] {
			t.Fatalf("nonce collision on call %d", i)
		}
		nonces[nonce] = true
	}
}

func TestSealOutputLength(t *testing.T) {
	c := newTestCipher(t)
	plaintext := make([]byte, 4096)

	sealed, err := c.Seal(plaintext, 0)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	want := nonceLen + len(plaintext) + tagLen
	if len(sealed) != want {
		t.Errorf("sealed length: got %d, want %d", len(sealed), want)
	}
}

func TestCloseInvalidates(t *testing.T) {
	key := make([]byte, keyLen)
	c, err := NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	c.Close()

	if _, err := c.Seal([]byte("data"), 0); err == nil {
		t.Error("Seal after Close should return an error")
	}
	if _, err := c.Open(make([]byte, nonceLen+tagLen), 0); err == nil {
		t.Error("Open after Close should return an error")
	}
}

func TestZeroFunction(t *testing.T) {
	b := []byte{1, 2, 3, 4, 5}
	Zero(b)
	for i, v := range b {
		if v != 0 {
			t.Errorf("byte %d not zeroed: got %d", i, v)
		}
	}
}

func TestDifferentChunkIndexesProduceDifferentOutput(t *testing.T) {
	c := newTestCipher(t)
	plaintext := []byte("identical plaintext")

	// Same key, same plaintext, different chunk indexes → different AAD → should
	// produce ciphertext that cannot be interchanged (Open with wrong index fails).
	sealed0, _ := c.Seal(plaintext, 0)
	sealed1, _ := c.Seal(plaintext, 1)

	// Trying to open sealed0 with index 1 must fail.
	if _, err := c.Open(sealed0, 1); err == nil {
		t.Error("Open(sealed0, index=1) should fail")
	}
	// Trying to open sealed1 with index 0 must fail.
	if _, err := c.Open(sealed1, 0); err == nil {
		t.Error("Open(sealed1, index=0) should fail")
	}
}
