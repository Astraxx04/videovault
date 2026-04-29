package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
)

const (
	nonceLen = 12 // standard AES-GCM nonce length in bytes
	tagLen   = 16 // AES-GCM authentication tag length in bytes
)

// Cipher wraps AES-256-GCM and binds every encrypt/decrypt operation to a
// chunk index via AAD. This means reordering ciphertext chunks is detected
// at authentication time rather than silently producing garbage plaintext.
//
// Output wire format for Seal: [12-byte nonce][ciphertext][16-byte tag]
// Total overhead per chunk: nonceLen + tagLen = 28 bytes.
type Cipher struct {
	aead cipher.AEAD
	key  []byte // retained solely for zeroing on Close; see Close for caveats
}

// NewCipher creates an AES-256-GCM cipher from a 32-byte key.
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != keyLen {
		return nil, fmt.Errorf("crypto: key must be %d bytes (got %d)", keyLen, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: AES init failed: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: GCM init failed: %w", err)
	}
	// Keep our own copy of the key so Close can zero it. Note: crypto/aes also
	// holds an internal copy that we cannot reach — zeroing here is defense-in-depth.
	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	return &Cipher{aead: gcm, key: keyCopy}, nil
}

// Seal encrypts plaintext and returns [nonce || ciphertext || tag].
// A fresh 12-byte random nonce is generated for every call.
// chunkIndex is encoded as 4 big-endian bytes and passed as AAD so that
// moving this blob to a different position in the stream is detected on Open.
func (c *Cipher) Seal(plaintext []byte, chunkIndex uint32) ([]byte, error) {
	if c.aead == nil {
		return nil, errors.New("crypto: cipher has been closed")
	}

	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("crypto: nonce generation failed: %w", err)
	}

	aad := indexAAD(chunkIndex)
	// Seal(dst, nonce, plaintext, aad) appends ciphertext+tag to dst.
	// Passing nonce as dst means the returned slice is nonce||ciphertext||tag
	// with a single allocation.
	out := c.aead.Seal(nonce, nonce, plaintext, aad)
	return out, nil
}

// Open decrypts and authenticates a blob produced by Seal.
// Input must be at least nonceLen+tagLen bytes.
// Returns an authentication error if the tag or AAD does not match — this
// covers wrong key, wrong chunkIndex, and any byte-level tampering.
func (c *Cipher) Open(ciphertext []byte, chunkIndex uint32) ([]byte, error) {
	if c.aead == nil {
		return nil, errors.New("crypto: cipher has been closed")
	}

	if len(ciphertext) < nonceLen+tagLen {
		return nil, fmt.Errorf("crypto: ciphertext too short (need ≥ %d bytes, got %d)", nonceLen+tagLen, len(ciphertext))
	}

	nonce := ciphertext[:nonceLen]
	body := ciphertext[nonceLen:]
	aad := indexAAD(chunkIndex)

	plaintext, err := c.aead.Open(nil, nonce, body, aad)
	if err != nil {
		return nil, fmt.Errorf("crypto: authentication failed — wrong key, wrong chunk index, or tampered data: %w", err)
	}
	return plaintext, nil
}

// Close zeros the retained key copy and invalidates the cipher. After Close,
// Seal and Open return errors. Zeroing is best-effort; see Zero for details.
func (c *Cipher) Close() {
	Zero(c.key)
	runtime.KeepAlive(c)
	c.key = nil
	c.aead = nil
}

// indexAAD encodes a uint32 chunk index as 4 big-endian bytes for use as AAD.
func indexAAD(index uint32) []byte {
	aad := make([]byte, 4)
	binary.BigEndian.PutUint32(aad, index)
	return aad
}
