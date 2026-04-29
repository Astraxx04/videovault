// Package crypto provides key derivation and authenticated encryption for
// VideoVault. All secrets are derived from a user passphrase via Argon2id.
package crypto

import (
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	saltLen = 32 // KDF salt length in bytes
	keyLen  = 32 // AES-256 key length in bytes

	minMemoryKiB = 8192 // 8 MiB minimum to keep Argon2 meaningful
)

// KDFParams controls the Argon2id work factors.
// Zero values are invalid; use DefaultKDFParams.
type KDFParams struct {
	Time    uint32 // number of iterations
	Memory  uint32 // memory usage in KiB
	Threads uint8  // degree of parallelism
	KeyLen  uint32 // output key length in bytes (always 32 for AES-256)
}

// DefaultKDFParams returns the production-strength parameters: ~100ms on
// modern hardware, 64 MiB memory, suitable for interactive use.
func DefaultKDFParams() KDFParams {
	return KDFParams{
		Time:    3,
		Memory:  64 * 1024, // 64 MiB
		Threads: 4,
		KeyLen:  keyLen,
	}
}

// DeriveKey runs Argon2id with the provided passphrase, salt, and params,
// returning a 32-byte AES-256 key.
//
// Validation: salt must be 32 bytes, passphrase non-empty, threads ≥ 1,
// memory ≥ 8192 KiB.
func DeriveKey(passphrase, salt []byte, params KDFParams) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("crypto: passphrase must not be empty")
	}
	if len(salt) != saltLen {
		return nil, fmt.Errorf("crypto: salt must be %d bytes (got %d)", saltLen, len(salt))
	}
	if params.Threads < 1 {
		return nil, errors.New("crypto: Argon2 threads must be ≥ 1")
	}
	if params.Memory < minMemoryKiB {
		return nil, fmt.Errorf("crypto: Argon2 memory must be ≥ %d KiB (got %d)", minMemoryKiB, params.Memory)
	}
	if params.KeyLen != keyLen {
		return nil, fmt.Errorf("crypto: KeyLen must be %d (got %d)", keyLen, params.KeyLen)
	}

	key := argon2.IDKey(passphrase, salt, params.Time, params.Memory, params.Threads, params.KeyLen)
	return key, nil
}

// GenerateSalt returns 32 cryptographically random bytes suitable for use as
// a KDF salt. Each call produces an independent random value.
func GenerateSalt() ([]byte, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("crypto: failed to generate salt: %w", err)
	}
	return salt, nil
}

// KeyFingerprint encodes the first 8 bytes of key as a human-readable string
// in the form "xxxx:xxxx:xxxx:xxxx" (lowercase hex, 4 bytes per group of 2).
// The fingerprint lets users confirm they are using the same key without
// exposing the key itself. It is always exactly 19 characters long.
func KeyFingerprint(key []byte) string {
	if len(key) < 8 {
		return "<key too short>"
	}
	return fmt.Sprintf("%04x:%04x:%04x:%04x",
		key[0:2], key[2:4], key[4:6], key[6:8],
	)
}
