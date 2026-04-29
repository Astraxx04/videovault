package crypto

import (
	"bytes"
	"strings"
	"testing"
)

// fastKDFParams returns minimal Argon2 work factors suitable for tests.
// Never use these in production — they provide no meaningful security.
func fastKDFParams() KDFParams {
	return KDFParams{
		Time:    1,
		Memory:  minMemoryKiB,
		Threads: 1,
		KeyLen:  keyLen,
	}
}

func mustGenerateSalt(t *testing.T) []byte {
	t.Helper()
	salt, err := GenerateSalt()
	if err != nil {
		t.Fatalf("GenerateSalt: %v", err)
	}
	return salt
}

func TestDeriveKeyDeterministic(t *testing.T) {
	salt := mustGenerateSalt(t)
	params := fastKDFParams()
	passphrase := []byte("correct horse battery staple")

	key1, err := DeriveKey(passphrase, salt, params)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	key2, err := DeriveKey(passphrase, salt, params)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	if !bytes.Equal(key1, key2) {
		t.Errorf("same inputs produced different keys: %x vs %x", key1, key2)
	}
}

func TestDeriveKeyDifferentSalts(t *testing.T) {
	salt1 := mustGenerateSalt(t)
	salt2 := mustGenerateSalt(t)
	params := fastKDFParams()
	passphrase := []byte("same passphrase")

	key1, _ := DeriveKey(passphrase, salt1, params)
	key2, _ := DeriveKey(passphrase, salt2, params)

	if bytes.Equal(key1, key2) {
		t.Errorf("different salts produced identical keys")
	}
}

func TestDeriveKeyDifferentPassphrases(t *testing.T) {
	salt := mustGenerateSalt(t)
	params := fastKDFParams()

	key1, _ := DeriveKey([]byte("passphrase-one"), salt, params)
	key2, _ := DeriveKey([]byte("passphrase-two"), salt, params)

	if bytes.Equal(key1, key2) {
		t.Errorf("different passphrases produced identical keys")
	}
}

func TestDeriveKeyLength(t *testing.T) {
	salt := mustGenerateSalt(t)
	key, err := DeriveKey([]byte("pass"), salt, fastKDFParams())
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	if len(key) != keyLen {
		t.Errorf("key length: got %d, want %d", len(key), keyLen)
	}
}

func TestDeriveKeyValidation(t *testing.T) {
	goodSalt := mustGenerateSalt(t)
	goodParams := fastKDFParams()

	tests := []struct {
		name       string
		passphrase []byte
		salt       []byte
		params     KDFParams
		wantErrSub string
	}{
		{
			name:       "empty passphrase",
			passphrase: []byte{},
			salt:       goodSalt,
			params:     goodParams,
			wantErrSub: "passphrase",
		},
		{
			name:       "short salt",
			passphrase: []byte("pass"),
			salt:       []byte("tooshort"),
			params:     goodParams,
			wantErrSub: "salt",
		},
		{
			name:       "zero threads",
			passphrase: []byte("pass"),
			salt:       goodSalt,
			params:     KDFParams{Time: 1, Memory: minMemoryKiB, Threads: 0, KeyLen: keyLen},
			wantErrSub: "threads",
		},
		{
			name:       "memory too low",
			passphrase: []byte("pass"),
			salt:       goodSalt,
			params:     KDFParams{Time: 1, Memory: 1024, Threads: 1, KeyLen: keyLen},
			wantErrSub: "memory",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DeriveKey(tc.passphrase, tc.salt, tc.params)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErrSub)) {
				t.Errorf("error %q does not mention %q", err.Error(), tc.wantErrSub)
			}
		})
	}
}

func TestGenerateSaltLength(t *testing.T) {
	salt, err := GenerateSalt()
	if err != nil {
		t.Fatalf("GenerateSalt: %v", err)
	}
	if len(salt) != saltLen {
		t.Errorf("salt length: got %d, want %d", len(salt), saltLen)
	}
}

func TestGenerateSaltUnique(t *testing.T) {
	// Generate 100 salts; the probability of any collision is negligible.
	const n = 100
	seen := make(map[string]bool, n)
	for i := 0; i < n; i++ {
		salt, err := GenerateSalt()
		if err != nil {
			t.Fatalf("GenerateSalt call %d: %v", i, err)
		}
		key := string(salt)
		if seen[key] {
			t.Fatalf("duplicate salt generated on call %d", i)
		}
		seen[key] = true
	}
}

func TestKeyFingerprintFormat(t *testing.T) {
	key := make([]byte, keyLen)
	for i := range key {
		key[i] = byte(i)
	}

	fp := KeyFingerprint(key)

	// Must be exactly 19 characters: "xxxx:xxxx:xxxx:xxxx"
	if len(fp) != 19 {
		t.Errorf("fingerprint length: got %d, want 19: %q", len(fp), fp)
	}

	parts := strings.Split(fp, ":")
	if len(parts) != 4 {
		t.Fatalf("expected 4 colon-separated parts, got %d: %q", len(parts), fp)
	}
	for i, p := range parts {
		if len(p) != 4 {
			t.Errorf("part %d has length %d, want 4: %q", i, len(p), p)
		}
	}
}

func TestKeyFingerprintDeterministic(t *testing.T) {
	salt := mustGenerateSalt(t)
	key, _ := DeriveKey([]byte("pass"), salt, fastKDFParams())

	fp1 := KeyFingerprint(key)
	fp2 := KeyFingerprint(key)
	if fp1 != fp2 {
		t.Errorf("fingerprint not deterministic: %q vs %q", fp1, fp2)
	}
}
