// Package compress wraps zstd for VideoVault's optional payload compression.
// Compression is skipped automatically when it doesn't reduce size, which is
// common for already-compressed input (images, archives, encrypted data).
package compress

import (
	"fmt"

	"github.com/klauspost/compress/zstd"
)

// minSavingsRatio is the minimum fractional size reduction required to
// consider compression worthwhile. At 0.05, compressed output must be at
// least 5% smaller than the input for Compress to return used=true.
const minSavingsRatio = 0.05

// Compress compresses data with zstd at SpeedDefault (level 3).
// Returns (compressed, true, nil) only when the compressed form is at least
// 5% smaller than the input. Otherwise returns (data, false, nil) — the
// original bytes — so the caller can store the data as-is.
func Compress(data []byte) (out []byte, used bool, err error) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, false, fmt.Errorf("compress: failed to create zstd encoder: %w", err)
	}
	defer enc.Close()

	compressed := enc.EncodeAll(data, make([]byte, 0, len(data)))

	threshold := int(float64(len(data)) * (1.0 - minSavingsRatio))
	if len(compressed) <= threshold {
		return compressed, true, nil
	}
	return data, false, nil
}

// Decompress decompresses a zstd-encoded byte slice.
func Decompress(data []byte) ([]byte, error) {
	dec, err := zstd.NewReader(nil)
	if err != nil {
		return nil, fmt.Errorf("compress: failed to create zstd decoder: %w", err)
	}
	defer dec.Close()

	out, err := dec.DecodeAll(data, nil)
	if err != nil {
		return nil, fmt.Errorf("compress: decompression failed: %w", err)
	}
	return out, nil
}
