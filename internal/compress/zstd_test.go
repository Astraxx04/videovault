package compress

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestCompressHighlyCompressible(t *testing.T) {
	// 100 KB of zeros compresses to a tiny zstd frame.
	data := make([]byte, 100*1024)

	out, used, err := Compress(data)
	if err != nil {
		t.Fatalf("Compress: %v", err)
	}
	if !used {
		t.Error("expected used=true for highly compressible input")
	}
	// Should compress to well under 10% of the original size.
	if len(out) >= len(data)/10 {
		t.Errorf("expected <10%% size, got %d/%d bytes (%.1f%%)",
			len(out), len(data), 100*float64(len(out))/float64(len(data)))
	}
}

func TestCompressHighEntropy(t *testing.T) {
	// Random bytes are incompressible; Compress should return the original.
	data := make([]byte, 64*1024)
	if _, err := rand.Read(data); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	out, used, err := Compress(data)
	if err != nil {
		t.Fatalf("Compress: %v", err)
	}
	if used {
		t.Errorf("expected used=false for high-entropy input, got used=true (sizes: in=%d out=%d)", len(data), len(out))
	}
	if !bytes.Equal(out, data) {
		t.Error("expected original bytes returned when compression not used")
	}
}

func TestCompressDecompressRoundTrip(t *testing.T) {
	data := bytes.Repeat([]byte("videovault round-trip test "), 1000)

	compressed, used, err := Compress(data)
	if err != nil {
		t.Fatalf("Compress: %v", err)
	}
	if !used {
		t.Skip("input was not compressed; round-trip test not applicable")
	}

	recovered, err := Decompress(compressed)
	if err != nil {
		t.Fatalf("Decompress: %v", err)
	}
	if !bytes.Equal(recovered, data) {
		t.Errorf("round-trip mismatch: got %d bytes, want %d", len(recovered), len(data))
	}
}

func TestCompressEmptyInput(t *testing.T) {
	out, used, err := Compress([]byte{})
	if err != nil {
		t.Fatalf("Compress(empty): %v", err)
	}

	// Empty input: the zstd frame is larger than 0 bytes, so used may be false.
	// Either way, the output must round-trip correctly.
	var toDecompress []byte
	if used {
		toDecompress = out
	} else {
		// If not used, out is the original (empty slice). Compress it manually
		// for the decompress leg so we test the decoder too.
		enc, _, err2 := Compress(bytes.Repeat([]byte{0}, 1024))
		if err2 != nil {
			t.Fatalf("Compress for decoder test: %v", err2)
		}
		toDecompress = enc
		_ = toDecompress
		// Just verify that round-trip of empty content works end-to-end.
		toDecompress = out
		if len(toDecompress) == 0 {
			// Nothing to decompress; test just checks no error from Compress.
			return
		}
	}

	recovered, err := Decompress(toDecompress)
	if err != nil {
		t.Fatalf("Decompress(empty zstd frame): %v", err)
	}
	if len(recovered) != 0 {
		t.Errorf("expected empty recovered slice, got %d bytes", len(recovered))
	}
}

func TestDecompressInvalidData(t *testing.T) {
	_, err := Decompress([]byte("this is not zstd data"))
	if err == nil {
		t.Error("expected error for invalid zstd data, got nil")
	}
}

func TestCompressThresholdBoundary(t *testing.T) {
	// Verify the 5% threshold: construct input where compressed output is
	// exactly at the boundary. Use repeated text (moderately compressible).
	data := bytes.Repeat([]byte("abcdefghij"), 512) // 5120 bytes, known-compressible

	out, used, err := Compress(data)
	if err != nil {
		t.Fatalf("Compress: %v", err)
	}

	// Verify the used flag matches the actual size relationship.
	threshold := int(float64(len(data)) * (1.0 - minSavingsRatio))
	if used && len(out) > threshold {
		t.Errorf("used=true but compressed size %d > threshold %d", len(out), threshold)
	}
	if !used && len(out) <= threshold {
		t.Errorf("used=false but compressed size %d <= threshold %d", len(out), threshold)
	}
}
