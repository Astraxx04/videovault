package chunker

import (
	"bytes"
	"testing"
)

// makeData creates a deterministic byte slice of the given length.
func makeData(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i & 0xFF)
	}
	return b
}

func TestSplitJoinRoundTrip(t *testing.T) {
	tests := []struct {
		name       string
		size       int
		wantChunks int
		wantPadLen uint16
	}{
		{"zero bytes", 0, 1, ChunkSize},
		{"one byte", 1, 1, ChunkSize - 1},
		{"4095 bytes", 4095, 1, 1},
		{"exactly one chunk", 4096, 1, 0},
		{"one byte into second chunk", 4097, 2, ChunkSize - 1},
		{"exactly two chunks", 8192, 2, 0},
		{"one MiB", 1 << 20, 256, 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := makeData(tc.size)

			chunks, originalSize := Split(input)

			if originalSize != uint64(tc.size) {
				t.Errorf("originalSize: got %d, want %d", originalSize, tc.size)
			}
			if len(chunks) != tc.wantChunks {
				t.Errorf("chunk count: got %d, want %d", len(chunks), tc.wantChunks)
			}

			// Every chunk must be exactly ChunkSize bytes.
			for i, c := range chunks {
				if len(c.Data) != ChunkSize {
					t.Errorf("chunk %d: Data length %d, want %d", i, len(c.Data), ChunkSize)
				}
				if c.Index != uint32(i) {
					t.Errorf("chunk %d: Index = %d", i, c.Index)
				}
			}

			// Only the last chunk may have padding.
			for i, c := range chunks[:len(chunks)-1] {
				if c.PadLen != 0 {
					t.Errorf("non-last chunk %d has PadLen %d", i, c.PadLen)
				}
			}
			last := chunks[len(chunks)-1]
			if last.PadLen != tc.wantPadLen {
				t.Errorf("last chunk PadLen: got %d, want %d", last.PadLen, tc.wantPadLen)
			}

			// Round-trip.
			got, err := Join(chunks, originalSize)
			if err != nil {
				t.Fatalf("Join: %v", err)
			}
			if !bytes.Equal(got, input) {
				t.Errorf("round-trip mismatch (size %d)", tc.size)
			}
		})
	}
}

func TestZeroPaddingBytes(t *testing.T) {
	input := makeData(1) // 1 real byte, 4095 padding bytes
	chunks, _ := Split(input)

	// Bytes after the real data must be zero.
	for i := 1; i < ChunkSize; i++ {
		if chunks[0].Data[i] != 0 {
			t.Errorf("padding byte %d is %d, want 0", i, chunks[0].Data[i])
		}
	}
}

func TestJoinMissingChunkIndex(t *testing.T) {
	input := makeData(3 * ChunkSize)
	chunks, originalSize := Split(input)

	// Remove the middle chunk, simulating a gap.
	gapped := []Chunk{chunks[0], chunks[2]}

	_, err := Join(gapped, originalSize)
	if err == nil {
		t.Fatal("expected error for missing chunk index, got nil")
	}
}

func TestJoinSizeMismatch(t *testing.T) {
	input := makeData(ChunkSize)
	chunks, _ := Split(input)

	// Claim more bytes than the chunks can hold.
	_, err := Join(chunks, uint64(2*ChunkSize+1))
	if err == nil {
		t.Fatal("expected error for originalSize exceeding capacity, got nil")
	}
}

func TestJoinEmptyChunksZeroSize(t *testing.T) {
	// Zero-size input splits to 1 chunk; joining with originalSize=0 gives empty slice.
	chunks, originalSize := Split([]byte{})
	got, err := Join(chunks, originalSize)
	if err != nil {
		t.Fatalf("Join: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected empty slice, got %d bytes", len(got))
	}
}
