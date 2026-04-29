package ecc

import (
	"bytes"
	"testing"

	"github.com/Astraxx04/videovault/internal/chunker"
)

// makeChunks returns n deterministic chunks of chunker.ChunkSize bytes each.
func makeChunks(n int) [][]byte {
	chunks := make([][]byte, n)
	for i := range chunks {
		c := make([]byte, chunker.ChunkSize)
		for j := range c {
			c[j] = byte((i*7 + j) & 0xFF)
		}
		chunks[i] = c
	}
	return chunks
}

// cloneShards deep-copies a Shard slice so tests can mutate without aliasing.
func cloneShards(shards []Shard) []Shard {
	out := make([]Shard, len(shards))
	for i, s := range shards {
		if s.Data != nil {
			d := make([]byte, len(s.Data))
			copy(d, s.Data)
			out[i] = Shard{Data: d}
		}
	}
	return out
}

func TestEncodeShardCount(t *testing.T) {
	p := DefaultECCParams()
	shards, err := Encode(makeChunks(p.DataShards), p)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	want := p.DataShards + p.ParityShards
	if len(shards) != want {
		t.Errorf("shard count: got %d, want %d", len(shards), want)
	}
	for i, s := range shards {
		if len(s.Data) != shardLen {
			t.Errorf("shard %d: len %d, want %d", i, len(s.Data), shardLen)
		}
	}
}

func TestDecodeCleanRoundTrip(t *testing.T) {
	p := DefaultECCParams()
	original := makeChunks(p.DataShards)

	shards, err := Encode(original, p)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	recovered, err := Decode(shards, p)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	for i, got := range recovered {
		if !bytes.Equal(got, original[i]) {
			t.Errorf("chunk %d mismatch after clean round-trip", i)
		}
	}
}

func TestDecodeNilErasures(t *testing.T) {
	p := DefaultECCParams() // 10+4: tolerates up to 4 erasures

	// Test at 0, 1, 2, 3, and exactly 4 nil shards (the recovery limit).
	for erasures := 0; erasures <= p.ParityShards; erasures++ {
		t.Run("", func(t *testing.T) {
			original := makeChunks(p.DataShards)
			shards, _ := Encode(original, p)
			s := cloneShards(shards)

			// Nil out the first `erasures` shards.
			for i := 0; i < erasures; i++ {
				s[i].Data = nil
			}

			recovered, err := Decode(s, p)
			if err != nil {
				t.Fatalf("%d erasures: Decode failed: %v", erasures, err)
			}
			for i, got := range recovered {
				if !bytes.Equal(got, original[i]) {
					t.Errorf("%d erasures: chunk %d mismatch", erasures, i)
				}
			}
		})
	}
}

func TestDecodeCRCCorruptionAsErasure(t *testing.T) {
	p := DefaultECCParams()
	original := makeChunks(p.DataShards)
	shards, _ := Encode(original, p)
	s := cloneShards(shards)

	// Corrupt up to ParityShards data shards by flipping a byte in the payload.
	for i := 0; i < p.ParityShards; i++ {
		s[i].Data[4] ^= 0xFF // flip a byte in the chunk payload (after CRC prefix)
	}

	recovered, err := Decode(s, p)
	if err != nil {
		t.Fatalf("CRC corruption of %d shards: Decode failed: %v", p.ParityShards, err)
	}
	for i, got := range recovered {
		if !bytes.Equal(got, original[i]) {
			t.Errorf("chunk %d mismatch after CRC-corruption recovery", i)
		}
	}
}

func TestDecodeExceedsRecoveryLimit(t *testing.T) {
	p := DefaultECCParams() // tolerates 4; test with 5

	original := makeChunks(p.DataShards)
	shards, _ := Encode(original, p)
	s := cloneShards(shards)

	for i := 0; i <= p.ParityShards; i++ { // ParityShards+1 = 5 erasures
		s[i].Data = nil
	}

	_, err := Decode(s, p)
	if err == nil {
		t.Fatal("expected error when erasures exceed recovery limit, got nil")
	}
}

func TestManifestParamsEightErasures(t *testing.T) {
	p := ManifestECCParams() // 8+8: tolerates up to 8 erasures

	original := makeChunks(p.DataShards)
	shards, _ := Encode(original, p)
	s := cloneShards(shards)

	// Nil out exactly 8 shards — at the limit.
	for i := 0; i < p.ParityShards; i++ {
		s[i].Data = nil
	}

	recovered, err := Decode(s, p)
	if err != nil {
		t.Fatalf("ManifestParams 8 erasures: %v", err)
	}
	for i, got := range recovered {
		if !bytes.Equal(got, original[i]) {
			t.Errorf("chunk %d mismatch under manifest params", i)
		}
	}
}

func TestEncodeWrongChunkCount(t *testing.T) {
	p := DefaultECCParams()
	_, err := Encode(makeChunks(p.DataShards-1), p)
	if err == nil {
		t.Error("expected error for wrong chunk count")
	}
}

func TestEncodeWrongChunkSize(t *testing.T) {
	p := DefaultECCParams()
	chunks := makeChunks(p.DataShards)
	chunks[0] = chunks[0][:100] // wrong size

	_, err := Encode(chunks, p)
	if err == nil {
		t.Error("expected error for wrong chunk size")
	}
}

func TestDecodeWrongShardCount(t *testing.T) {
	p := DefaultECCParams()
	shards, _ := Encode(makeChunks(p.DataShards), p)

	_, err := Decode(shards[:len(shards)-1], p)
	if err == nil {
		t.Error("expected error for wrong shard count")
	}
}
