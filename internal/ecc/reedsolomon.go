// Package ecc wraps Reed-Solomon erasure coding for VideoVault.
// Each shard carries a 4-byte CRC-32C prefix so per-shard corruption is
// detected and converted to an erasure before RS reconstruction, which
// significantly improves recovery odds under random bit-flip scenarios.
package ecc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"

	"github.com/klauspost/reedsolomon"

	"github.com/Astraxx04/videovault/internal/chunker"
)

const (
	// shardLen is the wire size of every shard: 4-byte CRC prefix + chunk data.
	shardLen = 4 + chunker.ChunkSize // 4100 bytes
)

// castagnoli is the CRC-32C polynomial table. Must match the table used in
// the container and framing packages — never mix with the IEEE polynomial.
var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// ECCParams controls the Reed-Solomon data/parity shard split.
type ECCParams struct {
	DataShards   int
	ParityShards int
}

// DefaultECCParams returns the standard 10+4 split (28% overhead, recovers
// up to 4 lost shards per group).
func DefaultECCParams() ECCParams { return ECCParams{10, 4} }

// ManifestECCParams returns the 8+8 split used for the header manifest frame
// (50% overhead, recovers up to 8 lost shards — maximum redundancy).
func ManifestECCParams() ECCParams { return ECCParams{8, 8} }

// Shard is a single RS shard. Data is shardLen bytes: [CRC-32C 4 bytes][payload 4096 bytes].
// A nil Data field marks the shard as an erasure for Decode.
type Shard struct {
	Data []byte
}

// Encode takes exactly params.DataShards chunks of chunker.ChunkSize bytes each,
// prepends a CRC-32C to each, runs RS encoding to produce parity shards, and
// returns DataShards+ParityShards total Shards.
func Encode(chunks [][]byte, params ECCParams) ([]Shard, error) {
	if len(chunks) != params.DataShards {
		return nil, fmt.Errorf("ecc: expected %d chunks, got %d", params.DataShards, len(chunks))
	}
	for i, c := range chunks {
		if len(c) != chunker.ChunkSize {
			return nil, fmt.Errorf("ecc: chunk %d has %d bytes, want %d", i, len(c), chunker.ChunkSize)
		}
	}

	enc, err := reedsolomon.New(params.DataShards, params.ParityShards)
	if err != nil {
		return nil, fmt.Errorf("ecc: failed to create RS encoder: %w", err)
	}

	total := params.DataShards + params.ParityShards
	rsShards := make([][]byte, total)

	// Build data shards with CRC prefix.
	for i, chunk := range chunks {
		shard := make([]byte, shardLen)
		crc := crc32.Checksum(chunk, castagnoli)
		binary.BigEndian.PutUint32(shard[0:4], crc)
		copy(shard[4:], chunk)
		rsShards[i] = shard
	}
	// Allocate parity shard buffers (RS fills them in).
	for i := params.DataShards; i < total; i++ {
		rsShards[i] = make([]byte, shardLen)
	}

	if err := enc.Encode(rsShards); err != nil {
		return nil, fmt.Errorf("ecc: RS encode failed: %w", err)
	}

	result := make([]Shard, total)
	for i, s := range rsShards {
		result[i] = Shard{Data: s}
	}
	return result, nil
}

// Decode reconstructs the original DataShards chunks from a mix of intact and
// erased/corrupted shards.
//
// Erasure detection: a nil Data field marks a known erasure. For data shards
// (indices 0..DataShards-1), a CRC mismatch also promotes the shard to an
// erasure. Parity shards (indices DataShards..) are used as-is because their
// first 4 bytes are RS parity data, not a meaningful CRC.
//
// Returns an error if RS cannot reconstruct (too many erasures) or if any
// data shard still has an invalid CRC after reconstruction.
func Decode(shards []Shard, params ECCParams) ([][]byte, error) {
	total := params.DataShards + params.ParityShards
	if len(shards) != total {
		return nil, fmt.Errorf("ecc: expected %d shards, got %d", total, len(shards))
	}

	enc, err := reedsolomon.New(params.DataShards, params.ParityShards)
	if err != nil {
		return nil, fmt.Errorf("ecc: failed to create RS encoder: %w", err)
	}

	rsShards := make([][]byte, total)
	for i, s := range shards {
		if s.Data == nil {
			rsShards[i] = nil
			continue
		}
		// Only verify CRC on data shards; parity shard prefixes are RS math, not CRCs.
		if i < params.DataShards {
			if len(s.Data) < shardLen {
				rsShards[i] = nil // too short, treat as erasure
				continue
			}
			storedCRC := binary.BigEndian.Uint32(s.Data[0:4])
			computedCRC := crc32.Checksum(s.Data[4:], castagnoli)
			if storedCRC != computedCRC {
				rsShards[i] = nil // CRC mismatch → erasure
				continue
			}
		}
		rsShards[i] = s.Data
	}

	if err := enc.Reconstruct(rsShards); err != nil {
		if errors.Is(err, reedsolomon.ErrTooFewShards) {
			return nil, fmt.Errorf("ecc: unrecoverable — too many lost shards (max %d, exceeded)", params.ParityShards)
		}
		return nil, fmt.Errorf("ecc: reconstruction failed: %w", err)
	}

	// Verify all data shards after reconstruction and strip the CRC prefix.
	result := make([][]byte, params.DataShards)
	for i := 0; i < params.DataShards; i++ {
		if rsShards[i] == nil {
			return nil, fmt.Errorf("ecc: data shard %d still nil after reconstruction", i)
		}
		storedCRC := binary.BigEndian.Uint32(rsShards[i][0:4])
		computedCRC := crc32.Checksum(rsShards[i][4:], castagnoli)
		if storedCRC != computedCRC {
			return nil, fmt.Errorf("ecc: data shard %d has invalid CRC after reconstruction — may indicate undetected corruption", i)
		}
		result[i] = rsShards[i][4:]
	}

	return result, nil
}
