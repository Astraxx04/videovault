// Package chunker splits byte slices into fixed-size 4 KiB chunks and
// reassembles them. Chunks are the unit of encryption and ECC encoding.
package chunker

import (
	"fmt"
)

// ChunkSize is the fixed size of every chunk in bytes. The last chunk of a
// split is zero-padded to this length; the original byte count is tracked
// separately so padding can be stripped on reassembly.
const ChunkSize = 4096

// Chunk is a fixed-size slice of the original data, tagged with its position.
type Chunk struct {
	Index  uint32
	Data   []byte // always exactly ChunkSize bytes; last chunk is zero-padded
	PadLen uint16 // bytes of zero-padding added to the last chunk; 0 for all others
}

// Split divides data into ChunkSize-byte Chunks. The final chunk is
// zero-padded to ChunkSize. An empty input produces a single all-zero chunk
// with PadLen == ChunkSize so the ECC and framing layers always see uniform
// shard sizes. The returned originalSize lets Join strip the padding exactly.
func Split(data []byte) (chunks []Chunk, originalSize uint64) {
	originalSize = uint64(len(data))

	if len(data) == 0 {
		return []Chunk{{
			Index:  0,
			Data:   make([]byte, ChunkSize),
			PadLen: ChunkSize,
		}}, 0
	}

	numChunks := (len(data) + ChunkSize - 1) / ChunkSize
	chunks = make([]Chunk, numChunks)

	for i := 0; i < numChunks; i++ {
		start := i * ChunkSize
		end := start + ChunkSize
		buf := make([]byte, ChunkSize) // zero-initialised by Go runtime

		if end <= len(data) {
			copy(buf, data[start:end])
		} else {
			copy(buf, data[start:])
			chunks[i] = Chunk{
				Index:  uint32(i),
				Data:   buf,
				PadLen: uint16(end - len(data)),
			}
			continue
		}

		chunks[i] = Chunk{Index: uint32(i), Data: buf}
	}

	return chunks, originalSize
}

// Join reassembles chunks into the original byte slice, stripping zero-padding
// based on originalSize.
//
// Validation: chunk indices must form a contiguous sequence starting at 0, and
// originalSize must not exceed the total capacity of the provided chunks.
func Join(chunks []Chunk, originalSize uint64) ([]byte, error) {
	for i, c := range chunks {
		if c.Index != uint32(i) {
			return nil, fmt.Errorf("chunker: missing chunk: expected index %d, got %d", i, c.Index)
		}
	}

	maxCapacity := uint64(len(chunks)) * ChunkSize
	if originalSize > maxCapacity {
		return nil, fmt.Errorf("chunker: originalSize %d exceeds total chunk capacity %d (%d chunks × %d bytes)",
			originalSize, maxCapacity, len(chunks), ChunkSize)
	}

	if originalSize == 0 {
		return []byte{}, nil
	}

	result := make([]byte, originalSize)
	for _, c := range chunks {
		start := uint64(c.Index) * ChunkSize
		if start >= originalSize {
			break
		}
		end := start + ChunkSize
		if end > originalSize {
			end = originalSize
		}
		copy(result[start:end], c.Data[:end-start])
	}

	return result, nil
}
