package framing

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"

	"github.com/Astraxx04/videovault/internal/pixelcodec"
)

// Parse reconstructs a Frame from a BytesPerFrameGray pixel buffer (grayscale
// mode). It is a convenience wrapper around ParseMode.
//
// Errors are returned when:
//   - the sync rows exceed the Hamming-distance tolerance (MatchesSync fails)
//   - the header CRC (after majority voting) does not match
func Parse(pixels []byte) (Frame, error) {
	return ParseMode(pixels, pixelcodec.GrayscaleMode)
}

// ParseMode reconstructs a Frame from a pixel buffer whose size matches mode.
// Sync and header parsing are identical for both modes; only the expected
// buffer size and payload-capacity check differ.
func ParseMode(pixels []byte, mode pixelcodec.PixelMode) (Frame, error) {
	expected := pixelcodec.BytesPerLogicalFrame(mode)
	if len(pixels) != expected {
		return Frame{}, fmt.Errorf("framing: pixel buffer must be %d bytes (got %d)", expected, len(pixels))
	}

	if !MatchesSync(pixels) {
		return Frame{}, fmt.Errorf("framing: sync pattern mismatch — frame may be misaligned or corrupted beyond tolerance")
	}

	// ── Header rows ────────────────────────────────────────────────────────
	headerStart := SyncRowCount * pixelcodec.FrameWidth
	fields := make([]uint32, 4) // Index, TotalFrames, PayloadLen, CRC
	for i := range fields {
		rowStart := headerStart + i*pixelcodec.FrameWidth
		fields[i] = majorityVoteRow(pixels[rowStart : rowStart+pixelcodec.FrameWidth])
	}

	index, totalFrames, payloadLen, storedCRC := fields[0], fields[1], fields[2], fields[3]

	// Validate header CRC.
	var fieldBytes [12]byte
	binary.BigEndian.PutUint32(fieldBytes[0:4], index)
	binary.BigEndian.PutUint32(fieldBytes[4:8], totalFrames)
	binary.BigEndian.PutUint32(fieldBytes[8:12], payloadLen)
	computedCRC := crc32.Checksum(fieldBytes[:], castagnoli)
	if storedCRC != computedCRC {
		return Frame{}, fmt.Errorf("framing: header CRC mismatch (stored 0x%08x, computed 0x%08x)", storedCRC, computedCRC)
	}

	cap := PayloadCapacity(mode)
	if int(payloadLen) > cap {
		return Frame{}, fmt.Errorf("framing: PayloadLen %d exceeds frame capacity %d", payloadLen, cap)
	}

	// ── Payload region ─────────────────────────────────────────────────────
	payload := make([]byte, payloadLen)
	copy(payload, pixels[payloadOffset:payloadOffset+int(payloadLen)])

	return Frame{
		Index:       index,
		TotalFrames: totalFrames,
		PayloadLen:  payloadLen,
		Payload:     payload,
	}, nil
}

// majorityVoteRow extracts the most frequently occurring 4-byte value from
// the first headerRepetitions × 4 bytes of a header row. The remaining bytes
// are zero-padding and are ignored. Ties are broken by first occurrence.
func majorityVoteRow(row []byte) uint32 {
	counts := make(map[uint32]int, headerRepetitions)
	for i := 0; i < headerRepetitions; i++ {
		v := binary.BigEndian.Uint32(row[i*4 : i*4+4])
		counts[v]++
	}

	best := uint32(0)
	bestCount := 0
	// Iterate in a deterministic order by scanning the row again so that ties
	// are broken by first occurrence rather than map iteration order.
	for i := 0; i < headerRepetitions; i++ {
		v := binary.BigEndian.Uint32(row[i*4 : i*4+4])
		if counts[v] > bestCount {
			best = v
			bestCount = counts[v]
		}
	}
	return best
}
