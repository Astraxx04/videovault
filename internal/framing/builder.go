package framing

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"

	"github.com/Astraxx04/videovault/internal/pixelcodec"
)

// castagnoli is the CRC-32C table. All VideoVault CRCs use Castagnoli.
var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// headerRepetitions is the number of times each 4-byte field is written into
// its header row. 32 copies occupy 128 bytes; the remaining 1792 bytes are
// zero. Majority voting across 32 copies tolerates ~14 corrupted copies.
const headerRepetitions = 32

// Frame carries the metadata and payload for a single video frame.
type Frame struct {
	Index       uint32
	TotalFrames uint32
	PayloadLen  uint32 // number of valid bytes in Payload (≤ PayloadBytes)
	Payload     []byte // up to PayloadBytes bytes
}

// payloadOffset is the byte offset at which the payload region starts within
// any frame, regardless of pixel mode. Sync and header rows always occupy the
// first PayloadRowStart × FrameWidth bytes, which fits entirely within the
// Y plane of a yuv444p frame (PayloadRowStart*FrameWidth < BytesPerFrameGray).
const payloadOffset = PayloadRowStart * pixelcodec.FrameWidth // 30 720

// PayloadCapacity returns the maximum number of payload bytes per frame for
// the given pixel mode.
//
//   - GrayscaleMode: 2 042 880 bytes (= PayloadBytes constant)
//   - RGBMode:       6 190 080 bytes (~3×, direct yuv444p packing)
//   - LSBMode:         746 880 bytes (1 LSB per channel of RGB24 cover frame)
func PayloadCapacity(mode pixelcodec.PixelMode) int {
	return pixelcodec.BytesPerLogicalFrame(mode) - payloadOffset
}

// Build serialises a Frame into a BytesPerFrameGray pixel buffer (grayscale
// mode). It is a convenience wrapper around BuildMode.
//
// Header row layout (one 4-byte field per row, repeated headerRepetitions
// times, zero-padded to FrameWidth):
//
//	Row 0: Index
//	Row 1: TotalFrames
//	Row 2: PayloadLen
//	Row 3: CRC-32C of (Index ‖ TotalFrames ‖ PayloadLen)
//	Rows 4-7: zero
func Build(f Frame) ([]byte, error) {
	return BuildMode(f, pixelcodec.GrayscaleMode)
}

// BuildMode serialises a Frame into a pixel buffer of the size appropriate for
// mode. The sync, header, and payload regions occupy the same byte offsets as
// in grayscale mode (all within the Y plane of a yuv444p frame). In RGBMode
// the extra capacity beyond the Y plane is used for additional payload bytes.
func BuildMode(f Frame, mode pixelcodec.PixelMode) ([]byte, error) {
	cap := PayloadCapacity(mode)
	if int(f.PayloadLen) > cap {
		return nil, fmt.Errorf("framing: PayloadLen %d exceeds capacity %d for mode %d",
			f.PayloadLen, cap, mode)
	}
	if uint32(len(f.Payload)) < f.PayloadLen {
		return nil, fmt.Errorf("framing: Payload slice (%d bytes) shorter than PayloadLen (%d)",
			len(f.Payload), f.PayloadLen)
	}

	buf := make([]byte, pixelcodec.BytesPerLogicalFrame(mode))
	pos := 0

	// ── Sync rows ──────────────────────────────────────────────────────────
	syncData := SyncPattern()
	copy(buf[pos:], syncData)
	pos += len(syncData)

	// ── Header rows ────────────────────────────────────────────────────────
	var fieldBytes [12]byte
	binary.BigEndian.PutUint32(fieldBytes[0:4], f.Index)
	binary.BigEndian.PutUint32(fieldBytes[4:8], f.TotalFrames)
	binary.BigEndian.PutUint32(fieldBytes[8:12], f.PayloadLen)
	headerCRC := crc32.Checksum(fieldBytes[:], castagnoli)

	fields := [4]uint32{f.Index, f.TotalFrames, f.PayloadLen, headerCRC}
	for _, field := range fields {
		rowStart := pos
		for rep := 0; rep < headerRepetitions; rep++ {
			binary.BigEndian.PutUint32(buf[rowStart+rep*4:], field)
		}
		pos += pixelcodec.FrameWidth
	}
	pos += (HeaderRowCount - len(fields)) * pixelcodec.FrameWidth

	// ── Payload region ─────────────────────────────────────────────────────
	copy(buf[pos:pos+int(f.PayloadLen)], f.Payload[:f.PayloadLen])

	return buf, nil
}
