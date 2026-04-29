// Package framing assembles raw pixel buffers into structured VideoVault frames
// and parses them back. Each frame has three regions: sync rows, header rows,
// and the payload region.
package framing

import (
	"math/bits"

	"github.com/Astraxx04/videovault/internal/pixelcodec"
)

const (
	SyncRowCount   = 8  // top rows reserved for the sync pattern
	HeaderRowCount = 8  // rows immediately after sync, encoding frame metadata
	PayloadRowStart = SyncRowCount + HeaderRowCount          // 16
	PayloadRowCount = pixelcodec.FrameHeight - PayloadRowStart // 1064
	PayloadBytes    = PayloadRowCount * pixelcodec.FrameWidth  // 2,042,880

	// syncTolerance is the maximum number of bit-flips allowed in the sync
	// region before MatchesSync returns false.
	syncTolerance = 64
)

// SyncPattern returns the deterministic sync-row pixel data for a frame.
// The pattern alternates 64-byte runs of 0x00 and 0xFF, with each successive
// row's phase shifted 16 bytes to the right, creating diagonal stripes that
// are visually distinctive and statistically unlikely in random pixel data.
//
// The returned slice is SyncRowCount*FrameWidth bytes (15,360 bytes).
func SyncPattern() []byte {
	buf := make([]byte, SyncRowCount*pixelcodec.FrameWidth)
	for row := 0; row < SyncRowCount; row++ {
		offset := row * 16 // phase shift per row
		base := row * pixelcodec.FrameWidth
		for col := 0; col < pixelcodec.FrameWidth; col++ {
			// Each 64-byte run alternates between 0x00 and 0xFF.
			if ((col+offset)/64)%2 == 1 {
				buf[base+col] = 0xFF
			}
		}
	}
	return buf
}

// MatchesSync reports whether the first SyncRowCount rows of pixels match
// the expected sync pattern within syncTolerance bit-flips.
func MatchesSync(pixels []byte) bool {
	pattern := SyncPattern()
	syncLen := SyncRowCount * pixelcodec.FrameWidth
	if len(pixels) < syncLen {
		return false
	}
	flips := 0
	for i := 0; i < syncLen; i++ {
		flips += bits.OnesCount8(pixels[i] ^ pattern[i])
		if flips > syncTolerance {
			return false
		}
	}
	return true
}
