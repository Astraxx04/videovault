package pixelcodec

import "fmt"

// BytesPerFrameRGB is the total byte size of one RGB24 (or YUV444p) frame:
// 3 bytes per pixel × 1920 × 1080.
const BytesPerFrameRGB = FrameWidth * FrameHeight * 3 // 6,220,800

// BytesPerFrameLSB is the number of data bytes that fit in one LSBMode frame:
// 1 bit per byte of the RGB24 physical frame → 6,220,800 / 8 = 777,600.
const BytesPerFrameLSB = BytesPerFrameRGB / 8 // 777,600

// PixelMode selects the pixel encoding strategy.
type PixelMode int

const (
	// GrayscaleMode: 8-bit grayscale (1 byte/pixel, pix_fmt=gray), FFV1 codec.
	// Data bytes are packed directly into pixel values.
	GrayscaleMode PixelMode = iota

	// RGBMode: YUV444p full-chroma planar (3 bytes/pixel, pix_fmt=yuv444p), FFV1.
	// Provides ~3× the payload capacity of GrayscaleMode per frame.
	RGBMode

	// LSBMode: animated RGB24 cover video (pix_fmt=rgb24), lossless H.264 codec.
	// Encrypted data is embedded in 1 LSB per channel byte; the video plays as
	// smooth motion graphics. Capacity = BytesPerFrameLSB = 777,600 bytes/frame.
	LSBMode
)

// BytesPerFrame returns the PHYSICAL frame size in bytes — the number of bytes
// that videoio reads from or writes to ffmpeg per frame.
func BytesPerFrame(mode PixelMode) int {
	switch mode {
	case RGBMode, LSBMode:
		return BytesPerFrameRGB // 6,220,800 (same for yuv444p and rgb24)
	default:
		return BytesPerFrameGray
	}
}

// BytesPerLogicalFrame returns the frame size used by the framing layer.
// For LSBMode this is 1/8th of the physical frame size (one bit per cover byte).
// For other modes logical == physical.
func BytesPerLogicalFrame(mode PixelMode) int {
	if mode == LSBMode {
		return BytesPerFrameLSB // 777,600
	}
	return BytesPerFrame(mode)
}

// PixFmt returns the ffmpeg pixel format string for mode.
func PixFmt(mode PixelMode) string {
	switch mode {
	case RGBMode:
		return "yuv444p"
	case LSBMode:
		return "rgb24"
	default:
		return "gray"
	}
}

// PackRGB copies data into a BytesPerFrameRGB-byte buffer, zero-padding unused
// bytes. Used by RGBMode direct packing (not used by LSBMode).
func PackRGB(data []byte) ([]byte, error) {
	if len(data) > BytesPerFrameRGB {
		return nil, fmt.Errorf("pixelcodec: data length %d exceeds RGB frame capacity %d",
			len(data), BytesPerFrameRGB)
	}
	buf := make([]byte, BytesPerFrameRGB)
	copy(buf, data)
	return buf, nil
}

// UnpackRGB returns the first length bytes from a BytesPerFrameRGB pixel buffer.
func UnpackRGB(pixels []byte, length int) ([]byte, error) {
	if len(pixels) != BytesPerFrameRGB {
		return nil, fmt.Errorf("pixelcodec: RGB pixel buffer must be %d bytes (got %d)",
			BytesPerFrameRGB, len(pixels))
	}
	if length < 0 || length > BytesPerFrameRGB {
		return nil, fmt.Errorf("pixelcodec: length %d out of range [0, %d]", length, BytesPerFrameRGB)
	}
	out := make([]byte, length)
	copy(out, pixels[:length])
	return out, nil
}
