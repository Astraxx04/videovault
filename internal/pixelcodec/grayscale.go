// Package pixelcodec converts between raw byte slices and pixel buffers
// suitable for writing to video frames. The grayscale mode uses 1 byte per
// pixel; RGB mode (3 bytes/pixel) is a stretch goal defined in rgb.go.
package pixelcodec

import "fmt"

const (
	FrameWidth        = 1920
	FrameHeight       = 1080
	BytesPerFrameGray = FrameWidth * FrameHeight // 2,073,600
)

// PackGrayscale copies data into a BytesPerFrameGray pixel buffer, zero-padding
// any unused pixels at the end. Pixel ordering is row-major: pixel at column x,
// row y lives at index y*FrameWidth+x.
//
// Returns an error if len(data) > BytesPerFrameGray.
func PackGrayscale(data []byte) ([]byte, error) {
	if len(data) > BytesPerFrameGray {
		return nil, fmt.Errorf("pixelcodec: data length %d exceeds frame capacity %d", len(data), BytesPerFrameGray)
	}
	buf := make([]byte, BytesPerFrameGray) // zero-initialised
	copy(buf, data)
	return buf, nil
}

// UnpackGrayscale returns the first length bytes from a BytesPerFrameGray pixel
// buffer, effectively stripping any zero-padding that PackGrayscale added.
//
// Returns an error if len(pixels) != BytesPerFrameGray or length > BytesPerFrameGray.
func UnpackGrayscale(pixels []byte, length int) ([]byte, error) {
	if len(pixels) != BytesPerFrameGray {
		return nil, fmt.Errorf("pixelcodec: pixel buffer must be %d bytes (got %d)", BytesPerFrameGray, len(pixels))
	}
	if length < 0 || length > BytesPerFrameGray {
		return nil, fmt.Errorf("pixelcodec: length %d out of range [0, %d]", length, BytesPerFrameGray)
	}
	out := make([]byte, length)
	copy(out, pixels[:length])
	return out, nil
}
