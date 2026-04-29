// Package covergen generates animated RGB24 cover frames for LSB steganography.
// Each frame is a colorful plasma-style animation: two separable sine waves
// plus one radial wave produce a smoothly cycling pattern that looks like
// intentional motion graphics.
package covergen

import (
	"math"

	"github.com/Astraxx04/videovault/internal/pixelcodec"
)

const twoPi = math.Pi * 2

// Frame returns a 1920×1080 RGB24 pixel buffer for frameIndex.
// Consecutive indices animate continuously; the same index always produces
// identical output (deterministic).
func Frame(frameIndex int) []byte {
	t := float64(frameIndex) * 0.025

	const W, H = pixelcodec.FrameWidth, pixelcodec.FrameHeight
	const invW = 1.0 / float64(W)
	const invH = 1.0 / float64(H)

	// Precompute horizontal wave (1920 values, one sin per column).
	sinX := make([]float64, W)
	for x := 0; x < W; x++ {
		sinX[x] = math.Sin(float64(x)*invW*twoPi*3 + t)
	}
	// Precompute vertical wave (1080 values, one sin per row).
	sinY := make([]float64, H)
	for y := 0; y < H; y++ {
		sinY[y] = math.Sin(float64(y)*invH*twoPi*2.5 - t*0.7)
	}

	buf := make([]byte, pixelcodec.BytesPerFrameRGB)
	idx := 0
	for y := 0; y < H; y++ {
		fy := float64(y)*invH - 0.5
		for x := 0; x < W; x++ {
			fx := float64(x)*invW - 0.5

			// Radial wave from frame centre (one sqrt + one sin per pixel).
			r := math.Sqrt(fx*fx+fy*fy)
			radial := math.Sin(r*twoPi*4 - t*0.9)

			// Combine three waves, normalize to [0, 1).
			v := (sinX[x] + sinY[y] + radial + 3) / 6

			// Hue cycles slowly with time; saturation and lightness are fixed.
			hue := math.Mod(v+t*0.04, 1.0)
			buf[idx], buf[idx+1], buf[idx+2] = hslToRGB(hue, 0.80, 0.52)
			idx += 3
		}
	}
	return buf
}

func hslToRGB(h, s, l float64) (uint8, uint8, uint8) {
	var q float64
	if l < 0.5 {
		q = l * (1 + s)
	} else {
		q = l + s - l*s
	}
	p := 2*l - q
	return floatToByte(hueToChannel(p, q, h+1.0/3.0)),
		floatToByte(hueToChannel(p, q, h)),
		floatToByte(hueToChannel(p, q, h-1.0/3.0))
}

func hueToChannel(p, q, t float64) float64 {
	if t < 0 {
		t++
	}
	if t > 1 {
		t--
	}
	switch {
	case t < 1.0/6.0:
		return p + (q-p)*6*t
	case t < 0.5:
		return q
	case t < 2.0/3.0:
		return p + (q-p)*(2.0/3.0-t)*6
	default:
		return p
	}
}

func floatToByte(v float64) uint8 {
	if v <= 0 {
		return 0
	}
	if v >= 1 {
		return 255
	}
	return uint8(v * 255)
}
