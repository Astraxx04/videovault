// Package steganography embeds and extracts arbitrary byte data into the
// least-significant bit of every byte in a cover buffer (1 LSB per byte).
// A cover of N bytes holds N/8 data bytes.
package steganography

import "fmt"

// Capacity returns the number of data bytes that can be embedded in a
// cover buffer of coverLen bytes at 1 LSB per byte.
func Capacity(coverLen int) int {
	return coverLen / 8
}

// Embed copies cover and sets the LSB of cover[i*8+bit] to bit (7-bit) of
// data[i] (MSB-first within each byte). len(data) must be ≤ Capacity(len(cover)).
func Embed(data, cover []byte) ([]byte, error) {
	if len(data) > Capacity(len(cover)) {
		return nil, fmt.Errorf("steganography: data (%d B) exceeds cover capacity (%d B)",
			len(data), Capacity(len(cover)))
	}
	out := make([]byte, len(cover))
	copy(out, cover)
	for i, b := range data {
		base := i * 8
		for bit := 0; bit < 8; bit++ {
			out[base+bit] = (out[base+bit] & 0xFE) | ((b >> uint(7-bit)) & 1)
		}
	}
	return out, nil
}

// Extract reads the LSB of each byte of pixels and reconstructs dataLen bytes.
// Bits are assembled MSB-first within each output byte.
// dataLen must be ≤ Capacity(len(pixels)).
func Extract(pixels []byte, dataLen int) ([]byte, error) {
	if dataLen > Capacity(len(pixels)) {
		return nil, fmt.Errorf("steganography: requested %d B but cover only holds %d B",
			dataLen, Capacity(len(pixels)))
	}
	out := make([]byte, dataLen)
	for i := range out {
		base := i * 8
		var b byte
		for bit := 0; bit < 8; bit++ {
			b = (b << 1) | (pixels[base+bit] & 1)
		}
		out[i] = b
	}
	return out, nil
}
