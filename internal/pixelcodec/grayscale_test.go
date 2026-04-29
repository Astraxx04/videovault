package pixelcodec

import (
	"bytes"
	"testing"
)

func makeData(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i & 0xFF)
	}
	return b
}

func TestPackUnpackRoundTrip(t *testing.T) {
	tests := []struct {
		name   string
		length int
	}{
		{"one byte", 1},
		{"one less than frame", BytesPerFrameGray - 1},
		{"exact frame", BytesPerFrameGray},
		{"zero bytes", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := makeData(tc.length)

			packed, err := PackGrayscale(input)
			if err != nil {
				t.Fatalf("PackGrayscale: %v", err)
			}
			if len(packed) != BytesPerFrameGray {
				t.Fatalf("packed length: got %d, want %d", len(packed), BytesPerFrameGray)
			}

			got, err := UnpackGrayscale(packed, tc.length)
			if err != nil {
				t.Fatalf("UnpackGrayscale: %v", err)
			}
			if !bytes.Equal(got, input) {
				t.Errorf("round-trip mismatch at length %d", tc.length)
			}
		})
	}
}

func TestPackZeroPadding(t *testing.T) {
	data := []byte{0xAB, 0xCD}
	packed, _ := PackGrayscale(data)

	// First 2 bytes must match the input.
	if packed[0] != 0xAB || packed[1] != 0xCD {
		t.Errorf("first bytes: got %02x %02x, want ab cd", packed[0], packed[1])
	}
	// All bytes after the data must be zero.
	for i := 2; i < BytesPerFrameGray; i++ {
		if packed[i] != 0 {
			t.Errorf("padding byte %d is 0x%02x, want 0x00", i, packed[i])
			break
		}
	}
}

func TestPixelOrdering(t *testing.T) {
	// Verify row-major ordering: pixel(x,y) == buf[y*FrameWidth+x].
	data := makeData(BytesPerFrameGray)
	packed, _ := PackGrayscale(data)

	x, y := 5, 3
	want := data[y*FrameWidth+x]
	got := packed[y*FrameWidth+x]
	if got != want {
		t.Errorf("pixel(%d,%d): got 0x%02x, want 0x%02x", x, y, got, want)
	}
}

func TestPackTooLarge(t *testing.T) {
	_, err := PackGrayscale(make([]byte, BytesPerFrameGray+1))
	if err == nil {
		t.Error("expected error for oversized input, got nil")
	}
}

func TestUnpackWrongBufferSize(t *testing.T) {
	_, err := UnpackGrayscale(make([]byte, BytesPerFrameGray-1), 0)
	if err == nil {
		t.Error("expected error for wrong buffer size, got nil")
	}
}

func TestUnpackLengthOutOfRange(t *testing.T) {
	buf := make([]byte, BytesPerFrameGray)
	_, err := UnpackGrayscale(buf, BytesPerFrameGray+1)
	if err == nil {
		t.Error("expected error for length > BytesPerFrameGray, got nil")
	}
}
