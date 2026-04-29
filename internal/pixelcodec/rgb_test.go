package pixelcodec

import (
	"bytes"
	"testing"
)

func TestBytesPerFrameRGB(t *testing.T) {
	want := FrameWidth * FrameHeight * 3
	if BytesPerFrameRGB != want {
		t.Errorf("BytesPerFrameRGB = %d, want %d", BytesPerFrameRGB, want)
	}
}

func TestBytesPerFrame(t *testing.T) {
	if BytesPerFrame(GrayscaleMode) != BytesPerFrameGray {
		t.Errorf("BytesPerFrame(Grayscale) = %d, want %d", BytesPerFrame(GrayscaleMode), BytesPerFrameGray)
	}
	if BytesPerFrame(RGBMode) != BytesPerFrameRGB {
		t.Errorf("BytesPerFrame(RGB) = %d, want %d", BytesPerFrame(RGBMode), BytesPerFrameRGB)
	}
}

func TestPixFmt(t *testing.T) {
	if PixFmt(GrayscaleMode) != "gray" {
		t.Errorf("PixFmt(Grayscale) = %q, want %q", PixFmt(GrayscaleMode), "gray")
	}
	if PixFmt(RGBMode) != "yuv444p" {
		t.Errorf("PixFmt(RGB) = %q, want %q", PixFmt(RGBMode), "yuv444p")
	}
}

func TestPackUnpackRGBRoundTrip(t *testing.T) {
	data := make([]byte, 1024)
	for i := range data {
		data[i] = byte(i * 3)
	}

	buf, err := PackRGB(data)
	if err != nil {
		t.Fatalf("PackRGB: %v", err)
	}
	if len(buf) != BytesPerFrameRGB {
		t.Fatalf("PackRGB output length: got %d, want %d", len(buf), BytesPerFrameRGB)
	}

	got, err := UnpackRGB(buf, len(data))
	if err != nil {
		t.Fatalf("UnpackRGB: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Error("PackRGB → UnpackRGB round-trip mismatch")
	}
}

func TestPackRGBZeroPads(t *testing.T) {
	buf, err := PackRGB([]byte{0xAB})
	if err != nil {
		t.Fatalf("PackRGB: %v", err)
	}
	if buf[0] != 0xAB {
		t.Errorf("first byte: got 0x%02x, want 0xAB", buf[0])
	}
	for i := 1; i < BytesPerFrameRGB; i++ {
		if buf[i] != 0 {
			t.Fatalf("byte %d should be zero-padded, got 0x%02x", i, buf[i])
		}
	}
}

func TestPackRGBMaxCapacity(t *testing.T) {
	data := make([]byte, BytesPerFrameRGB)
	buf, err := PackRGB(data)
	if err != nil {
		t.Fatalf("PackRGB full: %v", err)
	}
	if len(buf) != BytesPerFrameRGB {
		t.Errorf("length: got %d, want %d", len(buf), BytesPerFrameRGB)
	}
}

func TestPackRGBOverflow(t *testing.T) {
	_, err := PackRGB(make([]byte, BytesPerFrameRGB+1))
	if err == nil {
		t.Error("expected error for oversized data, got nil")
	}
}

func TestUnpackRGBWrongBufferSize(t *testing.T) {
	_, err := UnpackRGB(make([]byte, 100), 10)
	if err == nil {
		t.Error("expected error for wrong buffer size, got nil")
	}
}

func TestUnpackRGBLengthOutOfRange(t *testing.T) {
	buf := make([]byte, BytesPerFrameRGB)
	_, err := UnpackRGB(buf, BytesPerFrameRGB+1)
	if err == nil {
		t.Error("expected error for length > BytesPerFrameRGB, got nil")
	}
}

func TestRGBCapacityThreeTimesGray(t *testing.T) {
	if BytesPerFrameRGB != 3*BytesPerFrameGray {
		t.Errorf("BytesPerFrameRGB (%d) should be 3 × BytesPerFrameGray (%d)",
			BytesPerFrameRGB, BytesPerFrameGray)
	}
}
