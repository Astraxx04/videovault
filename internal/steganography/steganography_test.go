package steganography

import (
	"bytes"
	"testing"
)

func TestCapacity(t *testing.T) {
	if Capacity(8) != 1 {
		t.Errorf("Capacity(8) = %d, want 1", Capacity(8))
	}
	if Capacity(6_220_800) != 777_600 {
		t.Errorf("Capacity(6220800) = %d, want 777600", Capacity(6_220_800))
	}
	if Capacity(7) != 0 {
		t.Errorf("Capacity(7) = %d, want 0 (floor division)", Capacity(7))
	}
}

func TestEmbedExtractRoundTrip(t *testing.T) {
	cover := make([]byte, 800) // 100 bytes capacity
	for i := range cover {
		cover[i] = 0xAA // 1010 1010 — mix of 0 and 1 MSBs
	}
	data := []byte("Hello!")
	out, err := Embed(data, cover)
	if err != nil {
		t.Fatalf("Embed: %v", err)
	}
	recovered, err := Extract(out, len(data))
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if !bytes.Equal(recovered, data) {
		t.Errorf("round-trip mismatch: got %q, want %q", recovered, data)
	}
}

func TestEmbedOnlyChangesLSBs(t *testing.T) {
	cover := make([]byte, 80)
	for i := range cover {
		cover[i] = 0xFE // LSB=0
	}
	data := []byte{0xFF} // all bits = 1
	out, err := Embed(data, cover)
	if err != nil {
		t.Fatalf("Embed: %v", err)
	}
	// All upper 7 bits must be unchanged; LSBs must be 1.
	for i := 0; i < 8; i++ {
		if out[i] != 0xFF {
			t.Errorf("out[%d] = 0x%02x, want 0xFF", i, out[i])
		}
	}
	// Bytes beyond the data region must be untouched.
	for i := 8; i < len(out); i++ {
		if out[i] != 0xFE {
			t.Errorf("out[%d] = 0x%02x, should be unchanged 0xFE", i, out[i])
		}
	}
}

func TestEmbedZeroData(t *testing.T) {
	cover := make([]byte, 80)
	for i := range cover {
		cover[i] = 0x01 // LSB=1
	}
	data := []byte{0x00} // all bits = 0
	out, _ := Embed(data, cover)
	for i := 0; i < 8; i++ {
		if out[i] != 0x00 {
			t.Errorf("out[%d] = 0x%02x, want 0x00", i, out[i])
		}
	}
}

func TestEmbedOverflow(t *testing.T) {
	cover := make([]byte, 8) // capacity = 1 byte
	_, err := Embed([]byte{0x01, 0x02}, cover)
	if err == nil {
		t.Error("expected overflow error for data > capacity, got nil")
	}
}

func TestExtractEmptyData(t *testing.T) {
	cover := make([]byte, 8)
	out, err := Extract(cover, 0)
	if err != nil {
		t.Fatalf("Extract(0): %v", err)
	}
	if len(out) != 0 {
		t.Errorf("expected empty slice, got %d bytes", len(out))
	}
}

func TestRoundTripAllBytes(t *testing.T) {
	data := make([]byte, 256)
	for i := range data {
		data[i] = byte(i)
	}
	cover := make([]byte, len(data)*8)
	for i := range cover {
		cover[i] = 0x80
	}
	out, err := Embed(data, cover)
	if err != nil {
		t.Fatalf("Embed: %v", err)
	}
	recovered, err := Extract(out, len(data))
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if !bytes.Equal(recovered, data) {
		t.Error("all-bytes round-trip mismatch")
	}
}
