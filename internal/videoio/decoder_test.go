package videoio

import (
	"bytes"
	"io"
	"path/filepath"
	"testing"

	"github.com/Astraxx04/videovault/internal/pixelcodec"
)

func TestDecoderReadsBackEncodedFrames(t *testing.T) {
	skipIfNoFFmpeg(t)

	dir := t.TempDir()
	outPath := filepath.Join(dir, "roundtrip.mkv")

	// Build known frames and encode them.
	const numFrames = 5
	origFrames := make([][]byte, numFrames)
	enc, err := NewEncoder(outPath, pixelcodec.GrayscaleMode)
	if err != nil {
		t.Fatalf("NewEncoder: %v", err)
	}
	for i := 0; i < numFrames; i++ {
		origFrames[i] = makeFrame(byte(i * 17))
		if err := enc.WriteFrame(origFrames[i]); err != nil {
			t.Fatalf("WriteFrame %d: %v", i, err)
		}
	}
	if err := enc.Close(); err != nil {
		t.Fatalf("encoder Close: %v", err)
	}

	// Decode and compare frame-by-frame.
	dec, err := NewDecoder(outPath, pixelcodec.GrayscaleMode)
	if err != nil {
		t.Fatalf("NewDecoder: %v", err)
	}
	defer dec.Close() //nolint:errcheck

	for i := 0; i < numFrames; i++ {
		frame, err := dec.ReadFrame()
		if err != nil {
			t.Fatalf("ReadFrame %d: %v", i, err)
		}
		if !bytes.Equal(frame, origFrames[i]) {
			t.Errorf("frame %d mismatch", i)
		}
	}

	// Next read must return EOF.
	_, err = dec.ReadFrame()
	if err != io.EOF {
		t.Errorf("expected io.EOF after last frame, got %v", err)
	}
}

func TestDecoderNonExistentFile(t *testing.T) {
	skipIfNoFFmpeg(t)

	dec, err := NewDecoder("/nonexistent/path/video.mkv", pixelcodec.GrayscaleMode)
	if err != nil {
		// Got an immediate error — fine.
		return
	}
	// ffmpeg may only fail on the first ReadFrame.
	defer dec.Close() //nolint:errcheck
	_, err = dec.ReadFrame()
	if err == nil {
		t.Error("expected error reading from nonexistent file, got nil")
	}
}

func TestDecoderFrameSize(t *testing.T) {
	skipIfNoFFmpeg(t)

	outPath := filepath.Join(t.TempDir(), "size.mkv")
	enc, _ := NewEncoder(outPath, pixelcodec.GrayscaleMode)
	enc.WriteFrame(makeFrame(0)) //nolint:errcheck
	enc.Close()                  //nolint:errcheck

	dec, err := NewDecoder(outPath, pixelcodec.GrayscaleMode)
	if err != nil {
		t.Fatalf("NewDecoder: %v", err)
	}
	defer dec.Close() //nolint:errcheck

	frame, err := dec.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if len(frame) != pixelcodec.BytesPerFrameGray {
		t.Errorf("frame size: got %d, want %d", len(frame), pixelcodec.BytesPerFrameGray)
	}
}
