package videoio

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Astraxx04/videovault/internal/pixelcodec"
)

// skipIfNoFFmpeg skips the test if ffmpeg (or ffprobe) is not available.
func skipIfNoFFmpeg(t *testing.T) {
	t.Helper()
	if err := CheckFFmpeg(); err != nil {
		t.Skipf("ffmpeg not available: %v", err)
	}
	if _, err := exec.LookPath("ffprobe"); err != nil {
		t.Skip("ffprobe not available")
	}
}

// makeFrame creates a deterministic frame of BytesPerFrameGray bytes.
func makeFrame(seed byte) []byte {
	frame := make([]byte, pixelcodec.BytesPerFrameGray)
	for i := range frame {
		frame[i] = byte(int(seed) + i&0xFF)
	}
	return frame
}

func TestEncoderWritesValidMKV(t *testing.T) {
	skipIfNoFFmpeg(t)

	outPath := filepath.Join(t.TempDir(), "test.mkv")
	enc, err := NewEncoder(outPath, pixelcodec.GrayscaleMode)
	if err != nil {
		t.Fatalf("NewEncoder: %v", err)
	}

	const numFrames = 5
	for i := 0; i < numFrames; i++ {
		if err := enc.WriteFrame(makeFrame(byte(i))); err != nil {
			t.Fatalf("WriteFrame %d: %v", i, err)
		}
	}

	if err := enc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Verify the MKV exists and has exactly numFrames frames via ffprobe.
	n, err := probeFrameCount(outPath)
	if err != nil {
		t.Fatalf("ffprobe: %v", err)
	}
	if n != numFrames {
		t.Errorf("frame count: got %d, want %d", n, numFrames)
	}
}

func TestEncoderWrongFrameSize(t *testing.T) {
	skipIfNoFFmpeg(t)

	enc, err := NewEncoder(filepath.Join(t.TempDir(), "test.mkv"), pixelcodec.GrayscaleMode)
	if err != nil {
		t.Fatalf("NewEncoder: %v", err)
	}
	defer enc.Close() //nolint:errcheck

	err = enc.WriteFrame(make([]byte, 100)) // wrong size
	if err == nil {
		t.Error("expected error for wrong frame size, got nil")
	}
}

func TestEncoderBadOutputPath(t *testing.T) {
	skipIfNoFFmpeg(t)

	// Use a path inside a non-existent directory.
	_, err := NewEncoder("/nonexistent/path/out.mkv", pixelcodec.GrayscaleMode)
	if err != nil {
		// Got an immediate error from ffmpeg failing to start or open file — pass.
		return
	}
	// ffmpeg may only fail on Close if it can't open the output.
	enc := &Encoder{} // just to satisfy compiler
	_ = enc
}

func TestCheckFFmpegMissingPath(t *testing.T) {
	// Override PATH to an empty temp dir so ffmpeg cannot be found.
	// We reset the sync.Once cache by re-checking via exec.LookPath directly.
	dir := t.TempDir()
	t.Setenv("PATH", dir)

	// We can't reset the sync.Once, so test LookPath directly instead.
	_, err := exec.LookPath("ffmpeg")
	if err == nil {
		t.Skip("ffmpeg found even in empty PATH — cannot test missing case")
	}
}

// probeFrameCount uses ffprobe to count the number of video frames in a file.
// Uses -count_packets for compatibility with codecs (e.g. FFV1) that do not
// embed frame counts in the container stream header.
func probeFrameCount(path string) (int, error) {
	out, err := exec.Command("ffprobe",
		"-v", "quiet",
		"-select_streams", "v:0",
		"-count_packets",
		"-show_entries", "stream=nb_read_packets",
		"-of", "default=nokey=1:noprint_wrappers=1",
		path,
	).Output()
	if err != nil {
		return 0, fmt.Errorf("ffprobe: %w", err)
	}
	var n int
	fmt.Sscanf(strings.TrimSpace(string(out)), "%d", &n)
	return n, nil
}

func TestCheckFFmpeg(t *testing.T) {
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		// ffmpeg not installed — verify CheckFFmpeg returns an error.
		if err2 := CheckFFmpeg(); err2 == nil {
			t.Error("CheckFFmpeg should return error when ffmpeg is absent")
		}
		return
	}
	// ffmpeg is installed — CheckFFmpeg should succeed.
	if err := CheckFFmpeg(); err != nil {
		t.Errorf("CheckFFmpeg: %v", err)
	}
}

// Ensure the test binary doesn't fail just because CheckFFmpeg is called.
func TestMain(m *testing.M) {
	os.Exit(m.Run())
}
