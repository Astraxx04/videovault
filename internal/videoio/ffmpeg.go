// Package videoio wraps ffmpeg subprocesses for encoding and decoding the
// lossless FFV1 MKV files that VideoVault produces. ffmpeg must be on PATH.
package videoio

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

var (
	ffmpegOnce sync.Once
	ffmpegPath string
	ffmpegErr  error
)

// FFmpegPath returns the resolved absolute path to the ffmpeg binary.
// The lookup is performed once and cached; subsequent calls return the
// cached result without re-scanning PATH.
func FFmpegPath() (string, error) {
	ffmpegOnce.Do(func() {
		ffmpegPath, ffmpegErr = exec.LookPath("ffmpeg")
	})
	return ffmpegPath, ffmpegErr
}

// CheckFFmpeg verifies that ffmpeg is reachable on PATH and that it was
// compiled with FFV1 encoder support. Returns a descriptive error on failure.
func CheckFFmpeg() error {
	path, err := FFmpegPath()
	if err != nil {
		return fmt.Errorf("videoio: ffmpeg not found on PATH: %w", err)
	}

	// -encoders lists all available encoders; FFV1 must appear in the output.
	out, err := exec.Command(path, "-encoders", "-v", "quiet").Output()
	if err != nil {
		// Fall back to -version check — some builds don't support -encoders cleanly.
		out, err = exec.Command(path, "-version").Output()
		if err != nil {
			return fmt.Errorf("videoio: ffmpeg check failed: %w", err)
		}
	}

	if !bytes.Contains(bytes.ToLower(out), []byte("ffv1")) {
		// Try the broader -codecs list before giving up.
		out2, err2 := exec.Command(path, "-codecs", "-v", "quiet").Output()
		if err2 != nil || !strings.Contains(strings.ToLower(string(out2)), "ffv1") {
			return fmt.Errorf("videoio: ffmpeg at %q does not appear to support the FFV1 encoder", path)
		}
	}

	return nil
}
