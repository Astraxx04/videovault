package videoio

import (
	"bytes"
	"fmt"
	"io"
	"os/exec"

	"github.com/Astraxx04/videovault/internal/pixelcodec"
)

// Decoder wraps an ffmpeg subprocess that reads an MKV and emits raw pixel
// frames to stdout, one frame at a time.
type Decoder struct {
	cmd       *exec.Cmd
	stdout    io.ReadCloser
	stderr    bytes.Buffer
	frameSize int // bytes per frame for the configured pixel mode
}

// NewDecoder starts ffmpeg reading inputPath configured for mode and returns a
// Decoder ready to yield frames via ReadFrame.
//
// ffmpeg command:
//
//	ffmpeg -v quiet -i <inputPath> -f rawvideo -pix_fmt <fmt> -
func NewDecoder(inputPath string, mode pixelcodec.PixelMode) (*Decoder, error) {
	ffPath, err := FFmpegPath()
	if err != nil {
		return nil, fmt.Errorf("videoio: %w", err)
	}

	d := &Decoder{frameSize: pixelcodec.BytesPerFrame(mode)}
	d.cmd = exec.Command(ffPath,
		"-v", "quiet",
		"-i", inputPath,
		"-f", "rawvideo",
		"-pix_fmt", pixelcodec.PixFmt(mode),
		"-",
	)
	d.cmd.Stderr = &d.stderr

	d.stdout, err = d.cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("videoio: failed to open ffmpeg stdout pipe: %w", err)
	}

	if err := d.cmd.Start(); err != nil {
		return nil, fmt.Errorf("videoio: failed to start ffmpeg decoder: %w\nstderr:\n%s", err, d.stderr.String())
	}

	return d, nil
}

// ReadFrame reads exactly one frame from ffmpeg's stdout.
// The returned slice is frameSize bytes (determined by the pixel mode passed
// to NewDecoder).
//
// Returns io.EOF when no more frames are available.
func (d *Decoder) ReadFrame() ([]byte, error) {
	buf := make([]byte, d.frameSize)
	n, err := io.ReadFull(d.stdout, buf)
	if err == io.EOF || (err == io.ErrUnexpectedEOF && n == 0) {
		return nil, io.EOF
	}
	if err == io.ErrUnexpectedEOF {
		return nil, io.ErrUnexpectedEOF
	}
	if err != nil {
		return nil, fmt.Errorf("videoio: reading frame from ffmpeg: %w", err)
	}
	return buf, nil
}

// Close drains ffmpeg's stdout and waits for the process to exit.
// If ffmpeg exits with a non-zero status, the error includes stderr.
func (d *Decoder) Close() error {
	// Drain any remaining output so ffmpeg doesn't block on a full pipe.
	io.Copy(io.Discard, d.stdout) //nolint:errcheck
	d.stdout.Close()              //nolint:errcheck

	if err := d.cmd.Wait(); err != nil {
		stderr := d.stderr.String()
		if stderr != "" {
			return fmt.Errorf("videoio: ffmpeg decoder failed: %w\nstderr:\n%s", err, stderr)
		}
		return fmt.Errorf("videoio: ffmpeg decoder failed: %w", err)
	}
	return nil
}
