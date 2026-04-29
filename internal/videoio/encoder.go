package videoio

import (
	"bytes"
	"fmt"
	"io"
	"os/exec"

	"github.com/Astraxx04/videovault/internal/pixelcodec"
)

// Encoder wraps an ffmpeg subprocess that accepts raw pixel frames on stdin
// and writes an encoded video to outputPath.
type Encoder struct {
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	stderr    bytes.Buffer
	frameSize int // expected bytes per physical frame
}

// NewEncoder starts ffmpeg for the given pixel mode and returns an Encoder.
func NewEncoder(outputPath string, mode pixelcodec.PixelMode) (*Encoder, error) {
	ffPath, err := FFmpegPath()
	if err != nil {
		return nil, fmt.Errorf("videoio: %w", err)
	}

	e := &Encoder{frameSize: pixelcodec.BytesPerFrame(mode)}

	args := []string{
		"-y",
		"-f", "rawvideo",
		"-pix_fmt", pixelcodec.PixFmt(mode),
		"-s", fmt.Sprintf("%dx%d", pixelcodec.FrameWidth, pixelcodec.FrameHeight),
		"-r", "30",
		"-i", "-",
	}
	args = append(args, codecArgs(mode)...)
	args = append(args, outputPath)

	e.cmd = exec.Command(ffPath, args...)
	e.cmd.Stderr = &e.stderr

	e.stdin, err = e.cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("videoio: failed to open ffmpeg stdin pipe: %w", err)
	}
	if err := e.cmd.Start(); err != nil {
		return nil, fmt.Errorf("videoio: failed to start ffmpeg: %w", err)
	}
	return e, nil
}

// codecArgs returns the ffmpeg output codec flags for mode.
//
//   - LSBMode: lossless H.264 RGB (libx264rgb, crf=0) for maximum player compat
//   - others:  lossless FFV1 level 3
func codecArgs(mode pixelcodec.PixelMode) []string {
	if mode == pixelcodec.LSBMode {
		return []string{"-c:v", "libx264rgb", "-crf", "0", "-preset", "ultrafast"}
	}
	return []string{"-c:v", "ffv1", "-level", "3", "-coder", "1", "-context", "1", "-g", "1", "-slicecrc", "1"}
}

// WriteFrame writes one physical frame's pixel buffer to ffmpeg's stdin.
// pixels must be exactly BytesPerFrame(mode) bytes.
func (e *Encoder) WriteFrame(pixels []byte) error {
	if len(pixels) != e.frameSize {
		return fmt.Errorf("videoio: frame must be %d bytes (got %d)", e.frameSize, len(pixels))
	}
	if _, err := e.stdin.Write(pixels); err != nil {
		return fmt.Errorf("videoio: write to ffmpeg stdin failed: %w", err)
	}
	return nil
}

// Close signals end-of-input to ffmpeg and waits for it to finish.
func (e *Encoder) Close() error {
	if err := e.stdin.Close(); err != nil {
		return fmt.Errorf("videoio: closing ffmpeg stdin: %w", err)
	}
	if err := e.cmd.Wait(); err != nil {
		return fmt.Errorf("videoio: ffmpeg encoder failed: %w\nstderr:\n%s", err, e.stderr.String())
	}
	return nil
}
