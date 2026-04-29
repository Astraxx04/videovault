package pipeline

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	vvcrypto "github.com/Astraxx04/videovault/internal/crypto"
)

// fastEncodeOpts returns EncodeOptions with weak KDF params for fast tests.
func fastEncodeOpts(inputPath, outputPath string) EncodeOptions {
	return EncodeOptions{
		InputPath:  inputPath,
		OutputPath: outputPath,
		Passphrase: []byte("test-passphrase"),
		KDFParams: vvcrypto.KDFParams{
			Time:    1,
			Memory:  8192,
			Threads: 1,
			KeyLen:  32,
		},
	}
}


func TestEncodeProducesValidMKV(t *testing.T) {
	skipIfNoFFmpeg(t)

	dir := t.TempDir()
	inputPath := filepath.Join(dir, "input.txt")
	outputPath := filepath.Join(dir, "output.mkv")

	// Write a small fixture file.
	if err := os.WriteFile(inputPath, []byte("VideoVault encode test fixture — hello world!\n"), 0644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	opts := fastEncodeOpts(inputPath, outputPath)
	if err := Encode(opts); err != nil {
		t.Fatalf("Encode: %v", err)
	}

	// Output must exist and be non-empty.
	info, err := os.Stat(outputPath)
	if err != nil {
		t.Fatalf("output file missing: %v", err)
	}
	if info.Size() == 0 {
		t.Error("output file is empty")
	}
}

func TestEncodeFrameCount(t *testing.T) {
	skipIfNoFFmpeg(t)
	if _, err := exec.LookPath("ffprobe"); err != nil {
		t.Skip("ffprobe not available")
	}

	dir := t.TempDir()
	inputPath := filepath.Join(dir, "input.bin")
	outputPath := filepath.Join(dir, "output.mkv")

	// A 100-byte input: 1 real chunk → pad to 10 for ECC group → 14 shards →
	// ceil(14/494)=1 data frame → totalFrames = 3 (manifest + 1 data + manifest).
	if err := os.WriteFile(inputPath, make([]byte, 100), 0644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	opts := fastEncodeOpts(inputPath, outputPath)
	if err := Encode(opts); err != nil {
		t.Fatalf("Encode: %v", err)
	}

	// Count frames via ffprobe.
	n, err := probeFrameCount(outputPath)
	if err != nil {
		t.Fatalf("ffprobe: %v", err)
	}
	if n != 3 {
		t.Errorf("frame count: got %d, want 3", n)
	}
}

func TestEncodeMissingInput(t *testing.T) {
	skipIfNoFFmpeg(t)

	dir := t.TempDir()
	opts := fastEncodeOpts(
		filepath.Join(dir, "nonexistent.txt"),
		filepath.Join(dir, "out.mkv"),
	)
	if err := Encode(opts); err == nil {
		t.Error("expected error for missing input file, got nil")
	}
}

func TestEncodeProgressCallback(t *testing.T) {
	skipIfNoFFmpeg(t)

	dir := t.TempDir()
	inputPath := filepath.Join(dir, "input.txt")
	if err := os.WriteFile(inputPath, []byte("progress test"), 0644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	var stages []string
	opts := fastEncodeOpts(inputPath, filepath.Join(dir, "out.mkv"))
	opts.ProgressFunc = func(stage string, done, total int) {
		stages = append(stages, stage)
	}
	if err := Encode(opts); err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if len(stages) == 0 {
		t.Error("ProgressFunc was never called")
	}
}

// probeFrameCount shells out to ffprobe to count video frames.
// Defined here to avoid an import cycle with the videoio test package.
func probeFrameCount(path string) (int, error) {
	out, err := exec.Command("ffprobe",
		"-v", "quiet",
		"-select_streams", "v:0",
		"-count_frames",
		"-show_entries", "stream=nb_read_frames",
		"-print_format", "default=noprint_wrappers=1",
		path,
	).Output()
	if err != nil {
		return 0, err
	}
	var n int
	// output is "nb_read_frames=N\n"
	_, err = fmt.Sscanf(string(out), "nb_read_frames=%d", &n)
	return n, err
}
