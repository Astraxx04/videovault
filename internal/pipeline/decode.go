package pipeline

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Astraxx04/videovault/internal/compress"
	"github.com/Astraxx04/videovault/internal/container"
	vvcrypto "github.com/Astraxx04/videovault/internal/crypto"
	"github.com/Astraxx04/videovault/internal/ecc"
	"github.com/Astraxx04/videovault/internal/framing"
	"github.com/Astraxx04/videovault/internal/pixelcodec"
	"github.com/Astraxx04/videovault/internal/steganography"
	"github.com/Astraxx04/videovault/internal/videoio"
)

// DecodeOptions controls a single decode run.
type DecodeOptions struct {
	InputPath    string
	OutputPath   string // empty → use filename from header
	Passphrase   []byte
	ProgressFunc func(stage string, done, total int)
}

func (o *DecodeOptions) progress(stage string, done, total int) {
	if o.ProgressFunc != nil {
		o.ProgressFunc(stage, done, total)
	}
}

// Decode reads a VideoVault video produced by Encode and reconstructs the
// original file at OutputPath (or the path stored in the header).
//
// Pipeline:
//  1. Probe pixel mode from first frame
//  2. Read all physical frames; extract logical bytes for LSBMode
//  3. Parse manifest; derive key; decrypt header
//  4. Collect data-frame payloads → split into encrypted shards
//  5. Decrypt each shard (failure → ECC erasure)
//  6. ECC decode each group → raw 4 KiB chunks
//  7. Assemble, trim, optionally decompress, verify SHA-256
//  8. Write output file
func Decode(opts DecodeOptions) error {
	if err := videoio.CheckFFmpeg(); err != nil {
		return fmt.Errorf("pipeline: %w", err)
	}

	// ── Stage 1: probe pixel mode ────────────────────────────────────────
	mode, err := probePixelMode(opts.InputPath)
	if err != nil {
		return fmt.Errorf("pipeline: cannot probe pixel mode of %q: %w", opts.InputPath, err)
	}

	// ── Stage 2: read all physical frames ────────────────────────────────
	dec, err := videoio.NewDecoder(opts.InputPath, mode)
	if err != nil {
		return fmt.Errorf("pipeline: cannot open %q: %w", opts.InputPath, err)
	}

	var rawFrames [][]byte
	for {
		pixels, err := dec.ReadFrame()
		if err == io.EOF {
			break
		}
		if err != nil {
			dec.Close() //nolint:errcheck
			return fmt.Errorf("pipeline: error reading frame %d: %w", len(rawFrames), err)
		}
		rawFrames = append(rawFrames, pixels)
		opts.progress("reading", len(rawFrames), 0)
	}
	dec.Close() //nolint:errcheck

	if len(rawFrames) < 2 {
		return fmt.Errorf("pipeline: video has too few frames (%d)", len(rawFrames))
	}

	// logicalFor converts a physical frame to the logical byte slice that the
	// framing layer expects. For LSBMode this extracts LSBs; for other modes
	// physical == logical.
	logicalFor := func(physical []byte) ([]byte, error) {
		if mode == pixelcodec.LSBMode {
			return steganography.Extract(physical, pixelcodec.BytesPerFrameLSB)
		}
		return physical, nil
	}

	// ── Stage 3: parse and decrypt manifest ─────────────────────────────
	parseAt := func(idx int) (framing.Frame, error) {
		logical, err := logicalFor(rawFrames[idx])
		if err != nil {
			return framing.Frame{}, err
		}
		return framing.ParseMode(logical, mode)
	}

	header, cipher, totalFrames, err := resolveManifest(parseAt, 0, len(rawFrames)-1, opts.Passphrase)
	if err != nil {
		return err
	}
	defer cipher.Close()

	opts.progress("header", 1, 1)

	// ── Stage 4: collect data-frame payloads ─────────────────────────────
	dataEnd := min(int(totalFrames)-1, len(rawFrames)-1)

	var shardBuf []byte
	for fi := 1; fi < dataEnd; fi++ {
		f, err := parseAt(fi)
		if err != nil {
			continue // corrupted frame → nil shards → ECC erasures
		}
		shardBuf = append(shardBuf, f.Payload...)
		opts.progress("reading frames", fi, dataEnd-1)
	}

	// ── Stage 5: decrypt each shard ──────────────────────────────────────
	eccParams := ecc.ECCParams{
		DataShards:   int(header.ECCDataShards),
		ParityShards: int(header.ECCParityShards),
	}
	shardsPerGroup := eccParams.DataShards + eccParams.ParityShards
	numGroups := (int(header.ChunkCount) + eccParams.DataShards - 1) / eccParams.DataShards
	totalShards := numGroups * shardsPerGroup

	eccShards := make([]ecc.Shard, totalShards)
	for i := range eccShards {
		start := i * encryptedShardSize
		end := start + encryptedShardSize
		if end > len(shardBuf) {
			continue
		}
		data, err := cipher.Open(shardBuf[start:end], uint32(i))
		if err != nil {
			continue
		}
		eccShards[i] = ecc.Shard{Data: data}
		opts.progress("decrypting", i+1, totalShards)
	}

	// ── Stage 6: ECC decode ───────────────────────────────────────────────
	var allChunkData []byte
	for g := 0; g < numGroups; g++ {
		start := g * shardsPerGroup
		chunks, err := ecc.Decode(eccShards[start:start+shardsPerGroup], eccParams)
		if err != nil {
			return fmt.Errorf("pipeline: ECC decode failed at group %d: %w", g, err)
		}
		for _, c := range chunks {
			allChunkData = append(allChunkData, c...)
		}
	}

	// ── Stage 7: assemble, decompress, verify ────────────────────────────
	if uint64(len(allChunkData)) < header.OriginalSize {
		return fmt.Errorf("pipeline: assembled %d bytes but header requires %d",
			len(allChunkData), header.OriginalSize)
	}
	payload := allChunkData[:header.OriginalSize]

	var original []byte
	if header.Flags&container.FlagCompressed != 0 {
		decompressed, err := compress.Decompress(payload)
		if err != nil {
			return fmt.Errorf("pipeline: decompression failed: %w", err)
		}
		original = decompressed
	} else {
		original = payload
	}

	if sha256.Sum256(original) != header.OriginalSHA256 {
		return fmt.Errorf("pipeline: integrity check failed — file may be corrupted or tampered")
	}

	// ── Stage 8: write output ─────────────────────────────────────────────
	outputPath := opts.OutputPath
	if outputPath == "" {
		outputPath = header.Filename
	}
	if outputPath == "" {
		return fmt.Errorf("pipeline: cannot determine output path (no --out flag and header has no filename)")
	}

	if err := os.WriteFile(outputPath, original, 0644); err != nil {
		return fmt.Errorf("pipeline: failed to write %q: %w", outputPath, err)
	}

	opts.progress("done", 1, 1)
	return nil
}

// probePixelMode determines the pixel mode of the input video using a
// two-phase approach:
//
//  1. Read the first frame as grayscale and try to parse it directly.
//     Success → GrayscaleMode (or RGBMode if FlagRGBMode is set).
//  2. Read the first frame as RGB, extract LSBs, and try to parse.
//     Success → LSBMode.
//
// The two-phase approach is necessary because LSBMode videos are encoded
// in RGB24 (libx264rgb) and their data lives in LSBs, so a grayscale read
// produces no recognisable sync pattern.
func probePixelMode(inputPath string) (pixelcodec.PixelMode, error) {
	// Phase 1: try grayscale (works for GrayscaleMode and RGBMode legacy files).
	if mode, ok := tryProbeGray(inputPath); ok {
		return mode, nil
	}
	// Phase 2: try LSBMode (RGB physical + LSB extraction).
	if tryProbeLSB(inputPath) {
		return pixelcodec.LSBMode, nil
	}
	// Default: let the decode pipeline fail with a clear framing error.
	return pixelcodec.GrayscaleMode, nil
}

func tryProbeGray(inputPath string) (pixelcodec.PixelMode, bool) {
	dec, err := videoio.NewDecoder(inputPath, pixelcodec.GrayscaleMode)
	if err != nil {
		return 0, false
	}
	defer dec.Close() //nolint:errcheck
	px, err := dec.ReadFrame()
	if err != nil {
		return 0, false
	}
	f, err := framing.Parse(px) // Parse = ParseMode(GrayscaleMode)
	if err != nil {
		return 0, false
	}
	pp, err := container.ReadPublicPrefix(f.Payload)
	if err != nil {
		return 0, false
	}
	if pp.Flags&container.FlagRGBMode != 0 {
		return pixelcodec.RGBMode, true
	}
	return pixelcodec.GrayscaleMode, true
}

func tryProbeLSB(inputPath string) bool {
	dec, err := videoio.NewDecoder(inputPath, pixelcodec.LSBMode) // reads as rgb24
	if err != nil {
		return false
	}
	defer dec.Close() //nolint:errcheck
	px, err := dec.ReadFrame()
	if err != nil {
		return false
	}
	logical, err := steganography.Extract(px, pixelcodec.BytesPerFrameLSB)
	if err != nil {
		return false
	}
	_, err = framing.ParseMode(logical, pixelcodec.LSBMode)
	return err == nil
}

// resolveManifest tries frame firstIdx; falls back to lastIdx on non-passphrase errors.
func resolveManifest(
	parseAt func(int) (framing.Frame, error),
	firstIdx, lastIdx int,
	passphrase []byte,
) (*container.Header, *vvcrypto.Cipher, uint32, error) {
	f, parseErr := parseAt(firstIdx)
	if parseErr == nil {
		h, c, err := decryptManifest(f.Payload, passphrase)
		if err == nil {
			return h, c, f.TotalFrames, nil
		}
		if strings.Contains(err.Error(), "incorrect passphrase") {
			return nil, nil, 0, err
		}
	}

	if lastIdx == firstIdx {
		return nil, nil, 0, fmt.Errorf("pipeline: manifest frame at index %d is unreadable: %w", firstIdx, parseErr)
	}

	f, err := parseAt(lastIdx)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("pipeline: both manifest frames failed to parse")
	}
	h, c, err := decryptManifest(f.Payload, passphrase)
	if err != nil {
		if strings.Contains(err.Error(), "incorrect passphrase") {
			return nil, nil, 0, err
		}
		return nil, nil, 0, fmt.Errorf("pipeline: header unrecoverable: %w", err)
	}
	return h, c, f.TotalFrames, nil
}

func decryptManifest(payload, passphrase []byte) (*container.Header, *vvcrypto.Cipher, error) {
	pp, err := container.ReadPublicPrefix(payload)
	if err != nil {
		return nil, nil, err
	}
	key, err := vvcrypto.DeriveKey(passphrase, pp.Salt, pp.KDFParams)
	if err != nil {
		return nil, nil, fmt.Errorf("key derivation failed: %w", err)
	}
	c, err := vvcrypto.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("cipher init failed: %w", err)
	}
	h, err := container.DecryptBody(payload, c)
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	return h, c, nil
}
