// Package pipeline orchestrates the full encode and decode workflows,
// wiring all internal modules together in the correct order.
package pipeline

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Astraxx04/videovault/internal/chunker"
	"github.com/Astraxx04/videovault/internal/compress"
	"github.com/Astraxx04/videovault/internal/container"
	"github.com/Astraxx04/videovault/internal/covergen"
	vvcrypto "github.com/Astraxx04/videovault/internal/crypto"
	"github.com/Astraxx04/videovault/internal/ecc"
	"github.com/Astraxx04/videovault/internal/framing"
	"github.com/Astraxx04/videovault/internal/pixelcodec"
	"github.com/Astraxx04/videovault/internal/steganography"
	"github.com/Astraxx04/videovault/internal/videoio"
)

// encryptedShardSize is the byte length of each encrypted shard stored in a
// frame payload: ECC shard (4096 data + 4 CRC) + AEAD overhead (12 nonce + 16 tag).
const encryptedShardSize = chunker.ChunkSize + 4 + 28 // 4128

// shardsPerFrameFor returns the maximum number of encrypted shards that fit in
// one data frame for mode.
func shardsPerFrameFor(mode pixelcodec.PixelMode) int {
	return framing.PayloadCapacity(mode) / encryptedShardSize
}

// EncodeOptions controls a single encode run.
type EncodeOptions struct {
	InputPath  string
	OutputPath string
	Passphrase []byte
	KDFParams  vvcrypto.KDFParams // zero → DefaultKDFParams
	ECCParams  ecc.ECCParams      // zero → DefaultECCParams
	Compress   bool               // attempt zstd compression
	// Mode selects the pixel encoding. Zero value (GrayscaleMode) is the
	// default used by tests. The CLI always passes LSBMode explicitly.
	Mode         pixelcodec.PixelMode
	ProgressFunc func(stage string, done, total int)
	// KeyReadyFunc is called with the derived key fingerprint after KDF.
	// Returning false aborts the encode.
	KeyReadyFunc func(fingerprint string) bool
}

func (o *EncodeOptions) progress(stage string, done, total int) {
	if o.ProgressFunc != nil {
		o.ProgressFunc(stage, done, total)
	}
}

// Encode reads InputPath, encrypts it with Passphrase, and writes a lossless
// video to OutputPath.
//
// Pipeline (sequential):
//  1. Read file + SHA-256
//  2. Optionally compress (zstd)
//  3. KDF (Argon2id) + key derivation
//  4. Split into 4 KiB chunks
//  5. ECC encode in groups of DataShards (RS 10+4)
//  6. Encrypt every ECC shard (AES-256-GCM)
//  7. Pack shards into framing.Frames
//  8. For LSBMode: embed logical frame into animated RGB24 cover via LSB steganography
//  9. Write manifest frame 0, all data frames, duplicate manifest
func Encode(opts EncodeOptions) error {
	// ── Defaults ─────────────────────────────────────────────────────────
	kdfParams := opts.KDFParams
	if kdfParams.Time == 0 {
		kdfParams = vvcrypto.DefaultKDFParams()
	}
	if kdfParams.KeyLen == 0 {
		kdfParams.KeyLen = 32
	}
	eccParams := opts.ECCParams
	if eccParams.DataShards == 0 {
		eccParams = ecc.DefaultECCParams()
	}
	mode := opts.Mode

	// ── Stage 1: read + hash ─────────────────────────────────────────────
	opts.progress("reading", 0, 1)
	raw, err := os.ReadFile(opts.InputPath)
	if err != nil {
		return fmt.Errorf("pipeline: cannot read input file: %w", err)
	}
	hashSum := sha256.Sum256(raw)
	opts.progress("reading", 1, 1)

	// ── Stage 2: compress ────────────────────────────────────────────────
	data := raw
	flags := uint16(0)
	switch mode {
	case pixelcodec.LSBMode:
		flags |= container.FlagLSBMode
	case pixelcodec.RGBMode:
		flags |= container.FlagRGBMode
	}
	if opts.Compress {
		opts.progress("compressing", 0, 1)
		compressed, used, err := compress.Compress(raw)
		if err != nil {
			return fmt.Errorf("pipeline: compression failed: %w", err)
		}
		if used {
			data = compressed
			flags |= container.FlagCompressed
		}
		opts.progress("compressing", 1, 1)
	}

	// ── Stage 3: KDF ─────────────────────────────────────────────────────
	salt, err := vvcrypto.GenerateSalt()
	if err != nil {
		return fmt.Errorf("pipeline: salt generation failed: %w", err)
	}
	key, err := vvcrypto.DeriveKey(opts.Passphrase, salt, kdfParams)
	if err != nil {
		return fmt.Errorf("pipeline: key derivation failed: %w", err)
	}
	cipher, err := vvcrypto.NewCipher(key)
	if err != nil {
		return fmt.Errorf("pipeline: cipher init failed: %w", err)
	}
	defer cipher.Close()

	if opts.KeyReadyFunc != nil {
		if !opts.KeyReadyFunc(vvcrypto.KeyFingerprint(key)) {
			return fmt.Errorf("pipeline: encode aborted by user")
		}
	}

	// ── Stage 4: chunk ───────────────────────────────────────────────────
	chunks, originalSize := chunker.Split(data)
	realChunkCount := len(chunks)

	// ── Stage 5: ECC encode ──────────────────────────────────────────────
	chunkData := make([][]byte, len(chunks))
	for i, c := range chunks {
		chunkData[i] = c.Data
	}
	for len(chunkData)%eccParams.DataShards != 0 {
		chunkData = append(chunkData, make([]byte, chunker.ChunkSize))
	}

	totalGroups := len(chunkData) / eccParams.DataShards
	allShards := make([]ecc.Shard, 0, totalGroups*(eccParams.DataShards+eccParams.ParityShards))
	for g := 0; g < totalGroups; g++ {
		start := g * eccParams.DataShards
		shards, err := ecc.Encode(chunkData[start:start+eccParams.DataShards], eccParams)
		if err != nil {
			return fmt.Errorf("pipeline: ECC encode failed at group %d: %w", g, err)
		}
		allShards = append(allShards, shards...)
		opts.progress("ecc", g+1, totalGroups)
	}

	// ── Stage 6: encrypt each shard ──────────────────────────────────────
	encShards := make([][]byte, len(allShards))
	for i, s := range allShards {
		enc, err := cipher.Seal(s.Data, uint32(i))
		if err != nil {
			return fmt.Errorf("pipeline: shard encryption failed at index %d: %w", i, err)
		}
		encShards[i] = enc
		opts.progress("encrypting", i+1, len(allShards))
	}

	// ── Stage 7: calculate frame layout ─────────────────────────────────
	spf := shardsPerFrameFor(mode)
	totalDataFrames := (len(encShards) + spf - 1) / spf
	totalFrames := uint32(2 + totalDataFrames)

	// ── Stage 8: build encrypted manifest payload ────────────────────────
	hdr := &container.Header{
		Version:         container.CurrentVersion,
		Flags:           flags,
		Argon2Time:      kdfParams.Time,
		Argon2Memory:    kdfParams.Memory,
		Argon2Threads:   uint32(kdfParams.Threads),
		OriginalSize:    originalSize,
		ChunkCount:      uint32(realChunkCount),
		ECCDataShards:   uint16(eccParams.DataShards),
		ECCParityShards: uint16(eccParams.ParityShards),
		Filename:        filepath.Base(opts.InputPath),
	}
	copy(hdr.Salt[:], salt)
	copy(hdr.OriginalSHA256[:], hashSum[:])

	manifestPayload, err := container.EncryptedHeaderBytes(hdr, cipher)
	if err != nil {
		return fmt.Errorf("pipeline: failed to build manifest: %w", err)
	}

	// ── Stage 9: open video encoder ──────────────────────────────────────
	if err := videoio.CheckFFmpeg(); err != nil {
		return fmt.Errorf("pipeline: %w", err)
	}
	videoEnc, err := videoio.NewEncoder(opts.OutputPath, mode)
	if err != nil {
		return fmt.Errorf("pipeline: failed to start video encoder: %w", err)
	}

	// physicalFrame converts a logical frame buffer to the physical frame that
	// ffmpeg receives. For LSBMode this embeds the logical bytes into LSBs of
	// an animated cover frame; for other modes logical == physical.
	physicalFrame := func(logical []byte, frameIdx uint32) ([]byte, error) {
		if mode != pixelcodec.LSBMode {
			return logical, nil
		}
		cover := covergen.Frame(int(frameIdx))
		return steganography.Embed(logical, cover)
	}

	writeFrame := func(f framing.Frame) error {
		logical, err := framing.BuildMode(f, mode)
		if err != nil {
			return err
		}
		physical, err := physicalFrame(logical, f.Index)
		if err != nil {
			return err
		}
		return videoEnc.WriteFrame(physical)
	}

	// ── Stage 10: write manifest frame 0 ────────────────────────────────
	if err := writeFrame(framing.Frame{
		Index:       0,
		TotalFrames: totalFrames,
		PayloadLen:  uint32(len(manifestPayload)),
		Payload:     manifestPayload,
	}); err != nil {
		return fmt.Errorf("pipeline: write manifest frame 0: %w", err)
	}

	// ── Stage 11: write data frames ──────────────────────────────────────
	frameIdx := uint32(1)
	for off := 0; off < len(encShards); off += spf {
		end := off + spf
		if end > len(encShards) {
			end = len(encShards)
		}
		batch := encShards[off:end]

		payload := make([]byte, len(batch)*encryptedShardSize)
		for i, s := range batch {
			copy(payload[i*encryptedShardSize:], s)
		}

		if err := writeFrame(framing.Frame{
			Index:       frameIdx,
			TotalFrames: totalFrames,
			PayloadLen:  uint32(len(payload)),
			Payload:     payload,
		}); err != nil {
			return fmt.Errorf("pipeline: write data frame %d: %w", frameIdx, err)
		}
		frameIdx++
		opts.progress("writing", int(frameIdx), int(totalFrames))
	}

	// ── Stage 12: write duplicate manifest (last frame) ──────────────────
	if err := writeFrame(framing.Frame{
		Index:       totalFrames - 1,
		TotalFrames: totalFrames,
		PayloadLen:  uint32(len(manifestPayload)),
		Payload:     manifestPayload,
	}); err != nil {
		return fmt.Errorf("pipeline: write final manifest frame: %w", err)
	}

	if err := videoEnc.Close(); err != nil {
		return fmt.Errorf("pipeline: video encoder close: %w", err)
	}
	return nil
}
