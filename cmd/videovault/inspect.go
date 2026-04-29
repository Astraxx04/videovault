package main

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/Astraxx04/videovault/internal/container"
	"github.com/Astraxx04/videovault/internal/framing"
	"github.com/Astraxx04/videovault/internal/pixelcodec"
	"github.com/Astraxx04/videovault/internal/steganography"
	"github.com/Astraxx04/videovault/internal/videoio"
)

var inspectCmd = &cobra.Command{
	Use:   "inspect <video>",
	Short: "Show public metadata without decrypting",
	Args:  cobra.ExactArgs(1),
	RunE:  runInspect,
}

func runInspect(cmd *cobra.Command, args []string) error {
	videoPath := args[0]

	pp, totalFrames, err := readPublicMetadata(videoPath)
	if err != nil {
		return err
	}

	fmt.Printf("Version     : %d\n", pp.Version)
	fmt.Printf("Flags       : 0x%04x", pp.Flags)
	if pp.Flags&container.FlagCompressed != 0 {
		fmt.Print(" [compressed]")
	}
	if pp.Flags&container.FlagRGBMode != 0 {
		fmt.Print(" [direct-RGB mode]")
	}
	if pp.Flags&container.FlagLSBMode != 0 {
		fmt.Print(" [LSB steganography mode]")
	}
	fmt.Println()
	fmt.Printf("Total frames: %d\n", totalFrames)
	fmt.Printf("Salt        : %x\n", pp.Salt)
	fmt.Printf("KDF         : Argon2id  time=%d  memory=%d KiB  threads=%d\n",
		pp.KDFParams.Time, pp.KDFParams.Memory, pp.KDFParams.Threads)
	fmt.Println("(Filename and original size are encrypted — passphrase required)")
	return nil
}

// readPublicMetadata opens videoPath, reads the first frame (probing mode
// automatically), and returns the unencrypted public header and total frame
// count. No passphrase is required.
func readPublicMetadata(videoPath string) (container.PublicPrefix, uint32, error) {
	// Phase 1: try as grayscale/RGBMode (legacy FFV1 files).
	if pp, tf, ok := tryReadGray(videoPath); ok {
		return pp, tf, nil
	}
	// Phase 2: try as LSBMode (RGB24 + LSB extraction).
	if pp, tf, ok := tryReadLSB(videoPath); ok {
		return pp, tf, nil
	}
	return container.PublicPrefix{}, 0, fmt.Errorf("cannot read public metadata: unrecognised video format")
}

func tryReadGray(videoPath string) (container.PublicPrefix, uint32, bool) {
	dec, err := videoio.NewDecoder(videoPath, pixelcodec.GrayscaleMode)
	if err != nil {
		return container.PublicPrefix{}, 0, false
	}
	defer dec.Close() //nolint:errcheck

	pixels, err := dec.ReadFrame()
	if err == io.EOF || err != nil {
		return container.PublicPrefix{}, 0, false
	}
	f, err := framing.Parse(pixels)
	if err != nil {
		return container.PublicPrefix{}, 0, false
	}
	pp, err := container.ReadPublicPrefix(f.Payload)
	if err != nil {
		return container.PublicPrefix{}, 0, false
	}
	return pp, f.TotalFrames, true
}

func tryReadLSB(videoPath string) (container.PublicPrefix, uint32, bool) {
	dec, err := videoio.NewDecoder(videoPath, pixelcodec.LSBMode)
	if err != nil {
		return container.PublicPrefix{}, 0, false
	}
	defer dec.Close() //nolint:errcheck

	pixels, err := dec.ReadFrame()
	if err == io.EOF || err != nil {
		return container.PublicPrefix{}, 0, false
	}
	logical, err := steganography.Extract(pixels, pixelcodec.BytesPerFrameLSB)
	if err != nil {
		return container.PublicPrefix{}, 0, false
	}
	f, err := framing.ParseMode(logical, pixelcodec.LSBMode)
	if err != nil {
		return container.PublicPrefix{}, 0, false
	}
	pp, err := container.ReadPublicPrefix(f.Payload)
	if err != nil {
		return container.PublicPrefix{}, 0, false
	}
	return pp, f.TotalFrames, true
}
