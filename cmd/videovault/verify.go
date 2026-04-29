package main

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/Astraxx04/videovault/internal/framing"
	"github.com/Astraxx04/videovault/internal/pixelcodec"
	"github.com/Astraxx04/videovault/internal/steganography"
	"github.com/Astraxx04/videovault/internal/videoio"
)

var verifyCmd = &cobra.Command{
	Use:   "verify <video>",
	Short: "Check frame sync and header integrity without decrypting",
	Args:  cobra.ExactArgs(1),
	RunE:  runVerify,
}

func runVerify(cmd *cobra.Command, args []string) error {
	videoPath := args[0]

	mode := verifyProbeMode(videoPath)

	dec, err := videoio.NewDecoder(videoPath, mode)
	if err != nil {
		return fmt.Errorf("cannot open video: %w", err)
	}
	defer dec.Close() //nolint:errcheck

	frameNum := 0
	errCount := 0

	for {
		physical, err := dec.ReadFrame()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("error reading frame %d: %w", frameNum, err)
		}

		// Convert physical frame to logical bytes for framing checks.
		logical := physical
		if mode == pixelcodec.LSBMode {
			logical, err = steganography.Extract(physical, pixelcodec.BytesPerFrameLSB)
			if err != nil {
				fmt.Printf("frame %5d: LSB_EXTRACT_FAIL\n", frameNum)
				errCount++
				frameNum++
				continue
			}
		}

		syncOK := framing.MatchesSync(logical)
		_, parseErr := framing.ParseMode(logical, mode)

		switch {
		case !syncOK:
			fmt.Printf("frame %5d: SYNC_FAIL\n", frameNum)
			errCount++
		case parseErr != nil:
			fmt.Printf("frame %5d: HEADER_FAIL (%v)\n", frameNum, parseErr)
			errCount++
		default:
			fmt.Printf("frame %5d: OK\n", frameNum)
		}
		frameNum++
	}

	fmt.Printf("\n%d frame(s) checked, %d error(s)\n", frameNum, errCount)
	if errCount > 0 {
		return fmt.Errorf("%d frame(s) failed validation", errCount)
	}
	return nil
}

// verifyProbeMode reads the first frame and returns the detected pixel mode.
// Falls back to GrayscaleMode on any error.
func verifyProbeMode(videoPath string) pixelcodec.PixelMode {
	// Try grayscale first (legacy FFV1 files).
	dec, err := videoio.NewDecoder(videoPath, pixelcodec.GrayscaleMode)
	if err == nil {
		px, err := dec.ReadFrame()
		dec.Close() //nolint:errcheck
		if err == nil {
			if f, err := framing.Parse(px); err == nil {
				if f.TotalFrames > 0 {
					return pixelcodec.GrayscaleMode
				}
			}
		}
	}

	// Try LSBMode.
	dec2, err := videoio.NewDecoder(videoPath, pixelcodec.LSBMode)
	if err == nil {
		px, err := dec2.ReadFrame()
		dec2.Close() //nolint:errcheck
		if err == nil {
			if logical, err := steganography.Extract(px, pixelcodec.BytesPerFrameLSB); err == nil {
				if _, err := framing.ParseMode(logical, pixelcodec.LSBMode); err == nil {
					return pixelcodec.LSBMode
				}
			}
		}
	}

	return pixelcodec.GrayscaleMode
}
