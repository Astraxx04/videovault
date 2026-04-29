package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Astraxx04/videovault/internal/pipeline"
	"github.com/Astraxx04/videovault/internal/pixelcodec"
)

var (
	encodeOutFlag        string
	encodeNoCompressFlag bool
)

var encodeCmd = &cobra.Command{
	Use:   "encode <input>",
	Short: "Encrypt a file into a VideoVault MP4",
	Args:  cobra.ExactArgs(1),
	RunE:  runEncode,
}

func init() {
	encodeCmd.Flags().StringVarP(&encodeOutFlag, "out", "o", "", "output MP4 path (default: <input stem>.mp4)")
	encodeCmd.Flags().BoolVar(&encodeNoCompressFlag, "no-compress", false, "disable zstd compression attempt")
}

func runEncode(cmd *cobra.Command, args []string) error {
	inputPath := args[0]

	outputPath := encodeOutFlag
	if outputPath == "" {
		ext := filepath.Ext(inputPath)
		outputPath = strings.TrimSuffix(inputPath, ext) + ".mp4"
	}

	pass, err := ReadPassphraseConfirmed()
	if err != nil {
		return err
	}

	opts := pipeline.EncodeOptions{
		InputPath:    inputPath,
		OutputPath:   outputPath,
		Passphrase:   pass,
		Compress:     !encodeNoCompressFlag,
		Mode:         pixelcodec.LSBMode,
		ProgressFunc: makeProgressFunc(),
		KeyReadyFunc: func(fp string) bool {
			fmt.Fprintf(os.Stderr, "Key fingerprint: %s\n", fp)
			fmt.Fprint(os.Stderr, "Continue? [y/N] ")
			scanner := bufio.NewScanner(os.Stdin)
			if scanner.Scan() {
				return strings.TrimSpace(strings.ToLower(scanner.Text())) == "y"
			}
			return false
		},
	}

	if err := pipeline.Encode(opts); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "videovault: encoded → %s\n", outputPath)
	return nil
}
