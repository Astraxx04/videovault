package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/Astraxx04/videovault/internal/pipeline"
)

var decodeOutFlag string

var decodeCmd = &cobra.Command{
	Use:   "decode <input>",
	Short: "Decrypt a VideoVault MKV back to its original file",
	Args:  cobra.ExactArgs(1),
	RunE:  runDecode,
}

func init() {
	decodeCmd.Flags().StringVarP(&decodeOutFlag, "out", "o", "", "output path (default: filename from header)")
}

func runDecode(cmd *cobra.Command, args []string) error {
	inputPath := args[0]

	pass, err := ReadPassphrase("Enter passphrase: ")
	if err != nil {
		return err
	}

	opts := pipeline.DecodeOptions{
		InputPath:    inputPath,
		OutputPath:   decodeOutFlag,
		Passphrase:   pass,
		ProgressFunc: makeProgressFunc(),
	}

	if err := pipeline.Decode(opts); err != nil {
		return err
	}

	out := decodeOutFlag
	if out == "" {
		out = "(filename from header)"
	}
	fmt.Fprintf(os.Stderr, "videovault: decoded → %s\n", out)
	return nil
}
