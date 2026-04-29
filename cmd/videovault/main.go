// Command videovault encrypts files into lossless video and decrypts them back.
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"
)

// version is set at build time via: -ldflags "-X main.version=vX.Y.Z"
// Falls back to "dev" for local builds not using make.
var version = "dev"

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "videovault: %v\n", err)
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:           "videovault",
	Short:         "Encrypt files into video — lossless, authenticated, ECC-protected",
	SilenceErrors: true,
	SilenceUsage:  true,
}

func init() {
	rootCmd.AddCommand(encodeCmd, decodeCmd, inspectCmd, verifyCmd, versionCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("videovault %s\n", version)
	},
}

// makeProgressFunc returns a ProgressFunc that writes throttled stage updates
// to stderr (at most 10 lines/second).
func makeProgressFunc() func(stage string, done, total int) {
	var lastPrint time.Time
	return func(stage string, done, total int) {
		if time.Since(lastPrint) < 100*time.Millisecond {
			return
		}
		lastPrint = time.Now()
		if total > 0 {
			fmt.Fprintf(os.Stderr, "[%s] %d/%d\n", stage, done, total)
		} else {
			fmt.Fprintf(os.Stderr, "[%s] %d\n", stage, done)
		}
	}
}
