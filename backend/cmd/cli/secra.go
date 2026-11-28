package main

import (
	"fmt"
	"log"

	"github.com/spf13/cobra"

	"github.com/ChangChunCheng/secra/internal/config"
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "secra",
		Short: "SECRA v2 vulnerability intelligence CLI",
	}

	rootCmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print SECRA build version information",
		Run: func(_ *cobra.Command, _ []string) {
			fmt.Printf("secra %s (commit %s, built %s, %s/%s)\n",
				config.Version, config.Commit, config.BuildDate, config.OS, config.Arch)
		},
	})

	if err := rootCmd.Execute(); err != nil {
		log.Fatalf("CLI error: %v", err)
	}
}
