package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/alephnull-sh/paperlock/internal/cli"
)

func main() {
	cmd := cli.NewRootCmd(os.Stdout, os.Stderr)
	if err := cmd.Execute(); err != nil {
		var exitErr *cli.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.Code)
		}
		_, _ = fmt.Fprintf(os.Stderr, "paperlock: error: %v\n", err)
		os.Exit(2)
	}
}
