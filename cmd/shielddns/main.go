package main

import (
	"os"
	"strings"

	"github.com/ruhul-amin-xxl/shielddns/internal/cli"
)

var version = "3.0.0"

func main() {
	if version != "" {
		cli.Version = strings.TrimPrefix(version, "v")
	}
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
