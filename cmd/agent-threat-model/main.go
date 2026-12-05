// Command agent-threat-model builds a threat model for an AI agent from a small YAML file.
package main

import (
	"os"

	"github.com/Trysac/sk004-agent-threat-model/internal/cli"
)

func main() { os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr)) }
