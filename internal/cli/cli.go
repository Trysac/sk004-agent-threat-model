// Package cli implements the agent-threat-model command line.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Trysac/sk004-agent-threat-model/internal/threat"
)

const usage = `agent-threat-model: threat model for an AI agent from a small YAML file.

Usage:
  agent-threat-model init <model.yaml>
  agent-threat-model analyze <model.yaml> [--format json|md] [--min-risk low|medium|high|critical]
  agent-threat-model report <model.yaml> [--format json|md] [--min-risk low|medium|high|critical]
  agent-threat-model --version | --help

Exit codes: 0 no threats, 1 threats listed, 2 input or usage error.
`

func fail(stderr io.Writer, msg string) int {
	fmt.Fprintln(stderr, "error: "+msg)
	return 2
}

// Run executes the command line with args (without the program name) and returns the exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "--version":
		fmt.Fprintln(stdout, "agent-threat-model "+threat.Version)
		return 0
	case "--help", "-h":
		fmt.Fprint(stdout, usage)
		return 0
	}
	cmd := args[0]
	if cmd != "init" && cmd != "analyze" && cmd != "report" {
		return fail(stderr, "unknown command "+cmd)
	}
	format, minRisk, file := "md", "medium", ""
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch a {
		case "--format", "--min-risk":
			if i+1 >= len(rest) {
				return fail(stderr, a+" needs a value")
			}
			i++
			if a == "--format" {
				format = rest[i]
			} else {
				minRisk = rest[i]
			}
		case "--help", "-h":
			fmt.Fprint(stdout, usage)
			return 0
		default:
			if len(a) > 0 && a[0] == '-' {
				return fail(stderr, "unknown flag "+a)
			}
			if file != "" {
				return fail(stderr, "only one model file is allowed")
			}
			file = a
		}
	}
	if file == "" {
		return fail(stderr, "a model file is required")
	}
	if format != "json" && format != "md" {
		return fail(stderr, "--format must be json or md")
	}
	if threat.RiskRank(minRisk) == 0 {
		return fail(stderr, "--min-risk must be low, medium, high or critical")
	}
	if cmd == "init" {
		f, err := os.OpenFile(filepath.Clean(file), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fail(stderr, file+" already exists; init never overwrites")
			}
			return fail(stderr, err.Error())
		}
		defer f.Close()
		if _, err := io.WriteString(f, threat.Template); err != nil {
			return fail(stderr, err.Error())
		}
		fmt.Fprintln(stdout, "wrote "+file)
		return 0
	}
	m, err := threat.Load(file)
	if err != nil {
		return fail(stderr, err.Error())
	}
	an := threat.Analyze(m, minRisk)
	switch {
	case cmd == "analyze" && format == "json":
		stdout.Write(an.JSON())
	case cmd == "analyze":
		io.WriteString(stdout, an.Markdown())
	case format == "json":
		stdout.Write(an.Report().JSON())
	default:
		io.WriteString(stdout, an.Report().Markdown())
	}
	if len(an.Threats) > 0 {
		return 1
	}
	return 0
}
