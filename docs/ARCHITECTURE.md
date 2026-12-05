# Architecture

## Overview

`agent-threat-model` (`sk004`) is a zero-dependency Go command-line tool. Threat model for an AI agent from a short YAML description: assets, tools, trust boundaries, blast radius per tool and STRIDE adapted to agents. It writes a Markdown or JSON report with ranked threats, mitigations and assumptions. Deterministic, offline, stdlib-only Go.

## Components

| Path | Role |
|---|---|
| `cmd/agent-threat-model/` | Thin `main` package for the `agent-threat-model` binary: passes `os.Args` to the CLI and exits with its code. |
| `internal/cli/` | Package cli implements the agent-threat-model command line. |
| `internal/threat/` | Package threat builds a deterministic threat model for an AI agent from a |
| `e2e/` | End-to-end tests that drive the CLI over `testdata/` fixtures. |
| `testdata/` | Fixtures for unit and end-to-end tests. |
| `skill/` | Agent skill (`SKILL.md` and helper scripts) that wraps the CLI. |

Rules are identified as `SK004-Rnn`; [rules.md](rules.md) lists them and [usage.md](usage.md) shows
the commands, flags and exit codes.
