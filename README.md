# sk004-agent-threat-model

Threat model for an AI agent from a short YAML description: assets, tools, trust boundaries,
blast radius per tool and STRIDE adapted to agents. It writes a Markdown or JSON report with
ranked threats, mitigations and assumptions. Deterministic, offline, stdlib-only Go.

## Install

```
go install github.com/Trysac/sk004-agent-threat-model/cmd/agent-threat-model@latest
# or from a clone
go build -o agent-threat-model ./cmd/agent-threat-model
```

## Use it in an agent

The skill is the folder `skill/agent-threat-model/`. Copy it to where your agent looks for skills; for Claude Code:

```sh
git clone --depth 1 https://github.com/Trysac/sk004-agent-threat-model.git
mkdir -p ~/.claude/skills
cp -r sk004-agent-threat-model/skill/agent-threat-model ~/.claude/skills/
```

Start a new session and ask for the task ("Threat model my coding agent.") or call it by name: `/agent-threat-model`.

## Usage

```
agent-threat-model init <model.yaml>
agent-threat-model analyze <model.yaml> [--format json|md] [--min-risk medium]
agent-threat-model report <model.yaml> [--format json|md] [--min-risk medium]
```

`init` writes a starter model and never overwrites. `analyze` lists blast radius and threats.
`report` adds the trust-boundary diagram, mitigations with residual control and assumptions.
`--min-risk` is low, medium (default), high or critical.

```
$ agent-threat-model analyze testdata/support-bot.yaml
| ID | Risk | STRIDE | Subject | Location | Evidence |
|---|---|---|---|---|---|
| SK004-R02 | medium (4) | I | send-email | support-bot.yaml:25 | access [network], high-sensitivity data crm-records |
```

## Exit codes

0 no threats at or above the minimum risk, 1 threats listed, 2 input or usage error.

## Rules

R01 write or execute without human approval. R02 network tool with high sensitivity data.
R03 untrusted input reaching a tool with effects. R04 no action log. R05 credentials shared
between tools. R06 no iteration or cost limits. R07 persistent memory without origin checks.
See `docs/rules.md`.

## Skill

`skill/agent-threat-model/` is the free Agensi skill: a model template, STRIDE for agents, a
manual blast radius table and two shell scripts. The paid edition adds a scoring script, three
worked models and a mitigation catalog.

## Check

```
sh scripts/check.sh
```

Docs: `docs/usage.md`, `docs/rules.md`, `docs/process-log.md`. License: see `LICENSE`.
