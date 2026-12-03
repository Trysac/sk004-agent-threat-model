---
name: agent-threat-model
description: "Build a threat model for an AI agent: assets, tools, trust boundaries, permissions, blast radius, STRIDE adapted to agents. Produces a Markdown report with ranked threats and mitigations. Use when designing a new agent, granting it tools, or preparing a security review."
---

# Agent threat model (lite)

Build a threat model for an AI agent from a short description of what it can touch. The lite edition gives you a model template, a STRIDE reading adapted to agents and a manual scoring table. It produces a Markdown report with ranked threats and mitigations.

## When to use

- "Threat model my coding agent."
- "What is the blast radius of this agent's tools?"
- "Which tool should require human approval first?"
- "Write the security section for our agent design doc."

It works from what you tell it. It never runs the agent and never touches your systems.

## Flow

1. Create the model file: `sh scripts/new-model.sh agent-model.yaml`, then edit it. List the data the agent can reach with a sensitivity (low, medium, high), the inputs with trusted true or false, and every tool with its access, approval, data, inputs and credential.
2. List the tools in a table: `sh scripts/tool-table.sh agent-model.yaml`.
3. Score each tool with the blast radius table in `references/blast-radius.md`.
4. Walk each tool through `references/stride-agent.md` and write down the threats that apply. Use the seven checks in `references/checks.md` as a starting list.
5. Rank by likelihood times impact (each 1 to 3) and write the report from `templates/report.md`.
6. For every threat write one mitigation and the residual control that remains after it.

## Output

A Markdown report with: summary, trust boundaries, a blast radius table, ranked threats with a STRIDE letter each, mitigations with residual control, and a list of assumptions.

## Rules of the road

- State assumptions. A threat model is only as good as the description it starts from.
- Treat anything a third party can write (web pages, issues, emails, files from others) as untrusted input.
- Never paste real secrets into the model. Names of credentials are enough.
- A human approval gate counts only when a person reads each action. An automated policy is not a human gate.

## Limits

The lite edition is manual: scoring and ranking are done by you with the tables. The pro edition computes blast radius and the seven checks with a script, adds three worked models, a mitigation catalog and an executive report template.
