# Usage

## Model file

A small YAML subset: maps, block lists, `- key: value` items, `[a, b]` lists, quoted scalars and
comments. Tabs, duplicate keys, unknown keys and undeclared references are errors (exit 2) with a
`file:line:` message.

```
agent:
  name: my-agent              # required
  description: one line
  audit_log: true
  memory:
    persistent: false
    validated_source: false
  limits:
    max_iterations: 20
    max_cost_usd: 5
data:
  - name: customer-records
    sensitivity: high         # low, medium or high
inputs:
  - name: web-pages
    trusted: false
tools:                        # required, not empty
  - name: web-fetch
    access: [network]         # read, write, network, execute
    approval: policy          # none, policy or human
    data: [customer-records]
    inputs: [web-pages]
    credential: proxy-token
```

## Commands

- `init <file>` writes a starter model. It refuses to overwrite and exits 2.
- `analyze <file>` prints the blast radius table and the threats. JSON has `blast_radius`,
  `threats` and `summary`.
- `report <file>` prints the full report: summary, trust boundaries (text diagram), blast radius,
  threats ranked by risk, mitigations with residual control, assumptions. JSON adds
  `boundaries` and `assumptions`.
- `--format json|md` (default md). `--min-risk low|medium|high|critical` (default medium).
- `--version`, `--help`.

Markdown tables are ranked by risk. JSON threats are ordered by line, then rule id.

## Reading the result

Blast radius is a score per tool: access (read 1, write 2, network 2, execute 3), plus the
highest data sensitivity it reaches (0 to 2), plus approval (none 2, policy 1, human 0). Risk is
likelihood (3 for R03, 2 otherwise) times impact (3 for critical or high, 2 medium, 1 low).
The model is only as true as the description; the report lists its assumptions.

## Exit codes

0 no threats listed, 1 threats listed, 2 input or usage error.

## Related repositories

- u025-hitl-approval-gate: a human approval gate, the main mitigation for R01 and R03. This tool tells you where a gate is missing; that one is a way to build it.
