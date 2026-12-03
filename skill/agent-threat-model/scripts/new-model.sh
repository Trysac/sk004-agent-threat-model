#!/bin/sh
# Write a starter agent model. Usage: new-model.sh <file>. Never overwrites.
set -eu
[ $# -eq 1 ] || { echo "usage: new-model.sh <file>" >&2; exit 2; }
[ ! -e "$1" ] || { echo "error: $1 already exists" >&2; exit 2; }
cat > "$1" <<'YAML'
# Agent model. Lists use the [a, b] form.
agent:
  name: my-agent
  description: What the agent does, in one line.
  audit_log: false
  memory:
    persistent: false
    validated_source: false
  limits:
    max_iterations: 20
    max_cost_usd: 5

data:
  - name: source-code
    sensitivity: low
  - name: customer-records
    sensitivity: high

inputs:
  - name: user-prompt
    trusted: true
  - name: web-pages
    trusted: false

tools:
  - name: read-file
    access: [read]
    approval: none
    data: [source-code]
    inputs: [user-prompt]
    credential: local-fs
  - name: web-fetch
    access: [network]
    approval: policy
    data: [customer-records]
    inputs: [web-pages]
    credential: proxy-token
YAML
echo "wrote $1"
