#!/bin/sh
# Local validation: build, unit + e2e tests, lite skill scripts, determinism.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
bin="$tmp/agent-threat-model"

echo "== build and vet"
go build -o "$bin" ./cmd/agent-threat-model
go vet ./...
test -z "$(gofmt -l .)" || { echo "gofmt needed" >&2; exit 1; }

echo "== unit and e2e tests"
go test ./... -count=1

echo "== lite skill scripts"
skill=skill/agent-threat-model/scripts
for f in $skill/*.sh; do sh -n "$f"; done
sh $skill/tool-table.sh testdata/coding-agent.yaml | grep -q "edit-files" || { echo "tool-table: edit-files missing" >&2; exit 1; }
sh $skill/new-model.sh "$tmp/new.yaml" >/dev/null
set +e
"$bin" analyze "$tmp/new.yaml" >/dev/null 2>&1
rc=$?
set -e
[ $rc -le 1 ] || { echo "new-model output is not a valid model" >&2; exit 1; }
if sh $skill/new-model.sh "$tmp/new.yaml" >/dev/null 2>&1; then echo "new-model overwrote a file" >&2; exit 1; fi

echo "== determinism"
for f in testdata/coding-agent.yaml testdata/memory-limits.yaml; do
  "$bin" report "$f" --format json > "$tmp/a.json" || true
  "$bin" report "$f" --format json > "$tmp/b.json" || true
  cmp -s "$tmp/a.json" "$tmp/b.json" || { echo "non-deterministic json for $f" >&2; exit 1; }
  "$bin" report "$f" > "$tmp/a.md" || true
  "$bin" report "$f" > "$tmp/b.md" || true
  cmp -s "$tmp/a.md" "$tmp/b.md" || { echo "non-deterministic markdown for $f" >&2; exit 1; }
done
sh $skill/tool-table.sh testdata/coding-agent.yaml > "$tmp/a.txt"
sh $skill/tool-table.sh testdata/coding-agent.yaml > "$tmp/b.txt"
cmp -s "$tmp/a.txt" "$tmp/b.txt" || { echo "tool-table non-deterministic" >&2; exit 1; }

echo "== exit codes"
set +e
"$bin" analyze testdata/safe-readonly.yaml >/dev/null; [ $? -eq 0 ] || { echo "expected exit 0" >&2; exit 1; }
"$bin" analyze testdata/no-audit.yaml >/dev/null; [ $? -eq 1 ] || { echo "expected exit 1" >&2; exit 1; }
"$bin" analyze testdata/bad-schema.yaml >/dev/null 2>&1; [ $? -eq 2 ] || { echo "expected exit 2" >&2; exit 1; }
set -e
echo "check.sh: OK"
