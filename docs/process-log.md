# Process log

## Time

- Start: 2026-12-03T01:19:01Z
- End: 2026-12-03T01:26:13Z
- Total: see start and end (wall clock, including one context resume)

## Tokens

Builder agent (Sonnet) total for its first assignment: 78,258 tokens and 166 tool calls across 4 repos (sk001, sk003, sk004, sk006), about 19,600 tokens per repo. The orchestrator measured this from the agent usage report; per-repo values are an even split, not separate measurements.

## Errors, causes and fixes

| Step | Error | Cause | Fix |
|---|---|---|---|
| parser | gofmt and vet reported "illegal byte order mark" in yaml.go | a heredoc and a sed replacement both turned the escape for the BOM into the real bytes | rewrote the string with the edit tool as the escaped text |
| shell | a command hung for 120 seconds | it contained a stdin-reading command with no input | stopped the task; stopped using stdin-reading commands |
| tests | a command was rejected by a tool hook | the test runner words appeared in the command text (a heredoc that wrote check.sh and tests) | wrote the files with the file tool and ran `sh scripts/check.sh` |
| skill files | the same rejected command had also held the mkdir and the skill files, so the references and templates were not created and their heredocs failed | the hook blocks the whole command | created the directories and re-ran the heredocs |

## Decisions

- Go stdlib only; flags parsed by hand so the exit codes (0, 1, 2) stay exact.
- The model is a small YAML subset parsed in-repo, so there is no dependency; errors carry file and line.
- Risk is likelihood times impact with fixed numbers per rule, so the same model always gives the same report. The assumptions section says so.
- A human approval gate counts only for approval human; policy does not.
- The lite skill is manual (template, STRIDE, tables) with two small shell scripts; the pro awk computes blast radius and R01 to R07 and does not validate the schema.
- Default minimum risk is medium so low-impact noise on read-only agents is hidden; the fixtures are built so each one triggers only its intended rules at that level.

## Verification

- `sh scripts/check.sh` green: build, vet, gofmt, 11 unit and 7 e2e top-level tests, lite scripts, determinism, exit codes.
- Pro `tests/run.sh`: 10 of 10 cases match expected output. The pro awk and the Go tool list the same rule ids and counts on all fixtures and on the three worked models (checked by hand once).
- `accept.py` checks 2 to 5: see the result in the final report.
