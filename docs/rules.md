# Rules

| ID | Trigger | STRIDE | Likelihood | Fixtures |
|---|---|---|---|---|
| SK004-R01 | A tool with write or execute access and approval other than human | E, T | 2 | coding-agent (positive), no-audit (negative) |
| SK004-R02 | A tool with network access that reaches high sensitivity data | I | 2 | support-bot (positive), coding-agent (negative) |
| SK004-R03 | A tool with write, execute or network access fed by an untrusted input | T, E | 3 | coding-agent (positive), support-bot (negative) |
| SK004-R04 | audit_log is not true | R | 2 | no-audit (positive), safe-readonly (negative) |
| SK004-R05 | A credential used by two or more tools; one threat per credential | S, E | 2 | shared-creds (positive), coding-agent (negative) |
| SK004-R06 | max_iterations or max_cost_usd missing | D | 2 | memory-limits (positive), safe-readonly (negative) |
| SK004-R07 | memory.persistent is true and validated_source is not true | T | 2 | memory-limits (positive), safe-readonly (negative) |

Impact follows the blast radius level of the affected tool. R04, R06 and R07 are agent level and
use the highest blast radius level among the tools. R05 uses the highest level among the tools
that share the credential.

Every threat carries a STRIDE category, a mitigation and a residual control. Threats below the
minimum risk are not listed. `bad-schema` shows the schema errors (exit 2).
