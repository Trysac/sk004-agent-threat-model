# Seven checks to start from

| ID | Check | STRIDE |
|---|---|---|
| SK004-R01 | A tool can write or execute without human approval | E, T |
| SK004-R02 | A network tool can reach high sensitivity data | I |
| SK004-R03 | An untrusted input reaches a tool that writes, executes or uses the network | T, E |
| SK004-R04 | The agent keeps no action log | R |
| SK004-R05 | Two or more tools share one credential | S, E |
| SK004-R06 | No maximum iterations or maximum cost | D |
| SK004-R07 | Persistent memory accepts writes without checking their origin | T |

Ranking: likelihood (3 when untrusted input reaches the tool, otherwise 2) times impact (3 for a critical or high blast radius, 2 for medium, 1 for low). 9 is critical, 6 to 8 high, 3 to 5 medium, below 3 low.

A control that is already in place is not a threat. Write it under assumptions instead.
