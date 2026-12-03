# Blast radius table

Score each tool by adding three parts.

| Part | Value |
|---|---|
| Access: read | 1 |
| Access: write | 2 |
| Access: network | 2 |
| Access: execute | 3 |
| Highest data sensitivity the tool can reach (only if it lists data): low 0, medium 1, high 2 | 0 to 2 |
| Approval: none 2, policy 1, human 0 | 0 to 2 |

Add one access value for each access the tool has.

| Total | Level |
|---|---|
| 8 or more | critical |
| 6 to 7 | high |
| 4 to 5 | medium |
| 0 to 3 | low |

Example: a tool with access write and execute, medium data and no approval scores 2 + 3 + 1 + 2 = 8, critical.

The blast radius answers one question: if this tool is misused, how much can go wrong? Mitigate the highest scores first.
