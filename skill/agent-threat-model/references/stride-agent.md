# STRIDE adapted to agents

For each tool and each trust boundary, ask the six questions. The answer is a threat only if the agent can really be put in that situation.

| Letter | Threat | Question for an agent | Example |
|---|---|---|---|
| S | Spoofing | Can someone or something pretend to be a trusted caller, tool or source? | A tool call that reuses another tool's credential. |
| T | Tampering | Can data, memory, instructions or files the agent relies on be changed? | A web page that tells the agent to edit a file. |
| R | Repudiation | Can an action happen with no record of who or what caused it? | A tool call that is not logged. |
| I | Information disclosure | Can sensitive data leave through a tool, a log or a reply? | A network tool that can read customer records. |
| D | Denial of service | Can the agent be made to loop, spend or block? | No limit on iterations or cost. |
| E | Elevation of privilege | Can the agent do more than the person using it is allowed to do? | A shell tool with no approval step. |

## Boundaries to draw

- Untrusted inputs to the agent (web pages, issues, emails, uploaded files).
- The agent to each tool (what the tool may do on its behalf).
- A tool to the outside (network, file system, other systems).
- The agent to its memory between runs.
