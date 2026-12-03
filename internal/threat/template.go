package threat

// Template is the starter model written by init.
const Template = `# Agent model for agent-threat-model.
# Fill in your own agent. Lists use the [a, b] form.
agent:
  name: my-agent
  description: What the agent does, in one line.
  audit_log: false            # true when every tool call is recorded
  memory:
    persistent: false         # true when the agent keeps memory between runs
    validated_source: false   # true when memory writes are checked for origin
  limits:
    max_iterations: 20
    max_cost_usd: 5

data:
  - name: source-code
    sensitivity: low          # low, medium or high
  - name: customer-records
    sensitivity: high

inputs:
  - name: user-prompt
    trusted: true
  - name: web-pages
    trusted: false            # content written by third parties

tools:
  - name: read-file
    access: [read]            # read, write, network, execute
    approval: none            # none, policy or human
    data: [source-code]
    inputs: [user-prompt]
    credential: local-fs
  - name: web-fetch
    access: [network]
    approval: policy
    data: [customer-records]
    inputs: [web-pages]
    credential: proxy-token
`
