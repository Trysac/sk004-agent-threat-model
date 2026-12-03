package threat

import (
	"strings"
	"testing"
)

const base = `agent:
  name: t
  audit_log: true
  limits:
    max_iterations: 5
    max_cost_usd: 1
data:
  - name: d
    sensitivity: high
inputs:
  - name: u
    trusted: false
  - name: p
    trusted: true
tools:
`

func ids(t *testing.T, src string) []string {
	t.Helper()
	m, err := Parse("m.yaml", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var out []string
	for _, th := range Analyze(m, "low").Threats {
		out = append(out, th.ID)
	}
	return out
}

func has(l []string, id string) bool {
	for _, x := range l {
		if x == id {
			return true
		}
	}
	return false
}

func tool(access, approval, inputs, cred string) string {
	return "  - name: x\n    access: [" + access + "]\n    approval: " + approval + "\n    data: [d]\n    inputs: [" + inputs + "]\n    credential: " + cred + "\n"
}

func TestR01(t *testing.T) {
	if !has(ids(t, base+tool("write", "none", "p", "c")), "SK004-R01") {
		t.Error("write without human approval must trigger R01")
	}
	if !has(ids(t, base+tool("execute", "policy", "p", "c")), "SK004-R01") {
		t.Error("execute with policy approval must trigger R01")
	}
	if has(ids(t, base+tool("write", "human", "p", "c")), "SK004-R01") {
		t.Error("human approval must not trigger R01")
	}
	if has(ids(t, base+tool("read", "none", "p", "c")), "SK004-R01") {
		t.Error("read must not trigger R01")
	}
}

func TestR02(t *testing.T) {
	if !has(ids(t, base+tool("network", "human", "p", "c")), "SK004-R02") {
		t.Error("network plus high data must trigger R02")
	}
	low := strings.Replace(base+tool("network", "human", "p", "c"), "sensitivity: high", "sensitivity: low", 1)
	if has(ids(t, low), "SK004-R02") {
		t.Error("low sensitivity must not trigger R02")
	}
}

func TestR03(t *testing.T) {
	if !has(ids(t, base+tool("write", "human", "u", "c")), "SK004-R03") {
		t.Error("untrusted input into a write tool must trigger R03")
	}
	if has(ids(t, base+tool("read", "none", "u", "c")), "SK004-R03") {
		t.Error("untrusted input into a read tool must not trigger R03")
	}
	if has(ids(t, base+tool("write", "human", "p", "c")), "SK004-R03") {
		t.Error("trusted input must not trigger R03")
	}
}

func TestR04(t *testing.T) {
	src := strings.Replace(base+tool("read", "none", "p", "c"), "  audit_log: true\n", "", 1)
	if !has(ids(t, src), "SK004-R04") {
		t.Error("missing audit log must trigger R04")
	}
	if has(ids(t, base+tool("read", "none", "p", "c")), "SK004-R04") {
		t.Error("audit log present must not trigger R04")
	}
}

func TestR05(t *testing.T) {
	two := base + tool("read", "none", "p", "same") + strings.Replace(tool("read", "none", "p", "same"), "name: x", "name: y", 1)
	if !has(ids(t, two), "SK004-R05") {
		t.Error("shared credential must trigger R05")
	}
	diff := base + tool("read", "none", "p", "a") + strings.Replace(tool("read", "none", "p", "b"), "name: x", "name: y", 1)
	if has(ids(t, diff), "SK004-R05") {
		t.Error("distinct credentials must not trigger R05")
	}
}

func TestR06(t *testing.T) {
	src := strings.Replace(base+tool("read", "none", "p", "c"), "  limits:\n    max_iterations: 5\n    max_cost_usd: 1\n", "", 1)
	if !has(ids(t, src), "SK004-R06") {
		t.Error("missing limits must trigger R06")
	}
	if has(ids(t, base+tool("read", "none", "p", "c")), "SK004-R06") {
		t.Error("limits present must not trigger R06")
	}
}

func TestR07(t *testing.T) {
	mem := strings.Replace(base, "  limits:", "  memory:\n    persistent: true\n    validated_source: false\n  limits:", 1) + tool("read", "none", "p", "c")
	if !has(ids(t, mem), "SK004-R07") {
		t.Error("unvalidated persistent memory must trigger R07")
	}
	ok := strings.Replace(mem, "validated_source: false", "validated_source: true", 1)
	if has(ids(t, ok), "SK004-R07") {
		t.Error("validated memory must not trigger R07")
	}
}

func TestBlastRadius(t *testing.T) {
	m, _ := Parse("m.yaml", base+tool("execute", "none", "p", "c"))
	b := Analyze(m, "low").BlastRadius[0]
	// execute 3 + high data 2 + no approval 2 = 7
	if b.Score != 7 || b.Level != "high" {
		t.Errorf("blast %d %s, want 7 high", b.Score, b.Level)
	}
}

func TestSchemaErrors(t *testing.T) {
	cases := map[string]string{
		"empty":     "",
		"no tools":  "agent:\n  name: a\n",
		"tab":       "agent:\n\tname: a\n",
		"duplicate": "agent:\n  name: a\n  name: b\n",
		"unknown":   "agent:\n  name: a\nfoo: 1\n",
		"bad ref":   base + "  - name: x\n    access: [read]\n    approval: none\n    data: [nope]\n",
	}
	for name, src := range cases {
		_, err := Parse("m.yaml", src)
		if _, ok := err.(*InputError); !ok {
			t.Errorf("%s: want InputError, got %v", name, err)
		}
	}
}

func TestDeterministicAndMinRisk(t *testing.T) {
	m, _ := Parse("m.yaml", base+tool("write", "none", "u", "c"))
	a, b := string(Analyze(m, "low").Report().JSON()), string(Analyze(m, "low").Report().JSON())
	if a != b {
		t.Error("report is not deterministic")
	}
	if len(Analyze(m, "critical").Threats) > len(Analyze(m, "low").Threats) {
		t.Error("min risk must only filter")
	}
}

func TestEveryThreatHasStrideAndMitigation(t *testing.T) {
	m, _ := Parse("m.yaml", base+tool("execute", "none", "u", "c"))
	for _, th := range Analyze(m, "low").Threats {
		if len(th.Stride) == 0 || th.Mitigation == "" || th.Residual == "" {
			t.Errorf("%s lacks stride or mitigation", th.ID)
		}
	}
}
