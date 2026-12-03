package e2e

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var bin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "atm")
	if err != nil {
		panic(err)
	}
	bin = filepath.Join(dir, "atm.exe")
	cmd := exec.Command("go", "build", "-o", bin, "../cmd/agent-threat-model")
	if out, err := cmd.CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func run(args ...string) (string, string, int) {
	cmd := exec.Command(bin, args...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	}
	return so.String(), se.String(), code
}

const td = "../testdata/"

func ruleIDs(t *testing.T, file string) map[string]bool {
	t.Helper()
	so, _, _ := run("analyze", td+file, "--format", "json")
	var doc struct {
		Threats []struct {
			ID string `json:"id"`
		} `json:"threats"`
	}
	if err := json.Unmarshal([]byte(so), &doc); err != nil {
		t.Fatalf("%s: bad json: %v", file, err)
	}
	out := map[string]bool{}
	for _, th := range doc.Threats {
		out[th.ID] = true
	}
	return out
}

func TestExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		code int
	}{
		{[]string{"analyze", td + "coding-agent.yaml"}, 1},
		{[]string{"analyze", td + "support-bot.yaml"}, 1},
		{[]string{"analyze", td + "no-audit.yaml"}, 1},
		{[]string{"analyze", td + "shared-creds.yaml"}, 1},
		{[]string{"analyze", td + "safe-readonly.yaml"}, 0},
		{[]string{"report", td + "safe-readonly.yaml"}, 0},
		{[]string{"analyze", td + "bad-schema.yaml"}, 2},
		{[]string{"analyze", td + "nope.yaml"}, 2},
		{[]string{"analyze"}, 2},
		{[]string{"analyze", td + "coding-agent.yaml", "--format", "xml"}, 2},
		{[]string{"analyze", td + "coding-agent.yaml", "--min-risk", "urgent"}, 2},
		{[]string{"analyze", td + "coding-agent.yaml", "--bogus"}, 2},
		{[]string{"frobnicate", "x"}, 2},
		{[]string{"--version"}, 0},
		{[]string{"--help"}, 0},
	}
	for _, c := range cases {
		if _, _, code := run(c.args...); code != c.code {
			t.Errorf("%v: exit %d, want %d", c.args, code, c.code)
		}
	}
}

func TestRulesPerFixture(t *testing.T) {
	want := map[string][]string{
		"coding-agent.yaml":  {"SK004-R01", "SK004-R03"},
		"support-bot.yaml":   {"SK004-R02"},
		"no-audit.yaml":      {"SK004-R04"},
		"shared-creds.yaml":  {"SK004-R05"},
		"memory-limits.yaml": {"SK004-R06", "SK004-R07"},
		"safe-readonly.yaml": {},
	}
	for f, rules := range want {
		got := ruleIDs(t, f)
		if len(got) != len(rules) {
			t.Errorf("%s: got %v, want %v", f, got, rules)
		}
		for _, r := range rules {
			if !got[r] {
				t.Errorf("%s: missing %s", f, r)
			}
		}
	}
}

func TestBadSchemaMessage(t *testing.T) {
	_, se, _ := run("analyze", td+"bad-schema.yaml")
	if !strings.HasPrefix(se, "error: bad-schema.yaml:3:") {
		t.Errorf("stderr: %q", se)
	}
}

func TestReportContent(t *testing.T) {
	so, _, _ := run("report", td+"coding-agent.yaml")
	for _, s := range []string{"## Trust boundaries", "## Blast radius", "## Threats (ranked by risk)", "## Assumptions", "STRIDE", "Mitigation:"} {
		if !strings.Contains(so, s) {
			t.Errorf("report lacks %q", s)
		}
	}
	js, _, _ := run("report", td+"coding-agent.yaml", "--format", "json")
	var doc map[string]any
	if err := json.Unmarshal([]byte(js), &doc); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"threats", "blast_radius", "assumptions", "boundaries", "summary"} {
		if _, ok := doc[k]; !ok {
			t.Errorf("json lacks %s", k)
		}
	}
}

func TestDeterministic(t *testing.T) {
	for _, f := range []string{"coding-agent.yaml", "memory-limits.yaml"} {
		for _, args := range [][]string{{"report", td + f}, {"report", td + f, "--format", "json"}, {"analyze", td + f}} {
			a, _, _ := run(args...)
			b, _, _ := run(args...)
			if a != b {
				t.Errorf("%v not deterministic", args)
			}
		}
	}
}

func TestInitNeverOverwrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "m.yaml")
	if _, _, code := run("init", p); code != 0 {
		t.Fatalf("init exit %d", code)
	}
	if _, se, code := run("init", p); code != 2 || !strings.Contains(se, "already exists") {
		t.Errorf("second init: exit %d, %q", code, se)
	}
	if _, _, code := run("analyze", p); code == 2 {
		t.Error("the init template must be a valid model")
	}
}

func TestVersion(t *testing.T) {
	so, _, _ := run("--version")
	if strings.TrimSpace(so) != "agent-threat-model 1.0.0" {
		t.Errorf("version: %q", so)
	}
}
