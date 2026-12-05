package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const td = "../../testdata/"

func runArgs(args ...string) (string, string, int) {
	var so, se bytes.Buffer
	code := Run(args, &so, &se)
	return so.String(), se.String(), code
}

func TestRunExitCodesAndOutput(t *testing.T) {
	cases := []struct {
		name string
		args []string
		code int
		out  string
		err  string
	}{
		{"no args prints usage", nil, 2, "", "Usage:"},
		{"version", []string{"--version"}, 0, "agent-threat-model ", ""},
		{"help", []string{"--help"}, 0, "Usage:", ""},
		{"help after command", []string{"analyze", "-h"}, 0, "Usage:", ""},
		{"unknown command", []string{"scan"}, 2, "", "unknown command scan"},
		{"flag without value", []string{"analyze", "--format"}, 2, "", "--format needs a value"},
		{"unknown flag", []string{"analyze", "--bogus"}, 2, "", "unknown flag --bogus"},
		{"two files", []string{"analyze", "a.yaml", "b.yaml"}, 2, "", "only one model file"},
		{"missing file", []string{"analyze"}, 2, "", "a model file is required"},
		{"bad format", []string{"analyze", td + "safe-readonly.yaml", "--format", "xml"}, 2, "", "--format must be"},
		{"bad min risk", []string{"analyze", td + "safe-readonly.yaml", "--min-risk", "huge"}, 2, "", "--min-risk must be"},
		{"invalid model", []string{"analyze", td + "bad-schema.yaml"}, 2, "", "error:"},
		{"safe model analyze md", []string{"analyze", td + "safe-readonly.yaml"}, 0, "", ""},
		{"threats analyze json", []string{"analyze", td + "no-audit.yaml", "--format", "json"}, 1, `"threats"`, ""},
		{"threats analyze md", []string{"analyze", td + "coding-agent.yaml", "--min-risk", "low"}, 1, "", ""},
		{"report json", []string{"report", td + "coding-agent.yaml", "--format", "json"}, 1, "{", ""},
		{"report md", []string{"report", td + "coding-agent.yaml"}, 1, "#", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, errOut, code := runArgs(c.args...)
			if code != c.code {
				t.Fatalf("exit %d, want %d; stderr=%q", code, c.code, errOut)
			}
			if !strings.Contains(out, c.out) {
				t.Fatalf("stdout %q does not contain %q", out, c.out)
			}
			if !strings.Contains(errOut, c.err) {
				t.Fatalf("stderr %q does not contain %q", errOut, c.err)
			}
		})
	}
}

func TestInitWritesTemplateAndNeverOverwrites(t *testing.T) {
	file := filepath.Join(t.TempDir(), "model.yaml")
	out, _, code := runArgs("init", file)
	if code != 0 || !strings.Contains(out, "wrote ") {
		t.Fatalf("init: exit %d, stdout %q", code, out)
	}
	if b, err := os.ReadFile(file); err != nil || len(b) == 0 {
		t.Fatalf("template not written: %v", err)
	}
	if _, _, code := runArgs("analyze", file); code > 1 {
		t.Fatalf("template is not a valid model: exit %d", code)
	}
	_, errOut, code := runArgs("init", file)
	if code != 2 || !strings.Contains(errOut, "already exists") {
		t.Fatalf("second init: exit %d, stderr %q", code, errOut)
	}
}

func TestInitReportsUnwritablePath(t *testing.T) {
	file := filepath.Join(t.TempDir(), "missing-dir", "model.yaml")
	if _, errOut, code := runArgs("init", file); code != 2 || errOut == "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
}
