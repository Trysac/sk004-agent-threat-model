package threat

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const td = "../../testdata/"

func TestLoadAndRenderEveryFixture(t *testing.T) {
	for _, f := range []string{"coding-agent.yaml", "memory-limits.yaml", "no-audit.yaml", "safe-readonly.yaml", "shared-creds.yaml", "support-bot.yaml"} {
		t.Run(f, func(t *testing.T) {
			m, err := Load(td + f)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			an := Analyze(m, "low")
			var v map[string]any
			if err := json.Unmarshal(an.JSON(), &v); err != nil {
				t.Fatalf("analysis json: %v", err)
			}
			if err := json.Unmarshal(an.Report().JSON(), &v); err != nil {
				t.Fatalf("report json: %v", err)
			}
			if md := an.Markdown(); !strings.HasPrefix(md, "# Threat analysis: ") || !strings.Contains(md, "## Blast radius") {
				t.Fatalf("analysis markdown: %q", md)
			}
			md := an.Report().Markdown()
			for _, want := range []string{"# Threat model: ", "## Trust boundaries", "## Threats (ranked by risk)", "## Mitigations and residual control", "## Assumptions"} {
				if !strings.Contains(md, want) {
					t.Fatalf("report markdown misses %q", want)
				}
			}
			if len(an.Threats) == 0 && !strings.Contains(md, "None required at this risk level.") {
				t.Fatalf("report without threats must say so")
			}
		})
	}
}

func TestLoadRejectsMissingAndBinaryFiles(t *testing.T) {
	var ie *InputError
	if _, err := Load(filepath.Join(t.TempDir(), "absent.yaml")); !errors.As(err, &ie) || !strings.Contains(err.Error(), "cannot read") {
		t.Fatalf("missing file: %v", err)
	}
	bin := filepath.Join(t.TempDir(), "bin.yaml")
	if err := os.WriteFile(bin, []byte("agent:\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bin); !errors.As(err, &ie) || !strings.Contains(err.Error(), "not a text file") {
		t.Fatalf("binary file: %v", err)
	}
	if _, err := Load(td + "bad-schema.yaml"); !errors.As(err, &ie) || !strings.Contains(err.Error(), "bad-schema.yaml:") {
		t.Fatalf("bad schema: %v", err)
	}
}

func TestRiskRank(t *testing.T) {
	for l, want := range map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4, "huge": 0, "": 0} {
		if got := RiskRank(l); got != want {
			t.Fatalf("RiskRank(%q) = %d, want %d", l, got, want)
		}
	}
}

func TestYAMLErrorCarriesLine(t *testing.T) {
	if got := (&yamlErr{line: 3, msg: "bad"}).Error(); got != "line 3: bad" {
		t.Fatalf("yamlErr: %q", got)
	}
}

func TestMarkdownEscapesPipes(t *testing.T) {
	if got := esc("a|b"); strings.Contains(got, "a|b") {
		t.Fatalf("esc did not escape the pipe: %q", got)
	}
}
