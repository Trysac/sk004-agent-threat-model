package threat

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Doc is the full report: the analysis plus boundaries and assumptions.
type Doc struct {
	*Analysis
	Boundaries  []string `json:"boundaries"`
	Assumptions []string `json:"assumptions"`
}

func encode(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
	return buf.Bytes()
}

// JSON renders the analysis (threats and blast radius).
func (a *Analysis) JSON() []byte { return encode(a) }

// Report builds the full document.
func (a *Analysis) Report() *Doc {
	return &Doc{Analysis: a, Boundaries: a.boundaries(), Assumptions: a.assumptions()}
}

// JSON renders the full report.
func (d *Doc) JSON() []byte { return encode(d) }

func (a *Analysis) toolByName() map[string]Tool {
	out := map[string]Tool{}
	for _, t := range a.m.Tools {
		out[t.Name] = t
	}
	return out
}

func list(s []string) string {
	if len(s) == 0 {
		return "-"
	}
	return strings.Join(s, ", ")
}

func (a *Analysis) boundaries() []string {
	m := a.m
	var out []string
	var untrusted, trusted []string
	for _, i := range m.Inputs {
		if i.Trusted {
			trusted = append(trusted, i.Name)
		} else {
			untrusted = append(untrusted, i.Name)
		}
	}
	sort.Strings(untrusted)
	sort.Strings(trusted)
	out = append(out, "[ UNTRUSTED INPUTS ]  "+list(untrusted), "        |", "        v")
	mem := "no persistent memory"
	if m.Persistent {
		mem = "persistent memory (source validated: " + yesno(m.ValidatedSource) + ")"
	}
	out = append(out, "[ AGENT "+m.Name+" ]  audit log: "+yesno(m.AuditLog)+"; "+mem, "        |")
	blast := map[string]Blast{}
	for _, b := range a.BlastRadius {
		blast[b.Tool] = b
	}
	tools := append([]Tool{}, m.Tools...)
	sort.SliceStable(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	for _, t := range tools {
		b := blast[t.Name]
		line := "        +--> " + t.Name + " (" + strings.Join(b.Access, ", ") + ") | approval: " + t.Approval + " | blast: " + b.Level
		if len(b.UntrustedInputs) > 0 {
			line += " | fed by untrusted: " + strings.Join(b.UntrustedInputs, ", ")
		}
		out = append(out, line)
	}
	out = append(out, "        |")
	var data []string
	for _, d := range m.Data {
		data = append(data, d.Name+" ("+d.Sensitivity+")")
	}
	sort.Strings(data)
	out = append(out, "[ DATA ]  "+list(data), "[ TRUSTED INPUTS ]  "+list(trusted))
	return out
}

func yesno(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func (a *Analysis) assumptions() []string {
	m := a.m
	out := []string{
		"The model file describes the real agent; nothing outside it was inspected.",
		"Tools that are not listed are not available to the agent.",
		"Approval \"human\" means a person reads and decides each action; \"policy\" is an automated rule and does not count as a human gate.",
		"The data listed under a tool is the most that tool can reach.",
		"Likelihood is fixed per rule (3 for untrusted input reaching a tool, 2 for the others) and impact follows the blast level of the affected tool; the owners should adjust both.",
	}
	var extra []string
	for _, i := range m.Inputs {
		if !i.Trusted {
			extra = append(extra, "Input "+i.Name+" is untrusted: its content is assumed to be controlled by an attacker.")
		}
	}
	for _, t := range m.Tools {
		if len(t.Data) == 0 {
			extra = append(extra, "Tool "+t.Name+" declares no data: it is assumed to reach none.")
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}

func esc(s string) string { return strings.ReplaceAll(s, "|", "\\|") }

func (a *Analysis) summaryLine() string {
	s := a.Summary
	return fmt.Sprintf("%d threat(s) at or above %s: critical %d, high %d, medium %d, low %d", s.Total, a.MinRisk, s.Critical, s.High, s.Medium, s.Low)
}

func (a *Analysis) ranked() []Threat {
	t := append([]Threat{}, a.Threats...)
	sort.SliceStable(t, func(i, j int) bool {
		if t[i].Risk != t[j].Risk {
			return t[i].Risk > t[j].Risk
		}
		if t[i].ID != t[j].ID {
			return t[i].ID < t[j].ID
		}
		return t[i].Subject < t[j].Subject
	})
	return t
}

func (a *Analysis) blastTable(b *strings.Builder) {
	b.WriteString("| Tool | Can | Approval | Data (max sensitivity) | Score | Level |\n|---|---|---|---|---|---|\n")
	for _, x := range a.BlastRadius {
		fmt.Fprintf(b, "| %s | %s | %s | %s (%s) | %d | %s |\n", esc(x.Tool), esc(list(x.Reach)), x.Approval, esc(list(x.ReachableData)), x.MaxSensitivity, x.Score, x.Level)
	}
}

func (a *Analysis) threatTable(b *strings.Builder) {
	if len(a.Threats) == 0 {
		b.WriteString("No threats at or above the minimum risk.\n")
		return
	}
	b.WriteString("| ID | Risk | STRIDE | Subject | Location | Evidence |\n|---|---|---|---|---|---|\n")
	for _, t := range a.ranked() {
		fmt.Fprintf(b, "| %s | %s (%d) | %s | %s | %s:%d | %s |\n", t.ID, t.Level, t.Risk, strings.Join(t.Stride, ","), esc(t.Subject), a.Model, t.Line, esc(t.Evidence))
	}
}

// Markdown renders the compact analysis.
func (a *Analysis) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Threat analysis: %s\n\n%s\n\n## Blast radius\n\n", a.Agent, a.summaryLine())
	a.blastTable(&b)
	b.WriteString("\n## Threats\n\n")
	a.threatTable(&b)
	return b.String()
}

// Markdown renders the full report.
func (d *Doc) Markdown() string {
	a := d.Analysis
	var b strings.Builder
	fmt.Fprintf(&b, "# Threat model: %s\n\nModel file: %s. Tool: %s %s.\n", a.Agent, a.Model, a.Tool, a.Version)
	if a.m.Description != "" {
		b.WriteString("\n" + a.m.Description + "\n")
	}
	b.WriteString("\n## Summary\n\n" + a.summaryLine() + ".\n\n## Trust boundaries\n\n```\n")
	b.WriteString(strings.Join(d.Boundaries, "\n") + "\n```\n\n## Blast radius\n\n")
	a.blastTable(&b)
	b.WriteString("\n## Threats (ranked by risk)\n\n")
	a.threatTable(&b)
	b.WriteString("\n## Mitigations and residual control\n\n")
	if len(a.Threats) == 0 {
		b.WriteString("None required at this risk level.\n")
	}
	for _, t := range a.ranked() {
		fmt.Fprintf(&b, "### %s %s (%s, risk %d)\n\n- Why: %s\n- Mitigation: %s\n- Residual control: %s\n\n", t.ID, t.Subject, t.Level, t.Risk, t.Message, t.Mitigation, t.Residual)
	}
	b.WriteString("## Assumptions\n\n")
	for _, s := range d.Assumptions {
		b.WriteString("- " + s + "\n")
	}
	return b.String()
}
