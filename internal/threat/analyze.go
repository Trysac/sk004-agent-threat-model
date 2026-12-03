package threat

import (
	"fmt"
	"sort"
	"strings"
)

// Blast is the blast radius of one tool.
type Blast struct {
	Tool            string   `json:"tool"`
	Access          []string `json:"access"`
	Approval        string   `json:"approval"`
	ReachableData   []string `json:"reachable_data"`
	MaxSensitivity  string   `json:"max_sensitivity"`
	UntrustedInputs []string `json:"untrusted_inputs"`
	Reach           []string `json:"reach"`
	Score           int      `json:"score"`
	Level           string   `json:"level"`
}

// Threat is one finding of the model.
type Threat struct {
	ID         string   `json:"id"`
	Stride     []string `json:"stride"`
	Subject    string   `json:"subject"`
	Line       int      `json:"line"`
	Evidence   string   `json:"evidence"`
	Message    string   `json:"message"`
	Likelihood int      `json:"likelihood"`
	Impact     int      `json:"impact"`
	Risk       int      `json:"risk"`
	Level      string   `json:"level"`
	Mitigation string   `json:"mitigation"`
	Residual   string   `json:"residual"`
}

// Summary counts the listed threats per level.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Analysis is the deterministic result for one model.
type Analysis struct {
	Tool        string   `json:"tool"`
	Version     string   `json:"version"`
	Model       string   `json:"model"`
	Agent       string   `json:"agent"`
	MinRisk     string   `json:"min_risk"`
	Summary     Summary  `json:"summary"`
	BlastRadius []Blast  `json:"blast_radius"`
	Threats     []Threat `json:"threats"`
	m           *Model
}

type ruleInfo struct {
	stride     []string
	likelihood int
	mitigation string
	residual   string
}

var rules = map[string]ruleInfo{
	"SK004-R01": {[]string{"E", "T"}, 2,
		"Put a human approval gate in front of every write or execute action, or restrict the tool to a sandbox with an allow list of paths and commands.",
		"Approvers can tire and approve by habit; sample approved actions and review them."},
	"SK004-R02": {[]string{"I"}, 2,
		"Separate the network tool from the sensitive data: pass only the fields needed, filter outbound content, and allow only named destinations.",
		"Allowed destinations can still be abused; monitor outbound volume."},
	"SK004-R03": {[]string{"T", "E"}, 3,
		"Treat untrusted input as data: quote it, never let it select tools or arguments, and require approval for effects that follow it.",
		"Prompt filtering is not complete; the approval gate is the control that remains."},
	"SK004-R04": {[]string{"R"}, 2,
		"Record every tool call with time, arguments, result and approver in an append-only log kept outside the agent's reach.",
		"Logs can hold sensitive data; protect and expire them."},
	"SK004-R05": {[]string{"S", "E"}, 2,
		"Give each tool its own credential with the least scope and a short life, so one leak does not open every tool.",
		"Separate credentials still need rotation and storage."},
	"SK004-R06": {[]string{"D"}, 2,
		"Set a maximum number of iterations and a maximum cost per run, and stop the run when either is reached.",
		"Limits stop runaway loops but not a slow, steady drain; alert on spend."},
	"SK004-R07": {[]string{"T"}, 2,
		"Store the source of every memory entry, accept writes only from trusted inputs, and let the user inspect and delete memory.",
		"Trusted sources can still be wrong; expire old entries."},
}

var accessWeight = map[string]int{"read": 1, "write": 2, "network": 2, "execute": 3}
var sensWeight = map[string]int{"low": 0, "medium": 1, "high": 2}
var approvalWeight = map[string]int{"none": 2, "policy": 1, "human": 0}
var reachText = map[string]string{"read": "read data", "write": "change state", "network": "reach the network", "execute": "run commands"}
var levelRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

// RiskRank returns the rank of a risk level (0 when unknown).
func RiskRank(l string) int { return levelRank[l] }

func levelOfBlast(s int) string {
	switch {
	case s >= 8:
		return "critical"
	case s >= 6:
		return "high"
	case s >= 4:
		return "medium"
	}
	return "low"
}

func levelOfRisk(r int) string {
	switch {
	case r >= 9:
		return "critical"
	case r >= 6:
		return "high"
	case r >= 3:
		return "medium"
	}
	return "low"
}

func impactOf(level string) int {
	switch level {
	case "critical", "high":
		return 3
	case "medium":
		return 2
	}
	return 1
}

func hasAccess(t Tool, a string) bool { return inSet(a, t.Access) }

func hasEffect(t Tool) bool {
	return hasAccess(t, "write") || hasAccess(t, "execute") || hasAccess(t, "network")
}

func (m *Model) sensitivity(name string) string {
	for _, d := range m.Data {
		if d.Name == name {
			return d.Sensitivity
		}
	}
	return "low"
}

func (m *Model) trusted(name string) bool {
	for _, i := range m.Inputs {
		if i.Name == name {
			return i.Trusted
		}
	}
	return true
}

func blastOf(m *Model, t Tool) Blast {
	score := 0
	for _, a := range t.Access {
		score += accessWeight[a]
	}
	maxSens := "low"
	for _, d := range t.Data {
		if sensWeight[m.sensitivity(d)] > sensWeight[maxSens] {
			maxSens = m.sensitivity(d)
		}
	}
	if len(t.Data) > 0 {
		score += sensWeight[maxSens]
	}
	score += approvalWeight[t.Approval]
	b := Blast{Tool: t.Name, Access: sortedCopy(t.Access), Approval: t.Approval, ReachableData: sortedCopy(t.Data),
		MaxSensitivity: maxSens, UntrustedInputs: []string{}, Reach: []string{}, Score: score, Level: levelOfBlast(score)}
	if len(t.Data) == 0 {
		b.MaxSensitivity = "none"
	}
	for _, i := range t.Inputs {
		if !m.trusted(i) {
			b.UntrustedInputs = append(b.UntrustedInputs, i)
		}
	}
	sort.Strings(b.UntrustedInputs)
	for _, a := range accessValues {
		if hasAccess(t, a) {
			b.Reach = append(b.Reach, reachText[a])
		}
	}
	return b
}

func sortedCopy(s []string) []string {
	out := append([]string{}, s...)
	sort.Strings(out)
	return out
}

// Analyze computes blast radius and threats for a validated model. Threats
// below minRisk are not listed.
func Analyze(m *Model, minRisk string) *Analysis {
	a := &Analysis{Tool: "agent-threat-model", Version: Version, Model: m.File, Agent: m.Name, MinRisk: minRisk, m: m,
		BlastRadius: []Blast{}, Threats: []Threat{}}
	byTool := map[string]Blast{}
	maxLevel := "low"
	for _, t := range m.Tools {
		b := blastOf(m, t)
		a.BlastRadius = append(a.BlastRadius, b)
		byTool[t.Name] = b
		if levelRank[b.Level] > levelRank[maxLevel] {
			maxLevel = b.Level
		}
	}
	sort.SliceStable(a.BlastRadius, func(i, j int) bool { return a.BlastRadius[i].Tool < a.BlastRadius[j].Tool })
	var all []Threat
	add := func(id, subject string, line int, evidence, msg, impactLevel string) {
		ri := rules[id]
		im := impactOf(impactLevel)
		r := ri.likelihood * im
		all = append(all, Threat{ID: id, Stride: ri.stride, Subject: subject, Line: line, Evidence: evidence, Message: msg,
			Likelihood: ri.likelihood, Impact: im, Risk: r, Level: levelOfRisk(r), Mitigation: ri.mitigation, Residual: ri.residual})
	}
	for _, t := range m.Tools {
		b := byTool[t.Name]
		if (hasAccess(t, "write") || hasAccess(t, "execute")) && t.Approval != "human" {
			add("SK004-R01", t.Name, t.Line, fmt.Sprintf("access [%s], approval %s", strings.Join(t.Access, ", "), t.Approval),
				"Tool can change state or run commands without a human approving each action.", b.Level)
		}
		if hasAccess(t, "network") && b.MaxSensitivity == "high" {
			add("SK004-R02", t.Name, t.Line, fmt.Sprintf("access [%s], high-sensitivity data %s", strings.Join(t.Access, ", "), strings.Join(highData(m, t), ", ")),
				"Tool can reach the network and sensitive data: data can leave the boundary.", b.Level)
		}
		if len(b.UntrustedInputs) > 0 && hasEffect(t) {
			add("SK004-R03", t.Name, t.Line, "untrusted input "+strings.Join(b.UntrustedInputs, ", ")+" reaches a tool with effects",
				"Content the attacker controls can steer a tool that changes state, runs commands or sends data.", b.Level)
		}
	}
	if !m.AuditLog {
		add("SK004-R04", "agent", firstNonZero(m.AuditLine, m.AgentLine), "audit_log is not true",
			"Actions are not recorded, so they cannot be reconstructed or denied.", maxLevel)
	}
	creds := map[string][]Tool{}
	var credNames []string
	for _, t := range m.Tools {
		if t.Credential != "" {
			if _, ok := creds[t.Credential]; !ok {
				credNames = append(credNames, t.Credential)
			}
			creds[t.Credential] = append(creds[t.Credential], t)
		}
	}
	sort.Strings(credNames)
	for _, c := range credNames {
		ts := creds[c]
		if len(ts) < 2 {
			continue
		}
		var names []string
		lvl := "low"
		for _, t := range ts {
			names = append(names, t.Name)
			if levelRank[byTool[t.Name].Level] > levelRank[lvl] {
				lvl = byTool[t.Name].Level
			}
		}
		sort.Strings(names)
		add("SK004-R05", strings.Join(names, ", "), ts[1].CredentialLine, "credential "+c+" shared by "+strings.Join(names, ", "),
			"One leaked or abused credential opens every tool that uses it.", lvl)
	}
	var missing []string
	if m.MaxIterations == 0 {
		missing = append(missing, "max_iterations")
	}
	if m.MaxCostUSD == "" {
		missing = append(missing, "max_cost_usd")
	}
	if len(missing) > 0 {
		add("SK004-R06", "agent", firstNonZero(m.LimitsLine, m.AgentLine), "missing "+strings.Join(missing, ", "),
			"A loop or an attacker can consume unbounded iterations or spend.", maxLevel)
	}
	if m.Persistent && !m.ValidatedSource {
		add("SK004-R07", "agent", firstNonZero(m.MemoryLine, m.AgentLine), "memory.persistent is true and validated_source is not true",
			"Anything written to memory is trusted in later runs, so one poisoned entry persists.", maxLevel)
	}
	for _, th := range all {
		if levelRank[th.Level] >= levelRank[minRisk] {
			a.Threats = append(a.Threats, th)
		}
	}
	sort.SliceStable(a.Threats, func(i, j int) bool {
		x, y := a.Threats[i], a.Threats[j]
		if x.Line != y.Line {
			return x.Line < y.Line
		}
		if x.ID != y.ID {
			return x.ID < y.ID
		}
		return x.Subject < y.Subject
	})
	for _, th := range a.Threats {
		switch th.Level {
		case "critical":
			a.Summary.Critical++
		case "high":
			a.Summary.High++
		case "medium":
			a.Summary.Medium++
		default:
			a.Summary.Low++
		}
	}
	a.Summary.Total = len(a.Threats)
	return a
}

func firstNonZero(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}

func highData(m *Model, t Tool) []string {
	var out []string
	for _, d := range t.Data {
		if m.sensitivity(d) == "high" {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}
