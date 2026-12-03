// Package threat builds a deterministic threat model for an AI agent from a
// small YAML description: assets, tools, trust boundaries, blast radius and
// STRIDE categories adapted to agents.
package threat

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Version of the tool.
const Version = "1.0.0"

// InputError marks problems with the user input (exit code 2).
type InputError struct{ Msg string }

func (e *InputError) Error() string { return e.Msg }

// Data is an asset the agent can reach.
type Data struct {
	Name        string
	Sensitivity string
	Line        int
}

// Input is a source of content that reaches the agent.
type Input struct {
	Name    string
	Trusted bool
	Line    int
}

// Tool is a capability granted to the agent.
type Tool struct {
	Name           string
	Access         []string
	Approval       string
	Data           []string
	Inputs         []string
	Credential     string
	Line           int
	CredentialLine int
}

// Model is the validated agent description.
type Model struct {
	File            string
	Name            string
	Description     string
	AgentLine       int
	AuditLog        bool
	AuditLine       int
	Persistent      bool
	ValidatedSource bool
	MemoryLine      int
	MaxIterations   int
	MaxCostUSD      string
	LimitsLine      int
	Data            []Data
	Inputs          []Input
	Tools           []Tool
}

var (
	accessValues      = []string{"read", "write", "network", "execute"}
	approvalValues    = []string{"none", "policy", "human"}
	sensitivityValues = []string{"low", "medium", "high"}
)

type verr struct {
	line int
	msg  string
}

type builder struct{ errs []verr }

func (b *builder) add(line int, msg string) { b.errs = append(b.errs, verr{line, msg}) }

func inSet(v string, set []string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

func (b *builder) onlyKeys(n *node, where string, allowed ...string) {
	for _, k := range n.keys {
		if !inSet(k, allowed) {
			b.add(n.vals[k].line, "unknown key "+quote(k)+" in "+where)
		}
	}
}

func (b *builder) str(n *node, key, where string, required bool) (string, int) {
	v, ok := n.vals[key]
	if !ok || (v.kind == "scalar" && v.text == "") {
		if required {
			b.add(n.line, where+": missing required key "+quote(key))
		}
		if ok {
			return "", v.line
		}
		return "", n.line
	}
	if v.kind != "scalar" {
		b.add(v.line, where+": "+quote(key)+" must be a single value")
		return "", v.line
	}
	return v.text, v.line
}

func (b *builder) boolean(n *node, key, where string, required bool) (val bool, set bool, line int) {
	v, ok := n.vals[key]
	if !ok {
		if required {
			b.add(n.line, where+": missing required key "+quote(key))
		}
		return false, false, n.line
	}
	if v.kind != "scalar" || (v.text != "true" && v.text != "false") {
		b.add(v.line, where+": "+quote(key)+" must be true or false")
		return false, true, v.line
	}
	return v.text == "true", true, v.line
}

func (b *builder) strList(n *node, key, where string, required bool, allowed []string) []string {
	v, ok := n.vals[key]
	if !ok {
		if required {
			b.add(n.line, where+": missing required key "+quote(key))
		}
		return nil
	}
	if v.kind != "list" || (required && len(v.items) == 0) {
		b.add(v.line, where+": "+quote(key)+" must be a non-empty list")
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, it := range v.items {
		if it.kind != "scalar" || it.text == "" {
			b.add(it.line, where+": "+quote(key)+" holds only plain names")
			continue
		}
		if allowed != nil && !inSet(it.text, allowed) {
			b.add(it.line, where+": unknown "+quote(key)+" value "+quote(it.text)+" (allowed: "+strings.Join(allowed, ", ")+")")
			continue
		}
		if !seen[it.text] {
			seen[it.text] = true
			out = append(out, it.text)
		}
	}
	return out
}

func (b *builder) listOfMaps(root *node, key string, required bool) []*node {
	v, ok := root.vals[key]
	if !ok {
		if required {
			b.add(root.line, "missing required section "+quote(key))
		}
		return nil
	}
	if v.kind != "list" || (required && len(v.items) == 0) {
		b.add(v.line, "section "+quote(key)+" must be a non-empty list")
		return nil
	}
	var out []*node
	for _, it := range v.items {
		if it.kind != "map" {
			b.add(it.line, "each entry of "+quote(key)+" must be a map with a name")
			continue
		}
		out = append(out, it)
	}
	return out
}

// Parse validates the YAML text of a model.
func Parse(file, src string) (*Model, error) {
	root, err := parseYAML(src)
	if err != nil {
		ye := err.(*yamlErr)
		return nil, &InputError{Msg: file + ":" + strconv.Itoa(ye.line) + ": " + ye.msg}
	}
	b := &builder{}
	m := &Model{File: file}
	if root.kind != "map" {
		b.add(root.line, "the model must be a map with agent, data, inputs and tools")
		return nil, b.fail(file)
	}
	b.onlyKeys(root, "the model", "agent", "data", "inputs", "tools")
	if a, ok := root.vals["agent"]; !ok || a.kind != "map" {
		b.add(root.line, "missing required section \"agent\"")
	} else {
		m.AgentLine = a.line
		b.onlyKeys(a, "agent", "name", "description", "audit_log", "memory", "limits")
		m.Name, _ = b.str(a, "name", "agent", true)
		m.Description, _ = b.str(a, "description", "agent", false)
		m.AuditLog, _, m.AuditLine = b.boolean(a, "audit_log", "agent", false)
		if mem, ok := a.vals["memory"]; ok {
			if mem.kind != "map" {
				b.add(mem.line, "agent: \"memory\" must be a map")
			} else {
				m.MemoryLine = mem.line
				b.onlyKeys(mem, "memory", "persistent", "validated_source")
				m.Persistent, _, _ = b.boolean(mem, "persistent", "memory", false)
				m.ValidatedSource, _, _ = b.boolean(mem, "validated_source", "memory", false)
			}
		}
		if lim, ok := a.vals["limits"]; ok {
			if lim.kind != "map" {
				b.add(lim.line, "agent: \"limits\" must be a map")
			} else {
				m.LimitsLine = lim.line
				b.onlyKeys(lim, "limits", "max_iterations", "max_cost_usd")
				if s, ln := b.str(lim, "max_iterations", "limits", false); s != "" {
					if n, err := strconv.Atoi(s); err != nil || n <= 0 {
						b.add(ln, "limits: \"max_iterations\" must be a positive whole number")
					} else {
						m.MaxIterations = n
					}
				}
				if s, ln := b.str(lim, "max_cost_usd", "limits", false); s != "" {
					if f, err := strconv.ParseFloat(s, 64); err != nil || f <= 0 {
						b.add(ln, "limits: \"max_cost_usd\" must be a positive number")
					} else {
						m.MaxCostUSD = s
					}
				}
			}
		}
	}
	names := map[string]bool{}
	for _, d := range b.listOfMaps(root, "data", false) {
		b.onlyKeys(d, "data entry", "name", "sensitivity")
		n, _ := b.str(d, "name", "data entry", true)
		s, ln := b.str(d, "sensitivity", "data "+quote(n), true)
		if s != "" && !inSet(s, sensitivityValues) {
			b.add(ln, "data "+quote(n)+": unknown sensitivity "+quote(s)+" (allowed: low, medium, high)")
		}
		if names["d:"+n] {
			b.add(d.line, "duplicate data name "+quote(n))
		}
		names["d:"+n] = true
		m.Data = append(m.Data, Data{n, s, d.line})
	}
	for _, in := range b.listOfMaps(root, "inputs", false) {
		b.onlyKeys(in, "input entry", "name", "trusted")
		n, _ := b.str(in, "name", "input entry", true)
		t, _, _ := b.boolean(in, "trusted", "input "+quote(n), true)
		if names["i:"+n] {
			b.add(in.line, "duplicate input name "+quote(n))
		}
		names["i:"+n] = true
		m.Inputs = append(m.Inputs, Input{n, t, in.line})
	}
	for _, t := range b.listOfMaps(root, "tools", true) {
		b.onlyKeys(t, "tool entry", "name", "access", "approval", "data", "inputs", "credential")
		n, _ := b.str(t, "name", "tool entry", true)
		w := "tool " + quote(n)
		tool := Tool{Name: n, Line: t.line}
		tool.Access = b.strList(t, "access", w, true, accessValues)
		ap, ln := b.str(t, "approval", w, true)
		if ap != "" && !inSet(ap, approvalValues) {
			b.add(ln, w+": unknown approval "+quote(ap)+" (allowed: none, policy, human)")
		}
		tool.Approval = ap
		tool.Data = b.strList(t, "data", w, false, nil)
		tool.Inputs = b.strList(t, "inputs", w, false, nil)
		tool.Credential, tool.CredentialLine = b.str(t, "credential", w, false)
		for _, d := range tool.Data {
			if !names["d:"+d] {
				b.add(t.vals["data"].line, w+": data "+quote(d)+" is not declared in the data section")
			}
		}
		for _, i := range tool.Inputs {
			if !names["i:"+i] {
				b.add(t.vals["inputs"].line, w+": input "+quote(i)+" is not declared in the inputs section")
			}
		}
		if names["t:"+n] {
			b.add(t.line, "duplicate tool name "+quote(n))
		}
		names["t:"+n] = true
		m.Tools = append(m.Tools, tool)
	}
	if len(b.errs) > 0 {
		return nil, b.fail(file)
	}
	return m, nil
}

func (b *builder) fail(file string) error {
	sort.SliceStable(b.errs, func(i, j int) bool { return b.errs[i].line < b.errs[j].line })
	var lines []string
	for _, e := range b.errs {
		lines = append(lines, file+":"+strconv.Itoa(e.line)+": "+e.msg)
	}
	return &InputError{Msg: strings.Join(lines, "\n")}
}

// Load reads and validates a model file.
func Load(path string) (*Model, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &InputError{Msg: "cannot read " + filepath.ToSlash(path)}
	}
	if strings.IndexByte(string(data), 0) >= 0 {
		return nil, &InputError{Msg: filepath.ToSlash(path) + " is not a text file"}
	}
	return Parse(filepath.Base(path), string(data))
}
