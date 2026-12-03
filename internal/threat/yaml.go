package threat

import (
	"fmt"
	"strings"
)

// node is a parsed YAML value: a map, a list or a scalar.
type node struct {
	kind  string // "map", "list", "scalar"
	keys  []string
	vals  map[string]*node
	items []*node
	text  string
	line  int
}

type yline struct {
	indent int
	text   string
	no     int
}

type yamlErr struct {
	line int
	msg  string
}

func (e *yamlErr) Error() string { return fmt.Sprintf("line %d: %s", e.line, e.msg) }

// stripComment removes a trailing comment that starts with # outside quotes.
func stripComment(s string) string {
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t'):
			return s[:i]
		}
	}
	return s
}

func splitLines(src string) ([]yline, error) {
	var out []yline
	for i, raw := range strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n") {
		no := i + 1
		if i == 0 {
			raw = strings.TrimPrefix(raw, "\xef\xbb\xbf")
		}
		body := strings.TrimRight(stripComment(raw), " \t")
		if strings.TrimSpace(body) == "" {
			continue
		}
		if strings.HasPrefix(strings.TrimLeft(body, " "), "\t") || strings.HasPrefix(body, "\t") {
			return nil, &yamlErr{no, "tabs are not allowed for indentation"}
		}
		ind := len(body) - len(strings.TrimLeft(body, " "))
		out = append(out, yline{ind, body[ind:], no})
	}
	return out, nil
}

type yparser struct {
	lines []yline
	pos   int
}

func parseYAML(src string) (*node, error) {
	ls, err := splitLines(src)
	if err != nil {
		return nil, err
	}
	if len(ls) == 0 {
		return nil, &yamlErr{1, "the model is empty"}
	}
	p := &yparser{lines: ls}
	n, err := p.block(ls[0].indent)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.lines) {
		return nil, &yamlErr{p.lines[p.pos].no, "unexpected indentation"}
	}
	return n, nil
}

func isItem(t string) bool { return t == "-" || strings.HasPrefix(t, "- ") }

func (p *yparser) block(indent int) (*node, error) {
	if isItem(p.lines[p.pos].text) {
		return p.list(indent)
	}
	return p.mapping(indent)
}

func (p *yparser) list(indent int) (*node, error) {
	n := &node{kind: "list", line: p.lines[p.pos].no}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent < indent {
			break
		}
		if l.indent > indent {
			return nil, &yamlErr{l.no, "unexpected indentation"}
		}
		if !isItem(l.text) {
			break
		}
		rest := strings.TrimLeft(strings.TrimPrefix(l.text, "-"), " ")
		if rest == "" {
			p.pos++
			if p.pos >= len(p.lines) || p.lines[p.pos].indent <= indent {
				return nil, &yamlErr{l.no, "empty list item"}
			}
			c, err := p.block(p.lines[p.pos].indent)
			if err != nil {
				return nil, err
			}
			n.items = append(n.items, c)
			continue
		}
		shift := len(l.text) - len(rest)
		if looksLikeKey(rest) {
			// "- key: value" starts a map whose keys sit at indent+shift.
			p.lines[p.pos] = yline{indent + shift, rest, l.no}
			c, err := p.mapping(indent + shift)
			if err != nil {
				return nil, err
			}
			n.items = append(n.items, c)
			continue
		}
		s, err := scalarNode(rest, l.no)
		if err != nil {
			return nil, err
		}
		n.items = append(n.items, s)
		p.pos++
	}
	return n, nil
}

func looksLikeKey(s string) bool {
	if strings.HasPrefix(s, "\"") || strings.HasPrefix(s, "'") || strings.HasPrefix(s, "[") {
		return false
	}
	i := strings.Index(s, ":")
	return i > 0 && (i == len(s)-1 || s[i+1] == ' ')
}

func (p *yparser) mapping(indent int) (*node, error) {
	n := &node{kind: "map", vals: map[string]*node{}, line: p.lines[p.pos].no}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent < indent {
			break
		}
		if l.indent > indent {
			return nil, &yamlErr{l.no, "unexpected indentation"}
		}
		if isItem(l.text) {
			break
		}
		if !looksLikeKey(l.text) {
			return nil, &yamlErr{l.no, "expected key: value, got " + quote(l.text)}
		}
		i := strings.Index(l.text, ":")
		key := strings.TrimSpace(l.text[:i])
		rest := strings.TrimSpace(l.text[i+1:])
		if _, dup := n.vals[key]; dup {
			return nil, &yamlErr{l.no, "duplicate key " + quote(key)}
		}
		p.pos++
		var v *node
		if rest == "" {
			if p.pos < len(p.lines) && (p.lines[p.pos].indent > indent || (p.lines[p.pos].indent == indent && isItem(p.lines[p.pos].text))) {
				c, err := p.block(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
				v = c
			} else {
				v = &node{kind: "scalar", line: l.no}
			}
		} else {
			s, err := scalarNode(rest, l.no)
			if err != nil {
				return nil, err
			}
			v = s
		}
		n.keys = append(n.keys, key)
		n.vals[key] = v
	}
	return n, nil
}

func quote(s string) string { return "\"" + s + "\"" }

func unquote(s string) (string, bool) {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1], true
	}
	return s, false
}

func scalarNode(s string, no int) (*node, error) {
	if strings.HasPrefix(s, "[") {
		if !strings.HasSuffix(s, "]") {
			return nil, &yamlErr{no, "unterminated flow list"}
		}
		n := &node{kind: "list", line: no}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if inner == "" {
			return n, nil
		}
		for _, part := range strings.Split(inner, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				return nil, &yamlErr{no, "empty element in list"}
			}
			t, _ := unquote(part)
			n.items = append(n.items, &node{kind: "scalar", text: t, line: no})
		}
		return n, nil
	}
	t, _ := unquote(s)
	return &node{kind: "scalar", text: t, line: no}, nil
}
