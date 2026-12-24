// Package detect loads detection rules and evaluates them against events.
package detect

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/H4xor-hash/Ammit/internal/event"
)

// Attribution says how far a finding goes towards naming ARTEX.
type Attribution string

// Attribution levels, weakest first.
const (
	AutomatedTooling Attribution = "automated-tooling"
	ArtexLikely      Attribution = "artex-likely"
	ArtexConfirmed   Attribution = "artex-confirmed"
)

// Severities lists the severity names, lowest first.
var Severities = []string{"informational", "low", "medium", "high", "critical"}

// Confidences lists the confidence names, lowest first.
var Confidences = []string{"low", "medium", "high"}

var attributions = []Attribution{AutomatedTooling, ArtexLikely, ArtexConfirmed}

// Rank orders attribution levels. Higher is stronger; unknown is -1.
func (a Attribution) Rank() int { return slices.Index(attributions, a) }

// Technique is a MITRE ATT&CK reference.
type Technique struct {
	ID         string `yaml:"technique"`
	Name       string `yaml:"name"`
	TacticID   string `yaml:"tactic"`
	TacticName string `yaml:"tactic_name"`
}

// Condition tests one event field. A condition holds when any value matches.
type Condition struct {
	// Field is user_agent, path, query, uri, method, host, referer, ja3, ja4,
	// ssh_client, command_line,
	// "header:<name>", or "any" for all request text.
	Field string `yaml:"field"`
	// Op is equals, prefix, contains, regex or exists.
	Op     string   `yaml:"op"`
	Values []string `yaml:"values"`
	Negate bool     `yaml:"negate"`
	// Raw holds Values rewritten for undecoded text. The engine does not use
	// it; the content generator does, for tools that read logs as written.
	Raw []string `yaml:"raw"`

	regexes []pattern
}

// Aggregate makes a rule fire only after several matching events from one
// client inside Window.
type Aggregate struct {
	Window time.Duration `yaml:"window"`
	// DistinctPaths is the number of different matching paths needed.
	DistinctPaths int `yaml:"distinct_paths"`
	// PathGroups needs at least one path from every group.
	PathGroups [][]string `yaml:"path_groups"`
}

// Rule is one detection: either Match conditions, which must all hold, or a
// Behaviour.
type Rule struct {
	ID             string      `yaml:"id"`
	Title          string      `yaml:"title"`
	Description    string      `yaml:"description"`
	Tier           int         `yaml:"tier"`
	Attribution    Attribution `yaml:"attribution"`
	Score          int         `yaml:"score"`
	Severity       string      `yaml:"severity"`
	Confidence     string      `yaml:"confidence"`
	Attack         []Technique `yaml:"attack"`
	Match          []Condition `yaml:"match"`
	Aggregate      *Aggregate  `yaml:"aggregate"`
	Behaviour      *Behaviour  `yaml:"behaviour"`
	Evidence       string      `yaml:"evidence"`
	Basis          string      `yaml:"basis"`
	FalsePositives string      `yaml:"false_positives"`
}

// Load reads every .yaml file in dir and returns the rules sorted by ID.
func Load(fsys fs.FS, dir string) ([]*Rule, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var rules []*Rule
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		name := entry.Name()
		if dir != "." {
			name = dir + "/" + name
		}
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		var file struct {
			Rules []*Rule `yaml:"rules"`
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for i, r := range file.Rules {
			if r == nil {
				return nil, fmt.Errorf("%s: rule %d is empty", name, i+1)
			}
			if err := r.compile(); err != nil {
				return nil, fmt.Errorf("%s: rule %q: %w", name, r.ID, err)
			}
		}
		rules = append(rules, file.Rules...)
	}
	return rules, sortUnique(rules)
}

// Merge combines two rule sets. A repeated ID is an error.
func Merge(a, b []*Rule) ([]*Rule, error) {
	out := append(slices.Clone(a), b...)
	return out, sortUnique(out)
}

func sortUnique(rules []*Rule) error {
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	for i := 1; i < len(rules); i++ {
		if rules[i].ID == rules[i-1].ID {
			return fmt.Errorf("duplicate rule id %q", rules[i].ID)
		}
	}
	return nil
}

var fields = []string{"user_agent", "path", "query", "uri", "method", "host", "referer", "ja3", "ja4", "ssh_client", "command_line", "any"}

func (r *Rule) compile() error {
	switch {
	case r.ID == "":
		return errors.New("missing id")
	case r.Title == "":
		return errors.New("missing title")
	case r.Tier < 1 || r.Tier > 3:
		return errors.New("tier must be 1, 2 or 3")
	case r.Attribution.Rank() < 0:
		return fmt.Errorf("unknown attribution %q", r.Attribution)
	case r.Score < 1 || r.Score > 100:
		return errors.New("score must be 1 to 100")
	case !slices.Contains(Severities, r.Severity):
		return fmt.Errorf("unknown severity %q", r.Severity)
	case !slices.Contains(Confidences, r.Confidence):
		return fmt.Errorf("unknown confidence %q", r.Confidence)
	case r.Behaviour != nil && (len(r.Match) > 0 || r.Aggregate != nil):
		return errors.New("behaviour cannot be combined with match or aggregate")
	case r.Behaviour != nil:
		return r.Behaviour.compile()
	case len(r.Match) == 0:
		return errors.New("needs at least one match condition, or a behaviour")
	}
	for i := range r.Match {
		if err := r.Match[i].compile(); err != nil {
			return err
		}
	}
	if a := r.Aggregate; a != nil {
		if a.Window <= 0 {
			return errors.New("aggregate needs a window")
		}
		if a.DistinctPaths < 2 && len(a.PathGroups) < 2 {
			return errors.New("aggregate needs distinct_paths or path_groups of at least 2")
		}
	}
	return nil
}

func (c *Condition) compile() error {
	if h, ok := strings.CutPrefix(c.Field, "header:"); ok {
		if h == "" || h != strings.ToLower(h) {
			return fmt.Errorf("header name %q must be lower case", h)
		}
	} else if !slices.Contains(fields, c.Field) {
		return fmt.Errorf("unknown field %q", c.Field)
	}
	switch c.Op {
	case "exists":
		if len(c.Values) > 0 {
			return errors.New("exists takes no values")
		}
		return nil
	case "equals", "prefix", "contains", "regex":
	default:
		return fmt.Errorf("unknown op %q", c.Op)
	}
	if len(c.Values) == 0 {
		return fmt.Errorf("op %s needs values", c.Op)
	}
	if slices.Contains(c.Values, "") {
		return errors.New("empty match value")
	}
	if c.Op == "regex" {
		for _, v := range c.Raw {
			if _, err := regexp.Compile(v); err != nil {
				return fmt.Errorf("raw: %w", err)
			}
		}
		for _, v := range c.Values {
			re, err := compilePattern(v)
			if err != nil {
				return err
			}
			c.regexes = append(c.regexes, re)
		}
	}
	return nil
}

func (r *Rule) matches(ev *event.Event) bool {
	if len(r.Match) == 0 {
		return false // a behaviour rule
	}
	for i := range r.Match {
		if r.Match[i].holds(ev) == r.Match[i].Negate {
			return false
		}
	}
	return true
}

func (c *Condition) holds(ev *event.Event) bool {
	if c.Field == "any" {
		for _, s := range []string{ev.Path, ev.Query, ev.UserAgent, ev.Referer, ev.Host} {
			if c.test(event.Decode(s)) {
				return true
			}
		}
		for _, s := range ev.Headers {
			if c.test(event.Decode(s)) {
				return true
			}
		}
		return false
	}
	if name, ok := strings.CutPrefix(c.Field, "header:"); ok && c.Op == "exists" {
		_, ok := ev.Headers[name] // also when its value is empty
		return ok
	}
	if c.Field == "path" && c.Op == "equals" { // servers often ignore case
		return slices.ContainsFunc(c.Values, func(v string) bool { return strings.EqualFold(v, ev.Path) })
	}
	return c.test(fieldValue(ev, c.Field))
}

func (c *Condition) test(s string) bool {
	if s == "" {
		return false
	}
	switch c.Op {
	case "exists":
		return true
	case "regex":
		lower := strings.ToLower(s)
		for _, re := range c.regexes {
			if re.match(s, lower) {
				return true
			}
		}
		return false
	}
	for _, v := range c.Values {
		if c.Op == "equals" && s == v || c.Op == "prefix" && strings.HasPrefix(s, v) || c.Op == "contains" && strings.Contains(s, v) {
			return true
		}
	}
	return false
}

func fieldValue(ev *event.Event, field string) string {
	switch field {
	case "user_agent":
		return ev.UserAgent
	case "path":
		return ev.Path
	case "query":
		return ev.Query
	case "uri":
		return ev.URI
	case "method":
		return ev.Method
	case "host":
		return ev.Host
	case "referer":
		return ev.Referer
	case "ja3":
		return ev.JA3
	case "ja4":
		return ev.JA4
	case "ssh_client":
		return ev.SSHClient
	case "command_line":
		return ev.CommandLine
	}
	name, _ := strings.CutPrefix(field, "header:")
	return ev.Headers[name]
}
