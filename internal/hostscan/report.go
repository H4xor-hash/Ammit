// Package hostscan looks for ARTEX installs on this computer and for ARTEX
// consoles on addresses the operator names. It only reads, and it reports that
// a secret exists without reading or returning its value.
package hostscan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/H4xor-hash/Ammit/rules"
)

// Level says how strongly a finding points to ARTEX.
type Level string

// Levels, weakest first. None is the verdict of a scan that found nothing.
const (
	None      Level = "none"
	Weak      Level = "weak"
	Probable  Level = "probable"
	Confirmed Level = "confirmed"
)

var levels = []Level{None, Weak, Probable, Confirmed}

// Rank orders levels. Unknown is -1.
func (l Level) Rank() int { return slices.Index(levels, l) }

// Indicator is one entry of rules/host/host.yaml.
type Indicator struct {
	ID          string   `yaml:"id"`
	Title       string   `yaml:"title"`
	Level       Level    `yaml:"level"`
	Description string   `yaml:"description"`
	Values      []string `yaml:"values"`
	Evidence    string   `yaml:"evidence"`
}

// Indicators returns the built-in host indicators in file order.
func Indicators() ([]Indicator, error) {
	data, err := rules.FS.ReadFile("host/host.yaml")
	if err != nil {
		return nil, err
	}
	var file struct {
		Host []Indicator `yaml:"host"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("host.yaml: %w", err)
	}
	for _, in := range file.Host {
		if in.ID == "" || in.Title == "" || in.Level.Rank() < 1 || len(in.Values) == 0 {
			return nil, fmt.Errorf("host.yaml: indicator %q is incomplete", in.ID)
		}
	}
	return file.Host, nil
}

// Finding is one sign of ARTEX.
type Finding struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Level  Level  `json:"level"`
	Target string `json:"target"` // file, process, address or container
	Detail string `json:"detail"`
}

// Check says whether one part of the scan could run.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, partial or skipped
	Note   string `json:"note,omitempty"`
}

// Report is the result of scanning one computer or one address.
type Report struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"` // host or net
	Host     string    `json:"host"`
	OS       string    `json:"os,omitempty"`
	Time     time.Time `json:"time"`
	Verdict  Level     `json:"verdict"`
	Findings []Finding `json:"findings"`
	Checks   []Check   `json:"checks"`
}

// Title is a one-line summary that states no more than the evidence supports.
func (r *Report) Title() string {
	what := map[string][4]string{
		"host": {"No sign of ARTEX found on %s", "Weak signs of ARTEX on %s", "ARTEX is probably on %s", "ARTEX found on %s"},
		"net":  {"No ARTEX console found at %s", "Weak signs of ARTEX at %s", "Probable ARTEX console at %s", "ARTEX console at %s"},
	}[r.Kind]
	return fmt.Sprintf(what[max(r.Verdict.Rank(), 0)], r.Host)
}

// finish sorts the findings, strongest first, and sets the verdict and ID.
func (r *Report) finish() {
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		if d := b.Level.Rank() - a.Level.Rank(); d != 0 {
			return d
		}
		return strings.Compare(a.ID+a.Target, b.ID+b.Target)
	})
	r.Verdict = None
	id := sha256.New()
	fmt.Fprintf(id, "%s\x00%s", r.Kind, r.Host)
	for _, f := range r.Findings {
		if f.Level.Rank() > r.Verdict.Rank() {
			r.Verdict = f.Level
		}
		fmt.Fprintf(id, "\x00%s\x00%s", f.ID, f.Target)
	}
	r.ID = hex.EncodeToString(id.Sum(nil)[:16])
}
