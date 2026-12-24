package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/H4xor-hash/Ammit/internal/config"
	"github.com/H4xor-hash/Ammit/internal/hostscan"
)

// Every YAML config example in the docs must load, and every rule must be documented.
func TestDocsMatchProgram(t *testing.T) {
	var files []string
	for _, pattern := range []string{"docs/*.md", "integrations/*.md", "integrations/*/*.md", "deploy/*.md", "deploy/*/*.md"} {
		found, err := filepath.Glob("../../" + pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, found...)
	}
	block := regexp.MustCompile("(?s)```yaml\n(.*?)\n *```")
	examples := 0
	for _, file := range append(files, "../../README.md") {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range block.FindAllStringSubmatch(string(data), -1) {
			if !strings.HasPrefix(strings.TrimSpace(m[1]), "version:") {
				continue // a rule file, not a config
			}
			examples++
			// Examples inside lists are indented.
			if _, err := config.Parse([]byte(dedent(m[1]))); err != nil {
				t.Errorf("%s: %v", file, err)
			}
		}
	}
	if examples == 0 {
		t.Error("found no config examples; did the docs move?")
	}

	coverage, err := os.ReadFile("../../docs/detection-coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	scanning, err := os.ReadFile("../../docs/host-scanning.md")
	if err != nil {
		t.Fatal(err)
	}
	indicators, err := hostscan.Indicators()
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range indicators {
		if !regexp.MustCompile(`(?m)^\| ` + in.ID + ` \| .+ \| ` + string(in.Level) + ` \|`).Match(scanning) {
			t.Errorf("host indicator %s (%s) is missing from docs/host-scanning.md", in.ID, in.Level)
		}
	}
	all, err := loadRules(config.Default())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range all {
		if !strings.Contains(string(coverage), "| "+r.ID+" |") {
			t.Errorf("rule %s is missing from docs/detection-coverage.md", r.ID)
		}
	}
}

func dedent(s string) string {
	indent := s[:len(s)-len(strings.TrimLeft(s, " "))]
	return strings.ReplaceAll("\n"+s, "\n"+indent, "\n")
}

// Every relative link in the documentation must lead to a file.
func TestDocLinks(t *testing.T) {
	link := regexp.MustCompile(`\]\(([^)#:]+)(#[^)]*)?\)`)
	checked := 0
	err := filepath.WalkDir("../..", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".local" || d.Name() == ".git") {
			return filepath.SkipDir
		}
		if filepath.Ext(path) != ".md" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range link.FindAllStringSubmatch(string(data), -1) {
			checked++
			target := filepath.Join(filepath.Dir(path), filepath.FromSlash(m[1]))
			page, err := os.ReadFile(target)
			if info, statErr := os.Stat(target); statErr != nil {
				t.Errorf("%s links to %s, which does not exist", path, m[1])
			} else if m[2] != "" && !info.IsDir() && (err != nil || !hasHeading(string(page), m[2][1:])) {
				t.Errorf("%s links to %s%s, which has no such heading", path, m[1], m[2])
			}
		}
		return nil
	})
	if err != nil || checked < 20 {
		t.Errorf("%d links checked, %v", checked, err)
	}
}

func hasHeading(page, anchor string) bool {
	for _, line := range strings.Split(page, "\n") {
		if text := strings.TrimLeft(line, "#"); text != line {
			name := regexp.MustCompile(`[^a-z0-9 _-]`).ReplaceAllString(strings.ToLower(strings.TrimSpace(text)), "")
			if strings.ReplaceAll(name, " ", "-") == anchor {
				return true
			}
		}
	}
	return false
}
