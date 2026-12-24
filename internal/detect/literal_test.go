package detect

import (
	"slices"
	"testing"
)

func TestNeededWords(t *testing.T) {
	for in, want := range map[string][]string{
		`(?i)\bWAITFOR\s+delay\b`: {"waitfor"},
		`a+(?:foo|BAR)x?`:         {"foo", "bar"},
		`(foo)?\d`:                nil,
		`(?:foo|\d+)`:             nil,
		`x{2,}`:                   {"x"},
		`(?:foo)*bar`:             {"bar"},
	} {
		p, err := compilePattern(in)
		if err != nil || !slices.Equal(p.words, want) {
			t.Errorf("%s: %q, want %q (%v)", in, p.words, want, err)
		}
	}
}

// The shortcut must never change an answer.
func FuzzShortcut(f *testing.F) {
	for _, s := range []string{"1' AND 'a'='a", "UNION/**/SELECT 1,2", "x.OAST.fun", "or 1=1", "norma/0.5", "order by 3--", "/a.git"} {
		f.Add(s)
	}
	rules := shipped(f)
	f.Fuzz(func(t *testing.T, s string) {
		for _, r := range rules {
			for _, c := range r.Match {
				for _, p := range c.regexes {
					if got, want := c.test(s), slices.ContainsFunc(c.regexes, func(p pattern) bool { return p.MatchString(s) }); s != "" && got != want {
						t.Fatalf("%s on %q: %v, want %v (%v)", p, s, got, want, p.words)
					}
				}
			}
		}
	})
}
