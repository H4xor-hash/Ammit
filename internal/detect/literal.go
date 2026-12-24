package detect

import (
	"regexp"
	"regexp/syntax"
	"strings"
)

// pattern is a regular expression that is only tried on text holding one of
// the words it needs. That keeps long requests cheap.
type pattern struct {
	*regexp.Regexp
	words []string // lower case; empty when none could be found
}

func compilePattern(text string) (pattern, error) {
	re, err := regexp.Compile(text)
	if err != nil {
		return pattern{}, err
	}
	tree, err := syntax.Parse(text, syntax.Perl)
	if err != nil {
		return pattern{}, err
	}
	return pattern{re, needed(tree)}, nil
}

// match takes the text as it is and in lower case.
func (p pattern) match(s, lower string) bool {
	if len(p.words) == 0 {
		return p.MatchString(s)
	}
	for _, w := range p.words {
		if strings.Contains(lower, w) {
			return p.MatchString(s)
		}
	}
	return false
}

// needed returns words of which at least one is in every text that matches, or
// nil when there is no such list.
func needed(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{strings.ToLower(string(re.Rune))}
	case syntax.OpCapture, syntax.OpPlus:
		return needed(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return needed(re.Sub[0])
		}
	case syntax.OpAlternate:
		var all []string
		for _, sub := range re.Sub {
			words := needed(sub)
			if words == nil {
				return nil
			}
			all = append(all, words...)
		}
		return all
	case syntax.OpConcat:
		var best []string
		for _, sub := range re.Sub {
			if words := needed(sub); words != nil && shortest(words) > shortest(best) {
				best = words
			}
		}
		return best
	}
	return nil
}

func shortest(words []string) int {
	n := 0
	for i, w := range words {
		if i == 0 || len(w) < n {
			n = len(w)
		}
	}
	return n
}
