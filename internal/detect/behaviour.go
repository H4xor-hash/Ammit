package detect

import (
	"container/list"
	"errors"
	"math"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/H4xor-hash/Ammit/internal/event"
)

// Behaviour describes what a client does over several requests, whether or not
// any one of them looks unusual. Exactly one field is set.
type Behaviour struct {
	Sequence    *Sequence    `yaml:"sequence"`
	Identities  *Identities  `yaml:"identities"`
	ScriptBurst *ScriptBurst `yaml:"script_burst"`
	Pace        *Pace        `yaml:"pace"`
}

// Sequence is requests with one method for these paths, in this order. Other
// requests may come between them, such as those after a redirect.
type Sequence struct {
	Method string        `yaml:"method"`
	Paths  []string      `yaml:"paths"`
	Window time.Duration `yaml:"window"`
}

// Identities is a number of different kinds of client from one address. A
// family is recognized by text in the User-Agent.
type Identities struct {
	Window   time.Duration       `yaml:"window"`
	Min      int                 `yaml:"min"`
	Families map[string][]string `yaml:"families"`
}

// ScriptBurst is a page followed by many scripts and none of the other files
// a browser loads.
type ScriptBurst struct {
	Scripts int           `yaml:"scripts"`
	Window  time.Duration `yaml:"window"`
}

// Pace is a steady rate in requests per second, held for whole minutes.
type Pace struct {
	Rates     []float64 `yaml:"rates"`
	Tolerance float64   `yaml:"tolerance"`
	Minutes   int       `yaml:"minutes"`
}

func (b *Behaviour) compile() error {
	set := 0
	if s := b.Sequence; s != nil {
		set++
		if s.Method == "" || len(s.Paths) < 2 || s.Window <= 0 {
			return errors.New("sequence needs a method, at least 2 paths and a window")
		}
	}
	if s := b.Identities; s != nil {
		set++
		if s.Min < 2 || len(s.Families) < s.Min || s.Window <= 0 {
			return errors.New("identities needs min of at least 2, that many families and a window")
		}
		for _, texts := range s.Families {
			if len(texts) == 0 || slices.Contains(texts, "") {
				return errors.New("identities has a family without text")
			}
		}
	}
	if s := b.ScriptBurst; s != nil {
		set++
		if s.Scripts < 2 || s.Window <= 0 {
			return errors.New("script_burst needs scripts of at least 2 and a window")
		}
	}
	if s := b.Pace; s != nil {
		set++
		if len(s.Rates) == 0 || slices.Min(s.Rates) <= 0 || s.Tolerance <= 0 || s.Tolerance >= 1 || s.Minutes < 1 {
			return errors.New("pace needs positive rates, a tolerance between 0 and 1 and minutes")
		}
	}
	if set != 1 {
		return errors.New("behaviour needs exactly one of sequence, identities, script_burst and pace")
	}
	return nil
}

// tracker remembers a little about every client, not only suspicious ones.
type tracker struct {
	rules  []*Rule
	opts   Options
	actors map[string]*list.Element
	recent *list.List // of *actor, most recently active first
}

type actor struct {
	name    string
	last    time.Time
	touched time.Time // when the last event arrived, by the local clock
	states  []state   // one per rule
}

// state holds what one rule needs to know about one client.
type state struct {
	steps   []step               // sequence: recent requests, oldest first
	start   time.Time            // pace: when this minute began
	seen    map[uint64]time.Time // by pathKey; identities: families; script_burst: scripts
	page    time.Time            // script_burst: last page
	asset   time.Time            // script_burst: last style, image or font
	count   int                  // pace: requests in this minute
	minutes int                  // pace: steady minutes in a row
	rate    float64              // pace: the rate they held
}

type step struct {
	path int // which path of the rule
	at   time.Time
}

const maxSteps = 50 // requests remembered per sequence rule and client

func newTracker(rules []*Rule, opts Options) *tracker {
	t := &tracker{opts: opts, actors: make(map[string]*list.Element), recent: list.New()}
	for _, r := range rules {
		if r.Behaviour != nil {
			t.rules = append(t.rules, r)
		}
	}
	return t
}

// observe updates the client's state and returns the rules this event completes.
func (t *tracker) observe(ev *event.Event, now time.Time) []*Rule {
	if len(t.rules) == 0 || ev.Method == "" { // only web requests
		return nil
	}
	el := t.actors[ev.SrcIP]
	if el == nil {
		if t.recent.Len() >= t.opts.MaxActors {
			delete(t.actors, t.recent.Remove(t.recent.Back()).(*actor).name)
		}
		el = t.recent.PushFront(&actor{name: ev.SrcIP, last: ev.Time, states: make([]state, len(t.rules))})
		t.actors[ev.SrcIP] = el
	} else {
		t.recent.MoveToFront(el)
	}
	a := el.Value.(*actor)
	if ev.Time.Sub(a.last).Abs() > t.opts.SessionGap {
		clear(a.states)
	}
	a.last, a.touched = ev.Time, now

	var done []*Rule
	for i, r := range t.rules {
		s, b := &a.states[i], r.Behaviour
		if b.Sequence != nil && s.sequence(b.Sequence, ev) ||
			b.Identities != nil && s.identities(b.Identities, ev) ||
			b.ScriptBurst != nil && s.scriptBurst(b.ScriptBurst, ev) ||
			b.Pace != nil && s.pace(b.Pace, ev) {
			done = append(done, r)
		}
	}
	return done
}

// expire forgets clients that sent nothing for the session gap.
func (t *tracker) expire(now time.Time) {
	for el := t.recent.Back(); el != nil && now.Sub(el.Value.(*actor).touched) > t.opts.SessionGap; el = t.recent.Back() {
		delete(t.actors, t.recent.Remove(el).(*actor).name)
	}
}

// sequence goes by the time of the requests, because sensors with several
// threads write them out of order.
func (s *state) sequence(rule *Sequence, ev *event.Event) bool {
	wanted := slices.IndexFunc(rule.Paths, func(p string) bool { return strings.EqualFold(p, ev.Path) })
	if ev.Method != rule.Method || wanted < 0 {
		return false
	}
	s.steps = slices.DeleteFunc(s.steps, func(p step) bool { return ev.Time.Sub(p.at).Abs() > rule.Window })
	if len(s.steps) >= maxSteps {
		s.steps = slices.Delete(s.steps, 0, 1)
	}
	at := len(s.steps)
	for at > 0 && s.steps[at-1].at.After(ev.Time) {
		at--
	}
	s.steps = slices.Insert(s.steps, at, step{wanted, ev.Time})
	next := 0
	for _, p := range s.steps {
		if p.path == next {
			next++
		}
	}
	if next < len(rule.Paths) {
		return false
	}
	s.steps = nil
	return true
}

func (s *state) identities(rule *Identities, ev *event.Event) bool {
	family := ""
	for name, texts := range rule.Families {
		if slices.ContainsFunc(texts, func(t string) bool { return strings.Contains(ev.UserAgent, t) }) {
			family = name
			break
		}
	}
	if family == "" {
		return false
	}
	return s.remember(family, ev.Time, rule.Window, len(rule.Families)) >= rule.Min
}

// remember notes a value and returns how many different ones were seen within
// the window. It keeps at most limit values, the newest.
func (s *state) remember(value string, at time.Time, window time.Duration, limit int) int {
	if s.seen == nil {
		s.seen = make(map[uint64]time.Time)
	}
	s.seen[pathKey(value)] = at
	oldest := pathKey(value)
	for v, t := range s.seen {
		if at.Sub(t).Abs() > window {
			delete(s.seen, v)
		} else if t.Before(s.seen[oldest]) {
			oldest = v
		}
	}
	if len(s.seen) > limit {
		delete(s.seen, oldest)
	}
	return len(s.seen)
}

// scriptBurst checks on pages as well as on scripts, because a sensor may
// write the page after the scripts that followed it. For the same reason an
// older page or asset that is written late does not replace a newer one.
func (s *state) scriptBurst(rule *ScriptBurst, ev *event.Event) bool {
	switch ext := strings.ToLower(path.Ext(ev.Path)); ext {
	case "", ".html", ".htm", ".php", ".aspx", ".jsp":
		if ev.Method != "GET" {
			return false
		}
		s.page = later(s.page, ev.Time)
	case ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico", ".woff", ".woff2", ".ttf":
		s.asset = later(s.asset, ev.Time)
		return false
	case ".js", ".mjs":
		// Without a User-Agent the log most likely has no Referer field either.
		if ev.Referer != "" || ev.UserAgent == "" {
			return false
		}
		s.remember(ev.Path, ev.Time, rule.Window, 4*rule.Scripts)
	default:
		return false
	}
	recent := func(t time.Time) bool { return !t.IsZero() && ev.Time.Sub(t).Abs() <= rule.Window }
	scripts := 0
	for _, t := range s.seen {
		if recent(t) {
			scripts++
		}
	}
	return scripts >= rule.Scripts && recent(s.page) && !recent(s.asset)
}

func (s *state) pace(rule *Pace, ev *event.Event) bool {
	elapsed := ev.Time.Sub(s.start)
	if s.count == 0 || elapsed < 0 || elapsed >= 2*time.Minute {
		s.start, s.count, s.minutes = ev.Time, 1, 0
		return false
	}
	if elapsed < time.Minute {
		s.count++
		return false
	}
	rate := float64(s.count) / time.Minute.Seconds()
	s.start, s.count = s.start.Add(time.Minute), 1
	i := slices.IndexFunc(rule.Rates, func(want float64) bool { return math.Abs(rate-want) <= want*rule.Tolerance })
	switch {
	case i < 0:
		s.minutes = 0
	case rule.Rates[i] == s.rate:
		s.minutes++
	default:
		s.rate, s.minutes = rule.Rates[i], 1
	}
	return s.minutes >= rule.Minutes
}
