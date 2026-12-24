package detect

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"hash/maphash"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/H4xor-hash/Ammit/internal/alert"
	"github.com/H4xor-hash/Ammit/internal/event"
)

const (
	maxSamples = 5    // sample requests kept per rule in an alert
	maxPaths   = 1000 // paths remembered per aggregate rule and session
	maxText    = 1024 // bytes kept of each text in a sample
)

// repeatEvery is how often a client that goes on without matching new rules is
// returned again in live mode.
const repeatEvery = time.Minute

// Options tune the engine. Zero values select the defaults.
type Options struct {
	MinScore   int           // alert threshold, default 50
	SessionGap time.Duration // quiet time that ends a session, default 30m
	MaxActors  int           // sessions kept in memory, default 100000
	// Live returns an alert as soon as its score is high enough, and again
	// with the same ID each time another rule matches. While the client goes on
	// it also comes back about once a minute, marked as a repeat. Without Live,
	// alerts come out when a session ends.
	Live bool
}

// Engine groups rule hits by source address into sessions and turns sessions
// that score high enough into alerts. It is not safe for concurrent use.
type Engine struct {
	rules    []*Rule
	opts     Options
	tracker  *tracker
	sessions map[string]*list.Element
	recent   *list.List // of *session, most recently active first
	now      func() time.Time
}

type session struct {
	actor       string
	computer    bool // actor is a computer's name, not an address
	first, last time.Time
	events      int
	id          string    // set when first reported
	reported    int       // rules in the last version reported
	touched     time.Time // live: when the last event arrived, by the local clock
	announced   time.Time // live: when the last version was returned, by the local clock
	hits        map[*Rule]*hit
	paths       map[*Rule]map[uint64]time.Time // by pathKey
}

type hit struct {
	first, last time.Time
	count       int
	samples     []alert.Sample
}

// NewEngine returns an engine for the given rules.
func NewEngine(rules []*Rule, opts Options) *Engine {
	if opts.MinScore == 0 {
		opts.MinScore = 50
	}
	if opts.SessionGap == 0 {
		opts.SessionGap = 30 * time.Minute
	}
	if opts.MaxActors == 0 {
		opts.MaxActors = 100_000
	}
	return &Engine{rules: rules, opts: opts, tracker: newTracker(rules, opts), sessions: make(map[string]*list.Element), recent: list.New(), now: time.Now}
}

// Process evaluates one event. It returns alerts for sessions that ended
// because of it. Only events that match a rule create or extend a session.
func (e *Engine) Process(ev *event.Event) []*alert.Alert {
	var now time.Time
	if e.opts.Live {
		now = e.now()
	}
	matched := e.tracker.observe(ev, now)
	for _, r := range e.rules {
		if r.matches(ev) {
			matched = append(matched, r)
		}
	}
	if len(matched) == 0 {
		return nil
	}

	var done []*alert.Alert
	el := e.sessions[ev.Actor()]
	if el != nil {
		s := el.Value.(*session)
		if ev.Time.After(s.last.Add(e.opts.SessionGap)) || ev.Time.Before(s.first.Add(-e.opts.SessionGap)) {
			done = e.close(el, done)
			el = nil
		}
	}
	if el == nil {
		if e.recent.Len() >= e.opts.MaxActors {
			done = e.close(e.recent.Back(), done)
		}
		el = e.recent.PushFront(&session{
			actor: ev.Actor(), computer: ev.SrcIP == "", first: ev.Time, last: ev.Time,
			hits: make(map[*Rule]*hit), paths: make(map[*Rule]map[uint64]time.Time),
		})
		e.sessions[ev.Actor()] = el
	} else {
		e.recent.MoveToFront(el)
	}

	s := el.Value.(*session)
	s.events++
	s.touched = now
	s.first, s.last = earlier(s.first, ev.Time), later(s.last, ev.Time)
	for _, r := range matched {
		if r.Aggregate == nil || s.aggregate(r, ev) {
			s.record(r, ev)
		}
	}
	news := len(s.hits) > s.reported
	if e.opts.Live && (news || now.Sub(s.announced) >= repeatEvery) {
		if a := e.build(s); a != nil {
			a.Repeat = !news
			s.reported, s.announced = len(s.hits), now
			done = append(done, a)
		}
	}
	return done
}

// Expire ends the sessions that have been quiet for the session gap and
// returns their alerts. Live mode calls it now and then. It goes by when events
// arrived, so logs that come late or have a wrong clock still work.
func (e *Engine) Expire(now time.Time) []*alert.Alert {
	var out []*alert.Alert
	for el := e.recent.Back(); el != nil && now.Sub(el.Value.(*session).touched) > e.opts.SessionGap; el = e.recent.Back() {
		out = e.close(el, out)
	}
	e.tracker.expire(now)
	return out
}

// Flush ends every open session and returns the remaining alerts, oldest first.
func (e *Engine) Flush() []*alert.Alert {
	var out []*alert.Alert
	for e.recent.Len() > 0 {
		out = e.close(e.recent.Back(), out)
	}
	slices.SortStableFunc(out, func(a, b *alert.Alert) int { return a.FirstSeen.Compare(b.FirstSeen) })
	return out
}

func (e *Engine) close(el *list.Element, out []*alert.Alert) []*alert.Alert {
	s := e.recent.Remove(el).(*session)
	delete(e.sessions, s.actor)
	if a := e.build(s); a != nil {
		a.Closed = true
		out = append(out, a)
	}
	return out
}

// aggregate remembers the path and reports whether the rule's threshold is met
// by the paths seen within its window of this event.
func (s *session) aggregate(r *Rule, ev *event.Event) bool {
	seen := s.paths[r]
	if seen == nil {
		seen = make(map[uint64]time.Time)
		s.paths[r] = seen
	}
	key := pathKey(ev.Path)
	if _, ok := seen[key]; ok || len(seen) < maxPaths {
		seen[key] = ev.Time
	}
	recent := func(t time.Time, ok bool) bool { return ok && ev.Time.Sub(t).Abs() <= r.Aggregate.Window }
	near := func(path string) bool {
		t, ok := seen[pathKey(path)]
		return recent(t, ok)
	}
	if n := r.Aggregate.DistinctPaths; n > 0 {
		count := 0
		for _, t := range seen {
			if recent(t, true) {
				count++
			}
		}
		if count < n {
			return false
		}
	}
	for _, group := range r.Aggregate.PathGroups {
		if !slices.ContainsFunc(group, near) {
			return false
		}
	}
	return true
}

func (s *session) record(r *Rule, ev *event.Event) {
	h := s.hits[r]
	if h == nil {
		h = &hit{first: ev.Time, last: ev.Time}
		s.hits[r] = h
	}
	h.count++
	h.first, h.last = earlier(h.first, ev.Time), later(h.last, ev.Time)
	if len(h.samples) < maxSamples {
		h.samples = append(h.samples, alert.Sample{
			Time: ev.Time, Source: ev.Source, Method: clip(ev.Method), Host: clip(ev.Host),
			URI: clip(ev.URI), Status: ev.Status, UserAgent: clip(ev.UserAgent),
			SSHClient: clip(ev.SSHClient), Program: clip(program(ev.CommandLine)),
		})
	}
}

func (e *Engine) build(s *session) *alert.Alert {
	a := &alert.Alert{
		FirstSeen: s.first, LastSeen: s.last, Events: s.events,
		Attribution: string(AutomatedTooling), Severity: Severities[0], Confidence: Confidences[0],
	}
	if a.SrcIP = s.actor; s.computer {
		a.SrcIP, a.Host = "", s.actor
	}
	attribution, severity, confidence := 0, 0, 0
	tools, behaviours := 0, 0
	for _, r := range e.rules { // rule order keeps output stable
		h := s.hits[r]
		if h == nil {
			continue
		}
		a.Score += r.Score
		attribution = max(attribution, r.Attribution.Rank())
		severity = max(severity, slices.Index(Severities, r.Severity))
		confidence = max(confidence, slices.Index(Confidences, r.Confidence))
		switch {
		case r.Tier == 2:
			tools++
		case r.Tier == 3 && r.Score >= 50:
			behaviours++
		}
		m := alert.RuleMatch{
			ID: r.ID, Title: r.Title, Tier: r.Tier, Score: r.Score, Count: h.count,
			FirstSeen: h.first, LastSeen: h.last, Samples: h.samples,
		}
		for _, t := range r.Attack {
			m.Attack = append(m.Attack, alert.Technique(t))
		}
		a.Rules = append(a.Rules, m)
	}
	if a.Score < e.opts.MinScore {
		return nil
	}
	// Tools plus two separate behaviours that ARTEX shows point to it without
	// proving it.
	if tools > 0 && behaviours >= 2 {
		attribution = max(attribution, ArtexLikely.Rank())
	}
	a.Score = min(a.Score, 100)
	a.Attribution = string(attributions[attribution])
	a.Severity = Severities[severity]
	a.Confidence = Confidences[confidence]
	if s.id == "" {
		sum := sha256.Sum256([]byte(s.actor + "\x00" + s.first.UTC().Format(time.RFC3339Nano)))
		s.id = hex.EncodeToString(sum[:16])
	}
	a.ID = s.id
	return a
}

// clip shortens text that a client chose, and copies it so that the rest of
// the log line can be freed.
func clip(s string) string {
	if len(s) <= maxText {
		return strings.Clone(s)
	}
	end := maxText
	for end > maxText-utf8.UTFMax && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + "..."
}

var seed = maphash.MakeSeed()

// pathKey stands for a path where many are remembered. Servers often ignore
// case, so it does too.
func pathKey(path string) uint64 { return maphash.String(seed, strings.ToLower(path)) }

// program returns the name of the program in a command line, without its
// arguments or folder. When in doubt it returns less, because arguments can
// hold passwords.
func program(commandLine string) string {
	name := strings.TrimSpace(commandLine)
	quoted, _, closed := strings.Cut(strings.TrimPrefix(name, `"`), `"`)
	if strings.HasPrefix(name, `"`) && closed {
		name = quoted
	} else if fields := strings.Fields(name); len(fields) > 0 {
		name = strings.Trim(fields[0], `"`)
	}
	if name = name[strings.LastIndexAny(name, `/\`)+1:]; strings.ContainsAny(name, "=@:") {
		return "" // a variable or an address, not a program
	}
	return name
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
