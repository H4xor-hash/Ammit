// Package store keeps alerts, response actions and the audit trail. With a
// folder it survives restarts; without one everything stays in memory.
package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/H4xor-hash/Ammit/internal/alert"
	"github.com/H4xor-hash/Ammit/internal/ingest"
)

// Limits on what is kept. The oldest entries go first, but a block that is in
// place is never forgotten.
const (
	maxAlerts  = 10_000
	maxActions = 10_000
	maxAudit   = 10_000
	maxLines   = 25_000 // in a file, before it is written anew
)

// Alert is a stored alert with what an operator did about it.
type Alert struct {
	*alert.Alert
	Status       string     `json:"status"` // open, or closed once the client went quiet
	Acknowledged *Ack       `json:"acknowledged,omitempty"`
	Updated      *time.Time `json:"updated,omitempty"`
}

// Ack records that someone took note of an alert.
type Ack struct {
	Time time.Time `json:"time"`
	By   string    `json:"by,omitempty"`
	Note string    `json:"note,omitempty"`
}

// Action is a response to a client address.
type Action struct {
	ID      string     `json:"id"`
	Type    string     `json:"type"` // block_ip
	IP      string     `json:"ip"`
	Via     string     `json:"via"`   // firewall, or the name of a response webhook
	State   string     `json:"state"` // active, reverted or failed
	DryRun  bool       `json:"dry_run"`
	Reason  string     `json:"reason,omitempty"`
	AlertID string     `json:"alert_id,omitempty"`
	Created time.Time  `json:"created"`
	Expires time.Time  `json:"expires"`
	Ended   *time.Time `json:"ended,omitempty"`
	Error   string     `json:"error,omitempty"`
}

// Audit is one entry of the audit trail.
type Audit struct {
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"` // api, automatic or system
	Event  string    `json:"event"`
	Target string    `json:"target,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// ErrNotFound means there is no entry with that ID.
var ErrNotFound = errors.New("not found")

// Store is safe for concurrent use.
type Store struct {
	mu      sync.Mutex
	dir     string
	files   map[string]*os.File
	lines   map[string]int // written to each file
	alerts  table[*Alert]
	actions table[*Action]
	audit   []Audit
}

// table keeps entries by ID in the order they were first added.
type table[T any] struct {
	byID  map[string]T
	order []string
}

// put adds or replaces an entry. The oldest ones beyond the limit are dropped,
// except those that pinned names.
func (t *table[T]) put(id string, v T, limit int, pinned func(T) bool) {
	if t.byID == nil {
		t.byID = make(map[string]T)
	}
	if _, ok := t.byID[id]; !ok {
		t.order = append(t.order, id)
	}
	t.byID[id] = v
	for i := 0; len(t.order) > limit && i < len(t.order); {
		if old := t.order[i]; pinned != nil && pinned(t.byID[old]) {
			i++
		} else {
			delete(t.byID, old)
			t.order = slices.Delete(t.order, i, i+1)
		}
	}
}

func inPlace(a *Action) bool { return a.State == "active" }

// Open loads the folder, which is created when missing. An empty dir means
// memory only.
func Open(dir string) (*Store, error) {
	s := &Store{dir: dir, files: make(map[string]*os.File), lines: make(map[string]int)}
	if dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	err := errors.Join(
		load(s.path("alerts.ndjson"), func(a *Alert) {
			if a.Alert != nil {
				s.alerts.put(a.ID, a, maxAlerts, nil)
			}
		}),
		load(s.path("actions.ndjson"), func(a *Action) { s.actions.put(a.ID, a, maxActions, inPlace) }),
		load(s.path("audit.ndjson"), func(a *Audit) { s.audit = trim(append(s.audit, *a)) }),
	)
	if err != nil {
		return nil, err
	}
	// Each change appended a line; start again with one line per entry. The
	// audit trail is only ever added to.
	if err := errors.Join(rewrite(s.path("alerts.ndjson"), s.alerts), rewrite(s.path("actions.ndjson"), s.actions)); err != nil {
		return nil, err
	}
	for _, name := range []string{"alerts.ndjson", "actions.ndjson", "audit.ndjson"} {
		if err := s.open(name); err != nil {
			s.Close()
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) open(name string) error {
	f, err := os.OpenFile(s.path(name), os.O_APPEND|os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	s.files[name] = f
	// End a line that a crash cut short, or the next entry is lost with it.
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return err
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, info.Size()-1); err != nil {
		return err
	}
	if last[0] != '\n' {
		_, err = f.WriteString("\n")
	}
	return err
}

func (s *Store) path(name string) string { return filepath.Join(s.dir, name) }

func trim(list []Audit) []Audit { return list[max(0, len(list)-maxAudit):] }

func load[T any](path string, add func(*T)) error {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	for r := bufio.NewReader(f); ; {
		line, err := r.ReadBytes('\n')
		v := new(T)
		if json.Unmarshal(line, v) == nil { // a crash can cut the last line short
			add(v)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
}

func rewrite[T any](path string, t table[T]) error {
	tmp, err := os.OpenFile(path+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(tmp)
	enc := json.NewEncoder(w)
	for _, id := range t.order {
		if err := enc.Encode(t.byID[id]); err != nil {
			tmp.Close()
			return err
		}
	}
	if err := errors.Join(w.Flush(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func (s *Store) write(name string, v any) error {
	f := s.files[name]
	if f == nil {
		return nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if _, err = f.Write(append(data, '\n')); err != nil {
		return err
	}
	s.lines[name]++
	return nil
}

// compact writes a file anew once most of its lines are outdated.
func compact[T any](s *Store, name string, t table[T]) error {
	if s.files[name] == nil || s.lines[name] < max(maxLines, 2*len(t.order)) {
		return nil
	}
	s.lines[name] = 0
	s.files[name].Close() // Windows cannot replace an open file
	delete(s.files, name)
	return errors.Join(rewrite(s.path(name), t), s.open(name))
}

func (s *Store) writeAlert(a *Alert) error {
	s.alerts.put(a.ID, a, maxAlerts, nil)
	return errors.Join(s.write("alerts.ndjson", a), compact(s, "alerts.ndjson", s.alerts))
}

// Close closes the files.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for _, f := range s.files {
		if f != nil {
			errs = append(errs, f.Close())
		}
	}
	s.files = nil
	return errors.Join(errs...)
}

// PutAlert adds an alert or replaces an earlier version of it.
func (s *Store) PutAlert(a *alert.Alert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	entry := &Alert{Alert: a, Status: "open", Updated: &now}
	if a.Closed {
		entry.Status = "closed"
	}
	if old := s.alerts.byID[a.ID]; old != nil {
		entry.Acknowledged = old.Acknowledged
	}
	return s.writeAlert(entry)
}

// Alert returns one alert.
func (s *Store) Alert(id string) (*Alert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.alerts.byID[id]; a != nil {
		return a, nil
	}
	return nil, ErrNotFound
}

// Alerts returns the newest alerts that keep accepts, newest first.
func (s *Store) Alerts(limit int, keep func(*Alert) bool) []*Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	return newest(s.alerts, limit, keep)
}

func newest[T any](t table[T], limit int, keep func(T) bool) []T {
	out := []T{}
	for _, id := range slices.Backward(t.order) {
		if len(out) == limit {
			break
		}
		if v := t.byID[id]; keep == nil || keep(v) {
			out = append(out, v)
		}
	}
	return out
}

// Acknowledge marks an alert as seen.
func (s *Store) Acknowledge(id string, ack Ack) (*Alert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.alerts.byID[id]
	if old == nil {
		return nil, ErrNotFound
	}
	entry := *old // readers may still hold the old version
	entry.Acknowledged = &ack
	return &entry, s.writeAlert(&entry)
}

// PutAction adds an action or replaces an earlier version of it.
func (s *Store) PutAction(a Action) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.actions.put(a.ID, &a, maxActions, inPlace)
	return errors.Join(s.write("actions.ndjson", &a), compact(s, "actions.ndjson", s.actions))
}

// Actions returns the newest actions that keep accepts, newest first.
func (s *Store) Actions(limit int, keep func(*Action) bool) []*Action {
	s.mu.Lock()
	defer s.mu.Unlock()
	return newest(s.actions, limit, keep)
}

// Record adds to the audit trail.
func (s *Store) Record(actor, event, target, detail string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := Audit{Time: time.Now().UTC(), Actor: actor, Event: event, Target: target, Detail: detail}
	s.audit = trim(append(s.audit, entry))
	return s.write("audit.ndjson", entry)
}

// AuditTrail returns the newest entries, newest first.
func (s *Store) AuditTrail(limit int) []Audit {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.audit[max(0, len(s.audit)-limit):])
	slices.Reverse(out)
	return out
}

// Positions returns the saved reading positions by path.
func (s *Store) Positions() map[string]*ingest.Position {
	out := make(map[string]*ingest.Position)
	if s.dir != "" {
		if data, err := os.ReadFile(s.path("positions.json")); err == nil {
			json.Unmarshal(data, &out) // a damaged file means starting at the end
		}
	}
	return out
}

// SavePositions replaces the saved reading positions.
func (s *Store) SavePositions(p map[string]*ingest.Position) error {
	if s.dir == "" {
		return nil
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.path("positions.json.tmp"), data, 0o600); err != nil {
		return err
	}
	return os.Rename(s.path("positions.json.tmp"), s.path("positions.json"))
}
