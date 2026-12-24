package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/H4xor-hash/Ammit/internal/alert"
)

func TestSurvivesRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	put := func(a *alert.Alert) {
		t.Helper()
		if err := s.PutAlert(a); err != nil {
			t.Fatal(err)
		}
	}
	put(&alert.Alert{ID: "a", Score: 50})
	put(&alert.Alert{ID: "b", Score: 60})
	if _, err := s.Acknowledge("a", Ack{By: "me"}); err != nil {
		t.Fatal(err)
	}
	put(&alert.Alert{ID: "a", Score: 90, Closed: true})
	if _, err := s.Acknowledge("nope", Ack{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown alert: %v", err)
	}
	s.PutAction(Action{ID: "x", State: "active"})
	s.PutAction(Action{ID: "x", State: "reverted"})
	s.Record("api", "ack", "a", "")
	s.Close()

	// A crash can leave half a line.
	f, _ := os.OpenFile(filepath.Join(dir, "alerts.ndjson"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"id":"c","sco`)
	f.Close()

	if s, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.Record("api", "after the crash", "", "")
	got := s.Alerts(10, nil)
	if len(got) != 2 || got[0].ID != "b" || got[1].Score != 90 || got[1].Status != "closed" || got[1].Acknowledged == nil {
		t.Errorf("alerts = %+v", got)
	}
	if a := s.Actions(10, nil); len(a) != 1 || a[0].State != "reverted" {
		t.Errorf("actions = %+v", a)
	}
	if a := s.AuditTrail(10); len(a) != 2 || a[1].Event != "ack" {
		t.Errorf("audit = %+v", a)
	}
	if info, err := os.Stat(filepath.Join(dir, "alerts.ndjson")); err != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Errorf("state file mode %v, %v", info.Mode(), err)
	}
}

func TestLimit(t *testing.T) {
	s, _ := Open("")
	for i := range maxAlerts + 5 {
		s.PutAlert(&alert.Alert{ID: fmt.Sprint(i)})
	}
	if got := s.Alerts(maxAlerts*2, nil); len(got) != maxAlerts || got[len(got)-1].ID != "5" {
		t.Errorf("%d alerts, oldest %s", len(got), got[len(got)-1].ID)
	}
}

func TestDamagedAndHugeLines(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "audit.ndjson"), []byte(`{"event":"one"}`+"\n"+`{"event":"cut`), 0o600)
	os.WriteFile(filepath.Join(dir, "alerts.ndjson"), []byte(`{"id":"`+strings.Repeat("x", 20<<20)+"\"}\n"+`{"id":"b"}`+"\n"), 0o600)
	for i, want := range []int{1, 2} {
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(s.AuditTrail(10)); got != want {
			t.Errorf("start %d: %d audit entries, want %d", i, got, want)
		}
		s.Record("system", "two", "", "")
		s.Close()
	}
}

func TestActiveBlocksAreNeverForgotten(t *testing.T) {
	s, _ := Open("")
	s.PutAction(Action{ID: "first", State: "active"})
	for i := range maxActions + 5 {
		s.PutAction(Action{ID: fmt.Sprint(i), State: "reverted"})
	}
	got := s.Actions(-1, nil)
	if len(got) != maxActions || got[len(got)-1].ID != "first" {
		t.Errorf("%d actions, oldest %+v", len(got), got[len(got)-1])
	}
}

func TestFilesStaySmall(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxLines + 10 {
		if err := s.PutAlert(&alert.Alert{ID: "a", Score: i % 100}); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	data, _ := os.ReadFile(filepath.Join(dir, "alerts.ndjson"))
	if n := strings.Count(string(data), "\n"); n != 11 {
		t.Errorf("%d lines", n)
	}
}
