package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/H4xor-hash/Ammit/internal/alert"
	"github.com/H4xor-hash/Ammit/internal/hostscan"
)

func sample() *alert.Alert {
	ts := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	return &alert.Alert{
		ID: "abc", SrcIP: "192.0.2.1", Attribution: "artex-confirmed", Score: 100, Severity: "high",
		Confidence: "high", FirstSeen: ts, LastSeen: ts, Events: 1,
		Rules: []alert.RuleMatch{{
			ID: "AX-1", Title: "Rule", Tier: 1, Score: 100, Count: 1,
			Attack:  []alert.Technique{{ID: "T1595.003", Name: "Wordlist Scanning", TacticID: "TA0043", TacticName: "Reconnaissance"}},
			Samples: []alert.Sample{{Time: ts, Method: "GET", URI: "/a\x1b[2J", Status: 200, UserAgent: "x\ny"}},
		}},
	}
}

func render(t *testing.T, format string, a *alert.Alert) string {
	t.Helper()
	var buf bytes.Buffer
	w, err := New(&buf, format, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(a); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestTextIsTerminalSafe(t *testing.T) {
	out := render(t, "text", sample())
	if strings.Contains(out, "\x1b") || strings.Contains(out, "x\ny") {
		t.Errorf("raw control characters in %q", out)
	}
}

func TestMachineFormatsAreOneLine(t *testing.T) {
	for _, format := range []string{"json", "ocsf", "ecs"} {
		if out := render(t, format, sample()); strings.Count(out, "\n") != 1 || !json.Valid([]byte(out)) {
			t.Errorf("%s output is not one JSON line: %q", format, out)
		}
	}
}

func TestOCSFRequiredFields(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(render(t, "ocsf", sample())), &doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"activity_id", "category_uid", "class_uid", "type_uid", "time", "severity_id", "metadata", "finding_info"} {
		if doc[key] == nil {
			t.Errorf("missing %s", key)
		}
	}
	if doc["class_uid"].(float64)*100+doc["activity_id"].(float64) != doc["type_uid"].(float64) {
		t.Error("type_uid does not equal class_uid*100 + activity_id")
	}
	if doc["finding_info"].(map[string]any)["uid"] != "abc" {
		t.Error("finding_info.uid is not the alert id")
	}
}

func TestECSOmitsInvalidIP(t *testing.T) {
	a := sample()
	a.SrcIP = "unknown"
	var doc struct{ Source map[string]string }
	if err := json.Unmarshal([]byte(render(t, "ecs", a)), &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc.Source["ip"]; ok || doc.Source["address"] != "unknown" {
		t.Errorf("source = %v", doc.Source)
	}
}

func TestReportFormats(t *testing.T) {
	r := &hostscan.Report{ID: "abc", Kind: "host", Host: "h", OS: "darwin", Verdict: hostscan.Confirmed,
		Findings: []hostscan.Finding{{ID: "AX-5001", Title: "Program", Level: hostscan.Confirmed, Target: "/x\x1b[2J", Detail: "d"}}}
	empty := &hostscan.Report{Kind: "net", Host: "h", Verdict: hostscan.None}
	for format, emptyLines := range map[string]int{"text": 3, "json": 1, "ocsf": 0, "ecs": 0, "cef": 0} {
		var buf bytes.Buffer
		w, err := New(&buf, format, "test")
		if err != nil {
			t.Fatal(err)
		}
		if err := w.WriteReport(r); err != nil {
			t.Fatal(err)
		}
		if out := buf.String(); strings.Contains(out, "\x1b") || !strings.Contains(out, "AX-5001") {
			t.Errorf("%s: %q", format, out)
		} else if format != "text" && format != "cef" && (strings.Count(out, "\n") != 1 || !json.Valid(buf.Bytes())) {
			t.Errorf("%s is not one JSON line: %q", format, out)
		}
		buf.Reset()
		if err := w.WriteReport(empty); err != nil || strings.Count(buf.String(), "\n") != emptyLines {
			t.Errorf("%s without findings: %q, %v", format, buf.String(), err)
		}
	}
}

func TestCEFEscapes(t *testing.T) {
	a := sample()
	a.Rules[0].Samples[0].UserAgent = "a=b\nCEF:0|x"
	a.Rules[0].Samples[0].URI = `/\x`
	got := render(t, "cef", a)
	want := `CEF:0|Ammit|Ammit|test|AX-1|ARTEX activity from 192.0.2.1|8|externalId=abc src=192.0.2.1 `
	if !strings.HasPrefix(got, want) || strings.Count(got, "\n") != 1 ||
		!strings.Contains(got, `request=/\\x requestClientApplication=a\=b\nCEF:0|x`) {
		t.Errorf("got %s", got)
	}
}
