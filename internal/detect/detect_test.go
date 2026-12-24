package detect

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"

	"github.com/H4xor-hash/Ammit/internal/alert"
	"github.com/H4xor-hash/Ammit/internal/event"
	"github.com/H4xor-hash/Ammit/rules"
)

var t0 = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

func shipped(t testing.TB) []*Rule {
	t.Helper()
	rs, err := Load(rules.FS, "indicators")
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func req(at time.Duration, ip, uri, ua string) *event.Event {
	e := &event.Event{Time: t0.Add(at), SrcIP: ip, Method: "GET", UserAgent: ua}
	e.SetURI(uri)
	return e
}

func run(t *testing.T, opts Options, evs ...*event.Event) []*alert.Alert {
	t.Helper()
	e := NewEngine(shipped(t), opts)
	var out []*alert.Alert
	for _, ev := range evs {
		out = append(out, e.Process(ev)...)
	}
	return append(out, e.Flush()...)
}

func TestShippedRules(t *testing.T) {
	const ip = "192.0.2.1"
	header := req(0, ip, "/", "x")
	header.SetHeader("X-ARTEX-Replay-Nonce", "abc")
	emptyHeader := req(0, ip, "/", "x")
	emptyHeader.SetHeader("X-ARTEX-Replay-Nonce", "")
	encoded := req(0, ip, "/", "x")
	encoded.Referer = "http://a%2eoast%2epro/"
	process := func(command string) *event.Event {
		return &event.Event{Time: t0, Computer: "web1", CommandLine: command}
	}
	tests := []struct {
		name string
		evs  []*event.Event
		rule string // empty: no alert expected
		attr Attribution
	}{
		{"webfetch", []*event.Event{req(0, ip, "/", "norma/0.4")}, "AX-1001", ArtexConfirmed},
		{"other norma", []*event.Event{req(0, ip, "/", "norma/0.5")}, "AX-1002", ArtexLikely},
		{"norma lookalike", []*event.Event{req(0, ip, "/", "norma/0.4 (compatible)")}, "", ""},
		{"recon", []*event.Event{req(0, ip, "/", "Mozilla/5.0 (spa-api-recon)")}, "AX-1003", ArtexConfirmed},
		{"spider", []*event.Event{req(0, ip, "/", "Mozilla/5.0 (spa-api-recon spider)")}, "AX-1003", ArtexConfirmed},
		{"label", []*event.Event{req(0, ip, "/", "ARTEX-Assessment/1.0")}, "AX-1004", ArtexConfirmed},
		{"label with ref", []*event.Event{req(0, ip, "/", "ARTEX-Assessment/1.0 (engagement=Q4.web_1-a)")}, "AX-1004", ArtexConfirmed},
		{"nonce header", []*event.Event{header}, "AX-1005", ArtexConfirmed},
		{"exec helper", []*event.Event{process("/opt/x __artex-exec-drop 10001 10001 -- bash -c id")}, "AX-1008", ArtexConfirmed},
		{"search for the helper", []*event.Event{process("grep __artex-exec-drop file")}, "", ""},
		{"proxy marker", []*event.Event{process("curl -x http://artex-pace:artex-pace@127.0.0.1:8788 http://x/")}, "AX-1009", ArtexConfirmed},
		{"paramiko alone", []*event.Event{{Time: t0, SrcIP: ip, SSHClient: "paramiko_3.5.0"}}, "", ""},
		{"ffuf", []*event.Event{req(0, ip, "/", "Fuzz Faster U Fool v2.3.0")}, "AX-2001", AutomatedTooling},
		{"sqlmap", []*event.Event{req(0, ip, "/", "sqlmap/1.9.9#stable (https://sqlmap.org)")}, "AX-2002", AutomatedTooling},
		{"union", []*event.Event{req(0, ip, "/?q=1%20UNION%20ALL%20SELECT%20NULL,NULL", "x")}, "AX-2003", AutomatedTooling},
		{"boolean", []*event.Event{req(0, ip, "/?q=1+AND+8112%3D8112", "x")}, "AX-2003", AutomatedTooling},
		{"nse", []*event.Event{req(0, ip, "/", "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)")}, "AX-2004", AutomatedTooling},
		{"trinity", []*event.Event{req(0, ip, "/nice%20ports%2C/Tri%6Eity.txt%2ebak", "")}, "AX-2005", AutomatedTooling},
		{"hydra", []*event.Event{req(0, ip, "/", "Mozilla/5.0 (Hydra)")}, "AX-2006", AutomatedTooling},
		{"oast", []*event.Event{req(0, ip, "/?u=http://abc.oast.fun/", "x")}, "AX-2007", AutomatedTooling},
		{"generic clients stay quiet", []*event.Event{
			req(0, ip, "/", "curl/8.0"), req(1, ip, "/", "Go-http-client/1.1"), req(2, ip, "/", "HeadlessChrome/140"),
		}, "", ""},
		{"both spellings", []*event.Event{
			req(0, ip, "/api/v1/enrolment", "x"), req(time.Minute, ip, "/api/v1/enrollment", "x"),
		}, "AX-1007", ArtexLikely},
		{"spellings in untidy paths", []*event.Event{
			req(0, ip, "//api/v1/enrolment/", "x"), req(time.Minute, ip, "/API/./v1/enrollment", "x"),
		}, "AX-1007", ArtexLikely},
		{"norma development build", []*event.Event{req(0, ip, "/", "norma/v0.5-rc1")}, "AX-1002", ArtexLikely},
		{"nonce header without value", []*event.Event{emptyHeader}, "AX-1005", ArtexConfirmed},
		{"oast in an encoded referer", []*event.Event{encoded}, "AX-2007", AutomatedTooling},
		{"union with comments", []*event.Event{req(0, ip, "/?q=1/**/union/**/select/**/1,2", "x")}, "AX-2003", AutomatedTooling},
		{"quoted boolean", []*event.Event{req(0, ip, "/?q=1'+and+'a'='a", "x")}, "AX-2003", AutomatedTooling},
		{"waitfor", []*event.Event{req(0, ip, "/?q=1;waitfor+delay+'0:0:5'", "x")}, "AX-2003", AutomatedTooling},
		{"talk about SQL", []*event.Event{req(0, ip, "/?q=union+select+or+join+and+order+by+date", "x")}, "", ""},
		{"spellings far apart", []*event.Event{
			req(0, ip, "/api/v1/enrolment", "x"), req(11*time.Minute, ip, "/api/v1/enrollment", "x"),
		}, "", ""},
		{"one spelling", []*event.Event{
			req(0, ip, "/api/v1/enrolment", "x"), req(1, ip, "/api/v1/enrolments", "x"),
		}, "", ""},
		{"distinctive paths", []*event.Event{
			req(0, ip, "/api/v1/peers", "x"), req(1, ip, "/api/v1/edges", "x"), req(2, ip, "/api/v1/deployments", "x"),
			req(3, ip, "/api/v1/renewal-queue", "x"), req(4, ip, "/api/v1/certificates/renew", "x"),
		}, "AX-1006", ArtexLikely},
		{"same path repeated", []*event.Event{
			req(0, ip, "/api/v1/peers", "x"), req(1, ip, "/api/v1/peers", "x"), req(2, ip, "/api/v1/peers", "x"),
			req(3, ip, "/api/v1/peers", "x"), req(4, ip, "/api/v1/peers", "x"),
		}, "", ""},
	}
	const chrome = "Mozilla/5.0 Chrome/140.0.0.0"
	head := func(paths ...string) (evs []*event.Event) {
		for i, p := range paths {
			ev := req(time.Duration(i)*time.Second, ip, p, chrome)
			ev.Method = "HEAD"
			evs = append(evs, ev)
		}
		return evs
	}
	scripts := func(n int, referer string, extra ...string) (evs []*event.Event) {
		for i, p := range append([]string{"/"}, extra...) {
			evs = append(evs, req(time.Duration(i), ip, p, chrome))
		}
		for i := range n {
			ev := req(time.Second+time.Duration(i), ip, fmt.Sprintf("/a/%d.js", i), chrome)
			ev.Referer = referer
			evs = append(evs, ev)
		}
		return evs
	}
	tools := func(gap time.Duration, agents ...string) (evs []*event.Event) {
		for i, ua := range agents {
			evs = append(evs, req(time.Duration(i)*gap, ip, "/", ua))
		}
		return evs
	}
	generic := []string{"curl/8.0", "Go-http-client/1.1", "python-requests/2", "HeadlessChrome/140"}
	tests = append(tests, []struct {
		name string
		evs  []*event.Event
		rule string
		attr Attribution
	}{
		{"task start", head("/login", "/signup", "/app", "/docs"), "AX-3001", ArtexLikely},
		{"task start after another HEAD", head("/", "/login", "/login", "/signup", "/app", "/docs"), "AX-3001", ArtexLikely},
		{"written out of order", func() []*event.Event {
			evs := head("/login", "/signup", "/app", "/docs")
			return []*event.Event{evs[2], evs[0], evs[3], evs[1]}
		}(), "AX-3001", ArtexLikely},
		{"redirects in between", head("/login", "/login/x", "/signup", "/sso", "/app", "/docs"), "AX-3001", ArtexLikely},
		{"every request logged twice", head("/login", "/login", "/signup", "/signup", "/app", "/app", "/docs", "/docs"), "AX-3001", ArtexLikely},
		{"double slashes and capitals", head("//login", "/Signup/", "/./app", "/docs"), "AX-3001", ArtexLikely},
		{"other order", head("/signup", "/login", "/app", "/docs"), "", ""},
		{"one missing", head("/login", "/signup", "/docs"), "", ""},
		{"four tools", tools(time.Minute, generic...), "AX-3002", AutomatedTooling},
		{"four tools over hours", tools(15*time.Minute, generic...), "", ""},
		{"three tools", tools(time.Minute, generic[:3]...), "", ""},
		{"scripts only", scripts(15, ""), "AX-3003", AutomatedTooling},
		{"page written after its scripts", func() []*event.Event {
			evs := scripts(15, "")
			return append(evs[1:], evs[0])
		}(), "AX-3003", AutomatedTooling},
		{"older page written after the page", func() []*event.Event {
			evs := scripts(15, "")
			old := req(-2*time.Minute, ip, "/old", chrome)
			return append([]*event.Event{evs[0], old}, evs[1:]...)
		}(), "AX-3003", AutomatedTooling},
		{"older image written after the style", func() []*event.Event {
			evs := scripts(15, "", "/a.css")
			old := req(-2*time.Minute, ip, "/old.png", chrome)
			return append([]*event.Event{evs[0], evs[1], old}, evs[2:]...)
		}(), "", ""},
		{"few scripts", scripts(14, ""), "", ""},
		{"browser scripts", scripts(30, "https://shop.example/"), "", ""},
		{"scripts and styles", scripts(30, "", "/a.css"), "", ""},
		{"tools and two behaviours", append(tools(time.Millisecond, generic...), scripts(15, "")...), "AX-3003", ArtexLikely},
	}...)
	covered := map[string]bool{"AX-3004": true, "AX-2008": true, "AX-2011": true, "AX-2009": true, "AX-2010": true} // weight only
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := run(t, Options{}, tt.evs...)
			if tt.rule == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected alert: %+v", got[0])
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("got %d alerts, want 1", len(got))
			}
			var ids []string
			for _, r := range got[0].Rules {
				ids = append(ids, r.ID)
			}
			if !strings.Contains(strings.Join(ids, " "), tt.rule) || got[0].Attribution != string(tt.attr) {
				t.Errorf("rules %v attribution %s, want %s %s", ids, got[0].Attribution, tt.rule, tt.attr)
			}
		})
		covered[tt.rule] = true
	}
	for _, r := range shipped(t) {
		if !covered[r.ID] {
			t.Errorf("rule %s has no test", r.ID)
		}
	}
}

func TestProcessAlertHidesArguments(t *testing.T) {
	got := run(t, Options{}, &event.Event{Time: t0, Computer: "web1", CommandLine: `"C:\Program Files\x\tool.exe" __artex-exec-drop 1 1 -- curl -u admin:hunter2`})
	if len(got) != 1 || got[0].Host != "web1" || got[0].SrcIP != "" || got[0].Rules[0].Samples[0].Program != "tool.exe" {
		t.Fatalf("alerts = %+v", got)
	}
	if data, _ := json.Marshal(got); strings.Contains(string(data), "hunter2") {
		t.Errorf("alert shows the arguments: %s", data)
	}
	if got[0].Title() != "ARTEX activity on web1" {
		t.Errorf("title = %q", got[0].Title())
	}
}

func TestPace(t *testing.T) {
	for _, tt := range []struct {
		every time.Duration
		want  bool
	}{{500 * time.Millisecond, true}, {200 * time.Millisecond, true}, {50 * time.Millisecond, true}, {300 * time.Millisecond, false}, {time.Second, false}} {
		var evs []*event.Event
		for at := time.Duration(0); at < 3*time.Minute; at += tt.every {
			evs = append(evs, req(at, "192.0.2.1", "/", "x"))
		}
		if got := run(t, Options{MinScore: 1}, evs...); (len(got) == 1) != tt.want {
			t.Errorf("a request every %v: %d alerts, want %v", tt.every, len(got), tt.want)
		}
	}
}

func TestSessions(t *testing.T) {
	const ua = "norma/0.4"
	got := run(t, Options{}, req(0, "192.0.2.1", "/", ua), req(time.Minute, "192.0.2.1", "/", ua),
		req(time.Second, "192.0.2.2", "/", ua), req(2*time.Hour, "192.0.2.1", "/", ua))
	if len(got) != 3 {
		t.Fatalf("got %d alerts, want 3 (two sessions and a second address)", len(got))
	}
	if got[0].Events != 2 || got[0].ID == got[2].ID {
		t.Errorf("first session = %+v", got[0])
	}

	got = run(t, Options{}, req(48*time.Hour, "192.0.2.1", "/", ua), req(0, "192.0.2.1", "/", ua))
	if len(got) != 2 {
		t.Errorf("older file replayed second merged into one session")
	}
}

func TestLive(t *testing.T) {
	const ip = "192.0.2.1"
	e := NewEngine(shipped(t), Options{Live: true})
	clock := time.Now() // the events are from another time, which must not matter
	e.now = func() time.Time { return clock }
	if got := e.Process(req(0, ip, "/", "curl/8.0")); len(got) != 0 {
		t.Fatalf("alert below the threshold: %+v", got[0])
	}
	first := e.Process(req(1, ip, "/", "sqlmap/1.9"))
	again := e.Process(req(2, ip, "/", "sqlmap/1.9"))
	more := e.Process(req(3, ip, "/", "norma/0.4"))
	if len(first) != 1 || len(again) != 0 || len(more) != 1 {
		t.Fatalf("got %d, %d and %d alerts, want 1, 0 and 1", len(first), len(again), len(more))
	}
	if first[0].ID != more[0].ID || more[0].Attribution != string(ArtexConfirmed) || more[0].Closed {
		t.Errorf("update = %+v", more[0])
	}
	if got := e.Expire(clock.Add(29 * time.Minute)); len(got) != 0 {
		t.Error("expired too early")
	}
	if got := e.Expire(clock.Add(31 * time.Minute)); len(got) != 1 || !got[0].Closed || got[0].ID != first[0].ID || got[0].Events != 4 {
		t.Errorf("last version = %+v", got)
	}
}

func TestActorLimit(t *testing.T) {
	got := run(t, Options{MaxActors: 1}, req(0, "192.0.2.1", "/", "norma/0.4"), req(1, "192.0.2.2", "/", "norma/0.4"))
	if len(got) != 2 {
		t.Errorf("evicted session lost: %d alerts", len(got))
	}
}

func TestLoadRejectsBadRules(t *testing.T) {
	const good = "rules: [{id: A, title: t, tier: 1, attribution: artex-likely, score: 5, severity: low, confidence: low, match: [{field: path, op: equals, values: [/x]}]}]"
	bad := map[string]string{
		"typo key":            strings.Replace(good, "title", "titel", 1),
		"bad op":              strings.Replace(good, "equals", "is", 1),
		"bad field":           strings.Replace(good, "field: path", "field: pth", 1),
		"empty behaviour":     "rules: [{id: A, title: t, tier: 3, attribution: artex-likely, score: 5, severity: low, confidence: low, behaviour: {}}]",
		"match and behaviour": strings.Replace(good, "match:", "behaviour: {script_burst: {scripts: 5, window: 1m}}, match:", 1),
		"bad level":           strings.Replace(good, "artex-likely", "certain", 1),
		"empty value":         strings.Replace(good, "[/x]", `[""]`, 1),
		"no match":            "rules: [{id: A, title: t, tier: 1, attribution: artex-likely, score: 5, severity: low, confidence: low}]",
		"duplicate id":        good + "\n---\n",
	}
	load := func(files map[string]string) error {
		fsys := fstest.MapFS{}
		for name, s := range files {
			fsys[name] = &fstest.MapFile{Data: []byte(s)}
		}
		_, err := Load(fsys, ".")
		return err
	}
	if err := load(map[string]string{"a.yaml": good}); err != nil {
		t.Fatal(err)
	}
	for name, s := range bad {
		files := map[string]string{"a.yaml": s}
		if name == "duplicate id" {
			files = map[string]string{"a.yaml": good, "b.yaml": good}
		}
		if load(files) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLiveRepeats(t *testing.T) {
	e := NewEngine(shipped(t), Options{Live: true})
	clock := time.Now()
	e.now = func() time.Time { return clock }
	e.Process(req(0, "192.0.2.1", "/", "norma/0.4"))
	clock = clock.Add(59 * time.Second)
	if got := e.Process(req(1, "192.0.2.1", "/", "norma/0.4")); len(got) != 0 {
		t.Error("repeated too early")
	}
	clock = clock.Add(time.Second)
	if got := e.Process(req(2, "192.0.2.1", "/", "norma/0.4")); len(got) != 1 || !got[0].Repeat || got[0].Events != 3 {
		t.Errorf("repeat = %+v", got)
	}
}

// What a client sends must not decide how much is kept.
func TestBoundedMemory(t *testing.T) {
	long := strings.Repeat("\u00e9", 5000)
	got := run(t, Options{}, req(0, "192.0.2.1", "/?"+long, "sqlmap/"+long))
	s := got[0].Rules[0].Samples[0]
	if len(s.URI) > maxText+3 || len(s.UserAgent) > maxText+3 || !utf8.ValidString(s.URI+s.UserAgent) {
		t.Errorf("sample has %d and %d bytes", len(s.URI), len(s.UserAgent))
	}
	e := NewEngine(shipped(t), Options{Live: true})
	for i := range 5000 {
		e.Process(req(time.Duration(i), "192.0.2.1", fmt.Sprintf("/%d.js", i), "x"))
	}
	for _, s := range e.tracker.actors["192.0.2.1"].Value.(*actor).states {
		if len(s.seen) > 100 || len(s.steps) > maxSteps {
			t.Errorf("%d values and %d steps kept", len(s.seen), len(s.steps))
		}
	}
	e.Expire(time.Now().Add(time.Hour))
	if len(e.tracker.actors) != 0 || e.tracker.recent.Len() != 0 {
		t.Error("a quiet client was not forgotten")
	}
}

func TestProgram(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/bin/curl -x a": "curl", `"C:\\Program Files\\x.exe" /p secret`: "x.exe", "nmap": "nmap", "": "", "sh\t-c\tsecret": "sh",
		`"curl -x http://u:p@h --pass hunter2`: "curl", "PROXY=http://u:p@h,PW=hunter2 curl": "",
	} {
		if got := program(in); got != want {
			t.Errorf("program(%q) = %q, want %q", in, got, want)
		}
	}
}
