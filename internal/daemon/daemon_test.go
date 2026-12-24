package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	spec "github.com/H4xor-hash/Ammit/api"
	"github.com/H4xor-hash/Ammit/internal/config"
	"github.com/H4xor-hash/Ammit/internal/detect"
	"github.com/H4xor-hash/Ammit/internal/notify"
	"github.com/H4xor-hash/Ammit/rules"
)

type buffer struct {
	sync.Mutex
	bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.Lock()
	defer b.Unlock()
	return b.Buffer.Write(p)
}

func (b *buffer) String() string {
	b.Lock()
	defer b.Unlock()
	return b.Buffer.String()
}

type running struct {
	t     *testing.T
	base  string
	token string
	out   *buffer
	stop  func()
}

func start(t *testing.T, yamlText string) *running {
	t.Helper()
	cfg, err := config.Parse([]byte(yamlText))
	if err != nil {
		t.Fatal(err)
	}
	active, err := detect.Load(rules.FS, "indicators")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{t: t, out: &buffer{}}
	ready, done := make(chan net.Addr, 1), make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{Config: cfg, Rules: active, Version: "test", Stdout: r.out, Log: t.Logf,
			RulesJSON: func() ([]byte, error) { return []byte(`{"rules":[]}`), nil }, Ready: func(a net.Addr) { ready <- a }})
	}()
	select {
	case addr := <-ready:
		if addr != nil {
			r.base = "http://" + addr.String()
		}
	case err := <-done:
		t.Fatal(err)
	}
	r.stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(r.stop)
	return r
}

// call makes an API request, checks the status and returns the decoded body.
func (r *running) call(status int, method, path, body string) map[string]any {
	r.t.Helper()
	req, err := http.NewRequest(method, r.base+path, strings.NewReader(body))
	if err != nil {
		r.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != status {
		r.t.Fatalf("%s %s: %d %s, want %d", method, path, resp.StatusCode, data, status)
	}
	var out map[string]any
	if json.Unmarshal(data, &out) != nil && status < 300 && !strings.HasSuffix(path, ".yaml") {
		r.t.Fatalf("%s %s: not JSON: %s", method, path, data)
	}
	return out
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func line(ip, agent string) string {
	return fmt.Sprintf("%s - - [%s] \"GET / HTTP/1.1\" 200 5 \"-\" \"%s\"\n", ip, time.Now().UTC().Format("02/Jan/2006:15:04:05 -0700"), agent)
}

func appendTo(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.WriteString(text)
}

func TestLogToWebhookAndAPI(t *testing.T) {
	var mu sync.Mutex
	var got []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get(notify.HeaderSignature) == "" {
			t.Error("unsigned webhook")
		}
		got = append(got, r.Header.Get(notify.HeaderEvent)+" "+string(data))
	}))
	defer hook.Close()
	t.Setenv("HOOK_SECRET", "s3cret")
	dir := t.TempDir()
	log, state := filepath.Join(dir, "access.log"), filepath.Join(dir, "state")
	appendTo(t, log, line("192.0.2.99", "norma/0.4")) // old entry: must not alert
	conf := fmt.Sprintf(`
version: 1
state_dir: %q
sources: [{name: web, path: %q}]
api: {enabled: true, listen: "127.0.0.1:0"}
notify:
  min_attribution: artex-likely
  webhooks: [{name: soar, url: %q, secret: "env:HOOK_SECRET"}]
response: {enabled: true, automatic: {enabled: true}}
output: {format: json}
`, state, log, hook.URL)
	r := start(t, conf)
	token, err := os.ReadFile(filepath.Join(state, "api-token"))
	if err != nil {
		t.Fatal(err)
	}
	r.token = strings.TrimSpace(string(token))
	time.Sleep(50 * time.Millisecond) // let the reader reach the end of the file
	appendTo(t, log, line("192.0.2.1", "sqlmap/1.9")+line("192.0.2.2", "Mozilla/5.0"))

	var alerts []any
	list := func(query string) []any { return r.call(200, "GET", "/api/v1/alerts"+query, "")["alerts"].([]any) }
	eventually(t, "the first alert", func() bool { alerts = list(""); return len(alerts) == 1 })
	first := alerts[0].(map[string]any)
	if first["src_ip"] != "192.0.2.1" || first["status"] != "open" {
		t.Errorf("alert = %v", first)
	}
	id := first["id"].(string)
	r.call(200, "POST", "/api/v1/alerts/"+id+"/ack", `{"by":"me","note":"seen"}`)

	// The same client turns out to be ARTEX: same alert, new version.
	appendTo(t, log, line("192.0.2.1", "norma/0.4"))
	eventually(t, "the update", func() bool { return len(list("?min_attribution=artex-confirmed&acknowledged=true")) == 1 })
	eventually(t, "the automatic dry-run block", func() bool {
		return len(r.call(200, "GET", "/api/v1/actions?state=active", "")["actions"].([]any)) == 1
	})
	r.stop()

	mu.Lock()
	if len(got) != 1 || !strings.HasPrefix(got[0], "alert ") || !strings.Contains(got[0], id) {
		t.Errorf("webhook got %q", got)
	}
	mu.Unlock()
	if out := r.out.String(); strings.Count(out, "\n") != 2 {
		t.Errorf("output = %q", out)
	}

	// What happens while the program is off is read after a restart.
	appendTo(t, log, line("192.0.2.3", "norma/0.4"))
	r2 := start(t, conf)
	r2.token = r.token
	eventually(t, "the alert from the pause", func() bool {
		return len(r2.call(200, "GET", "/api/v1/alerts", "")["alerts"].([]any)) == 2
	})
	old := r2.call(200, "GET", "/api/v1/alerts/"+id, "")
	if old["status"] != "closed" || old["acknowledged"] == nil {
		t.Errorf("alert after restart = %v", old)
	}
	var events []string
	for _, e := range r2.call(200, "GET", "/api/v1/audit", "")["audit"].([]any) {
		events = append(events, e.(map[string]any)["event"].(string))
	}
	for _, want := range []string{"alert acknowledged", "block (dry run)", "unblock (dry run)"} {
		if !slices.Contains(events, want) {
			t.Errorf("audit trail %q lacks %q", events, want)
		}
	}
}

func TestAPI(t *testing.T) {
	const token = "0123456789abcdef-test"
	t.Setenv("API_TOKEN", token)
	r := start(t, `{version: 1, api: {enabled: true, listen: "127.0.0.1:0", token: "env:API_TOKEN", scan_targets: [127.0.0.0/8]}, response: {enabled: true}}`)
	r.call(200, "GET", "/api/v1/health", "")
	for _, wrong := range []string{"", "x", token + "x"} {
		r.token = wrong
		r.call(401, "GET", "/api/v1/alerts", "")
		r.call(401, "GET", "/nowhere", "")
	}
	r.token = token

	counts := r.call(200, "POST", "/api/v1/events?format=combined", line("192.0.2.1", "norma/0.4")+"junk\n")
	if counts["accepted"] != 1.0 || counts["unreadable"] != 1.0 {
		t.Errorf("counts = %v", counts)
	}
	eventually(t, "the pushed alert", func() bool {
		return len(r.call(200, "GET", "/api/v1/alerts?src_ip=192.0.2.1", "")["alerts"].([]any)) == 1
	})
	r.call(400, "POST", "/api/v1/events?format=nope", "x")
	r.call(413, "POST", "/api/v1/events", strings.Repeat(strings.Repeat("x", 1000)+"\n", 11<<10))
	for _, q := range []string{"limit=0", "limit=x", "since=today", "min_attribution=x", "acknowledged=x"} {
		r.call(400, "GET", "/api/v1/alerts?"+q, "")
	}
	r.call(404, "GET", "/api/v1/alerts/none", "")
	r.call(404, "POST", "/api/v1/alerts/none/ack", "")
	r.call(404, "DELETE", "/api/v1/alerts", "")

	a := r.call(201, "POST", "/api/v1/actions", `{"ip":"192.0.2.1","duration":"30m","reason":"test"}`)
	if a["dry_run"] != true || a["state"] != "active" {
		t.Errorf("action = %v", a)
	}
	if b := r.call(200, "POST", "/api/v1/actions/"+a["id"].(string)+"/revert", ""); b["state"] != "reverted" {
		t.Errorf("reverted = %v", b)
	}
	r.call(403, "POST", "/api/v1/actions", `{"ip":"127.0.0.1"}`)
	r.call(403, "POST", "/api/v1/actions", `{"ip":"192.0.2.1","duration":"1000h"}`)
	r.call(400, "POST", "/api/v1/actions", `{"ip":"192.0.2.1","duraton":"1h"}`)
	r.call(400, "POST", "/api/v1/actions", `{"ip":"192.0.2.1","duration":"soon"}`)
	r.call(404, "POST", "/api/v1/actions/none/revert", "")
	r.call(400, "GET", "/api/v1/actions?state=x", "")

	r.call(400, "POST", "/api/v1/scans", `{"kind":"disk"}`)
	r.call(400, "POST", "/api/v1/scans", `{"kind":"net","targets":["host.example"]}`)
	r.call(403, "POST", "/api/v1/scans", `{"kind":"net","targets":["192.0.2.1"]}`)
	r.call(403, "POST", "/api/v1/scans", `{"kind":"net","targets":["126.0.0.0/7"]}`)
	scan := r.call(202, "POST", "/api/v1/scans", `{"kind":"net","targets":["127.0.0.1"],"port":1}`)
	eventually(t, "the scan", func() bool {
		return r.call(200, "GET", "/api/v1/scans/"+scan["id"].(string), "")["state"] == "done"
	})
	r.call(404, "GET", "/api/v1/scans/none", "")
	for _, path := range []string{"status", "rules", "scans", "audit", "openapi.yaml"} {
		r.call(200, "GET", "/api/v1/"+path, "")
	}
}

// Every path in the OpenAPI document must exist, and the docs must name it.
func TestOpenAPIMatches(t *testing.T) {
	t.Setenv("API_TOKEN", "0123456789abcdef-test")
	r := start(t, `{version: 1, api: {enabled: true, listen: "127.0.0.1:0", token: "env:API_TOKEN"}}`)
	r.token = "0123456789abcdef-test"
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(spec.Spec, &doc); err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile("../../docs/api.md")
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("../api/api.go")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for path, methods := range doc.Paths {
		for method := range methods {
			route := strings.ToUpper(method) + " " + path
			documented[route] = true
			if !strings.Contains(string(source), `"`+route+`"`) {
				t.Errorf("%s is in openapi.yaml but not in the program", route)
			}
			if !strings.Contains(string(page), "`"+route+"`") {
				t.Errorf("%s is missing from docs/api.md", route)
			}
		}
	}
	for _, m := range regexp.MustCompile(`"((?:GET|POST) /api/v1/[^"]+)"`).FindAllStringSubmatch(string(source), -1) {
		if !documented[m[1]] {
			t.Errorf("%s is missing from openapi.yaml", m[1])
		}
	}
}

func TestAPINeedsToken(t *testing.T) {
	cfg, err := config.Parse([]byte(`{version: 1, api: {enabled: true, listen: "127.0.0.1:0"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), Options{Config: cfg, Stdout: io.Discard, Log: t.Logf}); err == nil || !strings.Contains(err.Error(), "token") {
		t.Errorf("error = %v", err)
	}
}

// Stopping must not lose lines that were read but not yet checked.
func TestStopAndGoLosesNothing(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "access.log")
	const clients = 3000
	var text strings.Builder
	for i := range clients {
		text.WriteString(line(fmt.Sprintf("10.0.%d.%d", i/250, i%250+1), "norma/0.4"))
	}
	appendTo(t, log, "")
	conf := fmt.Sprintf("version: 1\nstate_dir: %q\nsources: [{name: web, path: %q}]\noutput: {format: json}\n", filepath.Join(dir, "state"), log)
	r := start(t, conf)
	time.Sleep(50 * time.Millisecond)
	r.stop()
	appendTo(t, log, text.String())
	seen := map[string]bool{}
	address := regexp.MustCompile(`"src_ip":"([^"]+)"`)
	for range 20 {
		r := start(t, conf)
		time.Sleep(20 * time.Millisecond)
		r.stop()
		for _, m := range address.FindAllStringSubmatch(r.out.String(), -1) {
			seen[m[1]] = true
		}
		if len(seen) == clients {
			return
		}
	}
	t.Errorf("%d of %d clients raised an alert", len(seen), clients)
}

// A blocking webhook that does not answer must not stop detection.
func TestSlowResponseDoesNotStopDetection(t *testing.T) {
	release := make(chan struct{})
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer hook.Close()
	defer close(release)
	log := filepath.Join(t.TempDir(), "access.log")
	appendTo(t, log, "")
	// Blocks go only to this webhook, so no firewall is touched.
	r := start(t, fmt.Sprintf(`
version: 1
sources: [{name: web, path: %q}]
output: {format: json}
response: {enabled: true, dry_run: false, webhooks: [{name: edge, url: %q}], automatic: {enabled: true, via: edge}}
`, log, hook.URL))
	time.Sleep(50 * time.Millisecond)
	for i := range 3 {
		appendTo(t, log, line(fmt.Sprintf("192.0.2.%d", i+1), "norma/0.4"))
	}
	eventually(t, "all alerts", func() bool { return strings.Count(r.out.String(), "\n") == 3 })
}
