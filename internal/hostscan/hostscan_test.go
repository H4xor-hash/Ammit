package hostscan

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const secret = "do-not-print-this-secret-value-1"

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fake(roots ...string) system {
	return system{
		hostname: "test", goos: "linux", roots: roots,
		processes: func(context.Context) ([]process, error) { return nil, nil },
		run:       func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("not installed") },
	}
}

func scanFake(t *testing.T, sys system) *Report {
	t.Helper()
	r, err := scan(context.Background(), sys, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// found returns the details per indicator and fails if a secret leaked.
func found(t *testing.T, r *Report) map[string][]string {
	t.Helper()
	if data, _ := json.Marshal(r); strings.Contains(string(data), secret) {
		t.Errorf("report holds a secret: %s", data)
	}
	got := map[string][]string{}
	for _, f := range r.Findings {
		got[f.ID] = append(got[f.ID], f.Target)
	}
	return got
}

// only fails unless exactly these indicators were found.
func only(t *testing.T, r *Report, verdict Level, ids ...string) {
	t.Helper()
	got := found(t, r)
	for _, id := range ids {
		if got[id] == nil {
			t.Errorf("%s not found", id)
		}
	}
	if len(got) != len(ids) || r.Verdict != verdict {
		t.Errorf("found %v with verdict %s, want %v with %s", got, r.Verdict, ids, verdict)
	}
}

func TestFileSigns(t *testing.T) {
	skills := func(dir string, names ...string) {
		for _, n := range names {
			write(t, filepath.Join(dir, n, "SKILL.md"), "x")
		}
	}
	tests := []struct {
		name    string
		make    func(dir string)
		verdict Level
		ids     []string
	}{
		{"traffic store", func(d string) {
			write(t, d+"/x/traffic/_ca/mitmproxy-ca.pem", secret)
			write(t, d+"/x/traffic/_index/index.sqlite", "")
		}, Confirmed, []string{"AX-5003"}},
		{"index with tables", func(d string) {
			write(t, d+"/traffic/_index/index.sqlite", "SQLite format 3\x00 CREATE TABLE exchange_rewrites CREATE TABLE raw_tcp_streams")
		}, Confirmed, []string{"AX-5003"}},
		{"other index", func(d string) { write(t, d+"/traffic/_index/index.sqlite", "SQLite format 3\x00") }, None, nil},
		{"plain mitmproxy", func(d string) { write(t, d+"/.mitmproxy/mitmproxy-ca.pem", secret) }, None, nil},
		{"archive", func(d string) { write(t, d+"/artex-1.2.3-linux-amd64.zip", "") }, Weak, []string{"AX-5002"}},
		{"name only", func(d string) { write(t, d+"/artex", "#!/bin/sh") }, Weak, []string{"AX-5002"}},
		{"source", func(d string) { write(t, d+"/go.mod", "module github.com/Autumn-27/artex\n") }, Probable, []string{"AX-5004"}},
		{"source of a user of it", func(d string) {
			write(t, d+"/go.mod", "module example.org/x\nrequire github.com/Autumn-27/artex v1.0.0\n")
		}, None, nil},
		{"config", func(d string) {
			write(t, d+"/config.json", `{"database":{"password":"`+secret+`"},"skill_dir":"x","task_user_agents":{}}`)
		}, Probable, []string{"AX-5005"}},
		{"other config", func(d string) { write(t, d+"/config.json", `{"database":{}}`) }, None, nil},
		{"skills", func(d string) { skills(d, "bbot-recon", "php2shell", "scopesentry", "codeaudit") }, Probable, []string{"AX-5006"}},
		{"few skills", func(d string) { skills(d, "bbot-recon", "codeaudit") }, None, nil},
		{"keys", func(d string) { write(t, d+"/jwt.key", secret); write(t, d+"/secret.key", strings.Repeat("a", 45)) }, Weak, []string{"AX-5007"}},
		{"other keys", func(d string) { write(t, d+"/jwt.key", "short"); write(t, d+"/secret.key", "short") }, None, nil},
		{"temp folder", func(d string) { write(t, d+"/artex-exec-123/bash", "") }, Weak, []string{"AX-5008"}},
		{"extension folder", func(d string) { write(t, d+"/ext/manifest.json", `{"name":"ARTEX Traffic Capture"}`) }, Probable, []string{"AX-5010"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.make(dir)
			only(t, scanFake(t, fake(dir)), tt.verdict, tt.ids...)
		})
	}
}

func TestRenamedProgram(t *testing.T) {
	dir := t.TempDir()
	write(t, dir+"/src/go.mod", "module github.com/Autumn-27/artex\n\ngo 1.21\n")
	// Padding stands in for the embedded console, which makes the real one large.
	write(t, dir+"/src/cmd/artex/main.go", "package main\n\nimport _ \"embed\"\n\n//go:embed pad\nvar pad string\n\nfunc main() { println(len(pad)) }\n")
	write(t, dir+"/src/cmd/artex/pad", strings.Repeat("x", minProgram))
	bin := filepath.Join(dir, "bin", "updater.exe")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", bin, "./cmd/artex")
	cmd.Dir = dir + "/src"
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	only(t, scanFake(t, fake(filepath.Join(dir, "bin"))), Confirmed, "AX-5001")

	sys := fake()
	sys.processes = func(context.Context) ([]process, error) {
		return []process{{pid: 1 << 30, name: "updater", exe: bin, args: "updater"}}, nil
	}
	only(t, scanFake(t, sys), Confirmed, "AX-5011")
}

func TestProcesses(t *testing.T) {
	tests := []struct {
		name    string
		p       process
		verdict Level
		ids     []string
	}{
		{"drop argument", process{name: "bash", args: "/x/helper __artex-exec-drop 10001 10001 -- id " + secret}, Confirmed, []string{"AX-5011"}},
		{"someone searching for it", process{name: "grep", args: "grep __artex-exec-drop notes.txt"}, None, nil},
		{"proxy environment", process{name: "curl", args: "curl", env: []string{"HTTP_PROXY=http://artex-pace:artex-pace@127.0.0.1:8788", "TOKEN=" + secret}}, Confirmed, []string{"AX-5011"}},
		{"name", process{name: "artex", args: "./artex -token " + secret}, Weak, []string{"AX-5012"}},
		{"environment name", process{name: "server", env: []string{"ARTEX_PG_PASSWORD=" + secret}}, Weak, []string{"AX-5012"}},
		{"similar name", process{name: "vartex", args: "vartex"}, None, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sys := fake()
			tt.p.pid = 1 << 30
			sys.processes = func(context.Context) ([]process, error) { return []process{tt.p}, nil }
			only(t, scanFake(t, sys), tt.verdict, tt.ids...)
		})
	}
}

func TestContainersFirewallUnitsAndBrowsers(t *testing.T) {
	dir := t.TempDir()
	write(t, dir+"/units/artex.service", "[Service]\n")
	write(t, dir+"/units/pentest.service", "[Unit]\nDescription=ARTEX application\n")
	write(t, dir+"/units/web.service", "[Unit]\nDescription=Web\n")
	ext := filepath.Join(dir, "ext")
	write(t, ext+"/manifest.json", `{"name":"ARTEX Traffic Capture"}`)
	prefs, _ := json.Marshal(map[string]any{"token": secret, "extensions": map[string]any{"settings": map[string]any{"abc": map[string]any{"path": ext}}}})
	write(t, dir+"/chrome/Default/Secure Preferences", string(prefs))

	sys := fake()
	sys.units, sys.browsers = []string{dir + "/units"}, []string{dir + "/chrome"}
	sys.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch call := name + " " + strings.Join(args, " "); {
		case call == "iptables -S":
			return []byte("-P INPUT ACCEPT\n-N DOCKER\n-N ARTEX-EGRESS\n"), nil
		case strings.HasPrefix(call, "docker ps"):
			return []byte("\"artex-pg\"\t\"postgres:16\"\n\"scanner\"\t\"ghcr.io/baarai/artex:1.2\"\n\"web\"\t\"vartex:1\"\n"), nil
		case strings.HasPrefix(call, "docker image ls --filter"):
			return []byte("\"abc123\"\n"), nil
		case strings.HasPrefix(call, "docker image ls"):
			return []byte("\"artex\"\t\"local\"\n\"nginx\"\t\"latest\"\n"), nil
		case strings.HasPrefix(call, "docker volume"):
			return []byte("\"artex_pgdata\"\n\"other\"\n"), nil
		case strings.HasPrefix(call, "docker"):
			return nil, nil
		}
		return nil, errors.New("not installed")
	}
	r := scanFake(t, sys)
	only(t, r, Confirmed, "AX-5009", "AX-5010", "AX-5016", "AX-5017", "AX-5018", "AX-5019")
	got := found(t, r)
	if len(got["AX-5009"]) != 2 || len(got["AX-5017"]) != 2 || len(got["AX-5018"]) != 2 {
		t.Errorf("found %v", got)
	}
}

// console imitates the answers documented in docs/signal-reference.md.
func console(title string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Content-Security-Policy", "frame-ancestors 'self'")
		if r.Method != http.MethodGet {
			panic("the scan sent " + r.Method)
		}
		switch {
		case r.URL.Path == "/api/health":
			w.Write([]byte("{\"ok\":true}\n"))
		case r.URL.Path == "/api/auth/status":
			w.Write([]byte("{\"initialized\":true}\n"))
		case strings.HasPrefix(r.URL.Path, "/api/"):
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte("{\"error\":\"Unauthorized\"}\n"))
		default:
			w.Write([]byte("<html><head><title>" + title + "</title></head></html>"))
		}
	})
}

func TestScanNet(t *testing.T) {
	real := httptest.NewServer(console("ARTEX — Autonomous Penetration Testing Console"))
	defer real.Close()
	renamed := httptest.NewTLSServer(console("Dashboard"))
	defer renamed.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"ok":true}`)) }))
	defer other.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "此为代理服务器，不能直接发起请求", http.StatusBadRequest)
	}))
	defer proxy.Close()
	closed := httptest.NewServer(nil)
	closed.Close()

	bases, err := ParseTargets([]string{real.URL, renamed.URL, other.URL, proxy.URL, closed.URL}, 8787)
	if err != nil {
		t.Fatal(err)
	}
	reports, err := ScanNet(context.Background(), bases, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	only(t, reports[0], Confirmed, "AX-5013")
	only(t, reports[1], Probable, "AX-5014")
	only(t, reports[2], None)
	only(t, reports[3], Weak, "AX-5015")
	only(t, reports[4], None)
	if reports[4].Checks[0].Status != "skipped" || reports[2].Checks[0].Status != "ok" {
		t.Errorf("checks = %v, %v", reports[4].Checks, reports[2].Checks)
	}
}

func TestParseTargets(t *testing.T) {
	got, err := ParseTargets([]string{"192.0.2.8/30", "2001:db8::1", "host.example", "host.example:9000", "https://a.example/x?y"}, 8787)
	want := "http://192.0.2.8:8787 http://192.0.2.9:8787 http://192.0.2.10:8787 http://192.0.2.11:8787 " +
		"http://[2001:db8::1]:8787 http://host.example:8787 http://host.example:9000 https://a.example"
	if err != nil || strings.Join(got, " ") != want {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", "10.0.0.0/8", "2001:db8::/32", "ftp://x", "http://user:pw@x", "a b", "http://"} {
		if got, err := ParseTargets([]string{bad}, 8787); err == nil {
			t.Errorf("%q accepted as %v", bad, got)
		}
	}
	if _, err := ParseTargets(nil, 8787); err == nil {
		t.Error("no targets accepted")
	}
}

func TestUnreadableFolderIsReported(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs a folder this user cannot read")
	}
	dir := t.TempDir()
	if err := os.Mkdir(dir+"/closed", 0); err != nil {
		t.Fatal(err)
	}
	for _, c := range scanFake(t, fake(dir)).Checks {
		if c.Name == "files" && c.Status != "partial" {
			t.Errorf("files check = %+v", c)
		}
	}
}

// The real process list of this machine must load; nothing is asserted about its content.
func TestListProcesses(t *testing.T) {
	list, err := listProcesses(context.Background())
	if err != nil || len(list) == 0 {
		t.Errorf("%d processes, %v", len(list), err)
	}
}

func TestTimeLimit(t *testing.T) {
	dir := t.TempDir()
	r, err := scan(context.Background(), fake(dir), Options{Timeout: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	last := r.Checks[len(r.Checks)-1]
	if last.Name != "files" || last.Status != "partial" || !strings.Contains(last.Note, "time limit") {
		t.Errorf("check = %+v", last)
	}
}
