package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/H4xor-hash/Ammit/internal/alert"
)

func exec(stdin string, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestReplayAttackFixture(t *testing.T) {
	code, out, errOut := exec("", "replay", "../../testdata/attack/combined.log", "-o", "json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var a alert.Alert
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			t.Fatal(err)
		}
		got[a.SrcIP] = a.Attribution
	}
	want := map[string]string{"192.0.2.10": "artex-confirmed", "192.0.2.20": "artex-likely", "192.0.2.30": "automated-tooling"}
	if len(got) != len(want) {
		t.Errorf("alerts = %v", got)
	}
	for ip, level := range want {
		if got[ip] != level {
			t.Errorf("%s = %q, want %q", ip, got[ip], level)
		}
	}
}

func TestReplayBenignFixtureIsQuiet(t *testing.T) {
	code, out, errOut := exec("", "replay", "../../testdata/benign/combined.log")
	if code != 0 || out != "" || !strings.Contains(errOut, "raised 0 alerts") {
		t.Errorf("exit %d, output %q, summary %q", code, out, errOut)
	}
}

func TestReplayCaddySkipsOtherRecords(t *testing.T) {
	code, out, errOut := exec("", "replay", "-f", "caddy", "../../testdata/attack/caddy.json")
	if code != 0 || !strings.Contains(out, "AX-1005") || !strings.Contains(errOut, "Skipped 1") {
		t.Errorf("exit %d, output %q, summary %q", code, out, errOut)
	}
}

func TestReplayStdinAndGzip(t *testing.T) {
	data, err := os.ReadFile("../../testdata/attack/combined.log")
	if err != nil {
		t.Fatal(err)
	}
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	zw.Write(data)
	zw.Close()
	_, plain, _ := exec(string(data), "replay", "-")
	_, unzipped, _ := exec(zipped.String(), "replay", "-")
	if plain == "" || plain != unzipped {
		t.Error("gzip and plain input differ")
	}
}

func TestReplayWithConfig(t *testing.T) {
	dir := t.TempDir()
	log, err := filepath.Abs("../../testdata/attack/combined.log")
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "c.yaml")
	text := "sources: [{name: web, path: '" + log + "'}]\n" +
		"detection: {ignore_sources: [192.0.2.10], disabled_rules: [AX-1006, AX-1007]}\n"
	if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := exec("", "replay", "-c", cfg)
	if code != 0 || strings.Contains(out, "192.0.2.10") || strings.Contains(out, "192.0.2.20") || !strings.Contains(out, "192.0.2.30") {
		t.Errorf("exit %d, output %q, stderr %q", code, out, errOut)
	}
}

func TestLongLineIsSkipped(t *testing.T) {
	good := `192.0.2.1 - - [23/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "norma/0.4"` + "\n"
	code, out, errOut := exec(strings.Repeat("x", maxLine+5)+"\n"+good, "replay", "-")
	if code != 0 || !strings.Contains(out, "AX-1001") || !strings.Contains(errOut, "Could not read 1 lines") {
		t.Errorf("exit %d, output %q, stderr %q", code, out, errOut)
	}
}

func TestExitCodes(t *testing.T) {
	tests := []struct {
		args []string
		in   string
		want int
	}{
		{nil, "", 2},
		{[]string{"nope"}, "", 2},
		{[]string{"help"}, "", 0},
		{[]string{"version"}, "", 0},
		{[]string{"rules"}, "", 0},
		{[]string{"replay"}, "", 2},
		{[]string{"replay", "-h"}, "", 0},
		{[]string{"replay", "-zzz"}, "", 2},
		{[]string{"replay", "-o", "xml", "-"}, "", 2},
		{[]string{"replay", "-f", "xml", "-"}, "", 2},
		{[]string{"replay", "/does/not/exist"}, "", 1},
		{[]string{"replay", "-"}, "not a log\n", 1},
		{[]string{"replay", "-"}, "", 0},
	}
	for _, tt := range tests {
		if code, _, errOut := exec(tt.in, tt.args...); code != tt.want {
			t.Errorf("%v: exit %d, want %d (%s)", tt.args, code, tt.want, errOut)
		}
	}
}

func TestInitThenCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ammit.yaml")
	if code, _, errOut := exec("", "init", path); code != 0 {
		t.Fatal(errOut)
	}
	if code, _, _ := exec("", "init", path); code != 1 {
		t.Error("init overwrote an existing file")
	}
	if code, out, errOut := exec("", "check-config", path); code != 0 || !strings.Contains(out, "1 of 2 sources enabled") {
		t.Errorf("exit %d %q %q", code, out, errOut)
	}
}

func TestScanCommands(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module github.com/Autumn-27/artex\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := exec("", "scan", "host", "-path", dir, "-o", "json")
	if code != 0 || !strings.Contains(out, "AX-5004") {
		t.Errorf("exit %d, output %q, errors %q", code, out, errOut)
	}
	for _, args := range [][]string{{"scan"}, {"scan", "disk"}, {"scan", "net"}, {"scan", "net", "10.0.0.0/8"}, {"scan", "host", "extra"}, {"scan", "host", "-o", "xml"}} {
		if code, _, _ := exec("", args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if code, _, _ := exec("", "scan", "host", "-path", filepath.Join(dir, "missing")); code != 1 {
		t.Errorf("missing folder: exit %d, want 1", code)
	}
}

func TestReplayStats(t *testing.T) {
	code, out, errOut := exec("", "replay", "-stats", "../../testdata/benign/lab.log", "../../testdata/attack/lab.log")
	if code != 0 || !strings.Contains(errOut, "Read 1181 records.") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	fields := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 1 {
			fields[f[0]] = f[1:]
		}
	}
	// 50 benign and 15 attacking clients. AX-2008 also matches two harmless ones, which raise no alert.
	if fields["Clients"][0] != "65" || fields["artex-confirmed"][0] != "5" || fields["AX-2008"][0] != "6" || fields["AX-2008"][2] != "4" {
		t.Errorf("wrong counts:\n%s", out)
	}
	if strings.Contains(out, "192.0.2.") {
		t.Error("the table shows an address")
	}
}

func TestPickVersion(t *testing.T) {
	for _, tt := range []struct{ set, module, want string }{
		{"dev", "", "dev"},
		{"dev", "(devel)", "dev"},
		{"dev", "v0.1.0", "v0.1.0"},
		{"v0.2.0", "v0.1.0", "v0.2.0"},
	} {
		if got := pickVersion(tt.set, tt.module); got != tt.want {
			t.Errorf("pickVersion(%q, %q) = %q, want %q", tt.set, tt.module, got, tt.want)
		}
	}
}
