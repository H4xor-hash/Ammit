package parse

import (
	"net/netip"
	"testing"
	"time"
)

func mustParser(t *testing.T, format string, opts Options) Parser {
	t.Helper()
	p, err := New(format, opts)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCombined(t *testing.T) {
	const tail = ` [23/Dec/2026:10:00:01 +0100] "GET /a?b=1 HTTP/1.1" 200 512 "https://ref.example/" "agent/1.0"`
	tests := []struct {
		name, line, ip, host, path, ua string
	}{
		{"plain", `192.0.2.1 - -` + tail, "192.0.2.1", "", "/a", "agent/1.0"},
		{"ipv6", `2001:db8::1 - -` + tail, "2001:db8::1", "", "/a", "agent/1.0"},
		{"vhost", `www.example:443 192.0.2.1 - bob` + tail, "192.0.2.1", "www.example:443", "/a", "agent/1.0"},
		{"user with spaces", `192.0.2.1 - a b c` + tail, "192.0.2.1", "", "/a", "agent/1.0"},
		{"forged time in user", `192.0.2.1 - x [01/Jan/2000:00:00:00 +0000] \"GET /fake HTTP/1.1\"` + tail, "192.0.2.1", "", "/a", "agent/1.0"},
		{"escaped quote in ua", `192.0.2.1 - - [23/Dec/2026:10:00:01 +0100] "GET /a HTTP/1.1" 200 - "-" "x\" \x22y"`, "192.0.2.1", "", "/a", `x" "y`},
		{"common format", `192.0.2.1 - - [23/Dec/2026:10:00:01 +0100] "GET /a HTTP/1.1" 200 5`, "192.0.2.1", "", "/a", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := mustParser(t, "combined", Options{}).Parse([]byte(tt.line))
			if err != nil {
				t.Fatal(err)
			}
			if ev.SrcIP != tt.ip || ev.Host != tt.host || ev.Path != tt.path || ev.UserAgent != tt.ua {
				t.Errorf("got ip %q host %q path %q ua %q", ev.SrcIP, ev.Host, ev.Path, ev.UserAgent)
			}
			if want := time.Date(2026, 12, 23, 9, 0, 1, 0, time.UTC); !ev.Time.Equal(want) {
				t.Errorf("time = %v", ev.Time)
			}
			if ev.Method != "GET" || ev.Protocol != "HTTP/1.1" || ev.Status != 200 {
				t.Errorf("method %q protocol %q status %d", ev.Method, ev.Protocol, ev.Status)
			}
		})
	}
}

func TestCombinedMalformedRequest(t *testing.T) {
	ev, err := mustParser(t, "combined", Options{}).Parse([]byte(`192.0.2.1 - - [23/Dec/2026:10:00:01 +0000] "\x16\x03\x01" 400 0 "-" "-"`))
	if err != nil {
		t.Fatal(err)
	}
	if ev.URI != "\x16\x03\x01" || ev.Method != "" {
		t.Errorf("URI %q method %q", ev.URI, ev.Method)
	}
}

func TestCombinedRejects(t *testing.T) {
	for _, line := range []string{"", "hello", `192.0.2.1 - - [bad] "GET / HTTP/1.1" 200 1`, `192.0.2.1 - - [23/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1`} {
		if _, err := mustParser(t, "combined", Options{}).Parse([]byte(line)); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

func TestJSONPresetsAndAutoDetection(t *testing.T) {
	lines := map[string]string{
		"caddy":      `{"level":"info","ts":1798020001.5,"request":{"remote_ip":"192.0.2.1","remote_port":"1","proto":"HTTP/2.0","method":"GET","host":"h.example","uri":"/a?b=1","headers":{"User-Agent":["agent/1.0"],"Cookie":["s=1"]}},"size":5,"status":200}`,
		"traefik":    `{"ClientHost":"192.0.2.1","RequestMethod":"GET","RequestHost":"h.example","RequestPath":"/a?b=1","RequestProtocol":"HTTP/2.0","DownstreamStatus":200,"DownstreamContentSize":5,"StartUTC":"2026-12-23T10:00:01.5Z","request_User-Agent":"agent/1.0"}`,
		"cloudflare": `{"ClientIP":"192.0.2.1","ClientRequestMethod":"GET","ClientRequestHost":"h.example","ClientRequestURI":"/a?b=1","ClientRequestProtocol":"HTTP/2.0","ClientRequestUserAgent":"agent/1.0","EdgeResponseStatus":200,"EdgeStartTimestamp":1798020001500000000}`,
		"aws-waf":    `{"timestamp":1798020001500,"responseCodeSent":200,"httpRequest":{"clientIp":"192.0.2.1","headers":[{"name":"Host","value":"h.example"},{"name":"User-Agent","value":"agent/1.0"}],"uri":"/a","args":"b=1","httpVersion":"HTTP/2.0","httpMethod":"GET"}}`,
	}
	want := time.Date(2026, 12, 23, 10, 0, 1, 500_000_000, time.UTC)
	for name, line := range lines {
		for _, format := range []string{name, "auto"} {
			t.Run(name+"/"+format, func(t *testing.T) {
				ev, err := mustParser(t, format, Options{}).Parse([]byte(line))
				if err != nil {
					t.Fatal(err)
				}
				if ev.SrcIP != "192.0.2.1" || ev.Host != "h.example" || ev.Method != "GET" || ev.Path != "/a" ||
					ev.Query != "b=1" || ev.UserAgent != "agent/1.0" || ev.Status != 200 || ev.Protocol != "HTTP/2.0" {
					t.Errorf("event = %+v", ev)
				}
				if d := ev.Time.Sub(want).Abs(); d > time.Millisecond {
					t.Errorf("time = %v, want %v", ev.Time, want)
				}
			})
		}
	}
}

func TestJSONCustomMapping(t *testing.T) {
	p := mustParser(t, "json", Options{Fields: map[string]string{"src_ip": "client.addr", "uri": "url.path", "user_agent": "ua"}})
	ev, err := p.Parse([]byte(`{"client":{"addr":"192.0.2.1:5555"},"url.path":"/x","ua":"z"}`))
	if err != nil {
		t.Fatal(err)
	}
	if ev.SrcIP != "192.0.2.1" || ev.Path != "/x" || ev.UserAgent != "z" {
		t.Errorf("event = %+v", ev)
	}
	if _, err := New("json", Options{Fields: map[string]string{"nope": "x"}}); err == nil {
		t.Error("unknown field accepted")
	}
	if _, err := New("json", Options{}); err == nil {
		t.Error("missing mapping accepted")
	}
}

func TestTrustedProxies(t *testing.T) {
	opts := Options{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	line := func(peer, xff string) []byte {
		return []byte(peer + ` - - [23/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 1 "-" "a" "` + xff + `"`)
	}
	tests := []struct{ name, peer, xff, want string }{
		{"forged left entry ignored", "10.0.0.1", "203.0.113.9, 192.0.2.1, 10.0.0.2", "192.0.2.1"},
		{"untrusted peer keeps own address", "198.51.100.7", "192.0.2.1", "198.51.100.7"},
		{"garbage header", "10.0.0.1", "unknown", "10.0.0.1"},
		{"no header", "10.0.0.1", "-", "10.0.0.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := mustParser(t, "combined", opts).Parse(line(tt.peer, tt.xff))
			if err != nil {
				t.Fatal(err)
			}
			if ev.SrcIP != tt.want {
				t.Errorf("SrcIP = %q, want %q", ev.SrcIP, tt.want)
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	f.Add(`192.0.2.1 - - [23/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 1 "-" "a"`)
	f.Add(`{"ts":1,"request":{"remote_ip":"x","uri":"/"}}`)
	f.Fuzz(func(t *testing.T, line string) {
		for _, format := range []string{"auto", "combined", "caddy", "aws-waf"} {
			p, _ := New(format, Options{})
			if ev, err := p.Parse([]byte(line)); err == nil && ev == nil {
				t.Fatal("nil event without error")
			}
		}
	})
}
