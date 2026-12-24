package parse

import (
	"errors"
	"strings"
	"testing"

	"github.com/H4xor-hash/Ammit/internal/event"
)

// Zeek and Suricata lines were written by those programs for the lab capture,
// except the ssh, ssl and tls ones, which follow their documentation. The host
// log lines follow the documentation of each source.
func TestSensors(t *testing.T) {
	const zeekHead = "#separator \\x09\n#path\thttp\n"
	tests := []struct {
		name, format, log string
		want              event.Event // only the fields compared below
		at                string
	}{
		{"zeek http", "zeek", zeekHead + "#fields\tts\tuid\tid.orig_h\tid.orig_p\tmethod\thost\turi\treferrer\tversion\tuser_agent\tresponse_body_len\tstatus_code\n" +
			"1798012800.000150\tC7J7\t192.0.2.10\t20001\tGET\tshop.example\t/a\\x09b?x=1\t-\t1.1\tnorma/0.4\t294\t200",
			event.Event{SrcIP: "192.0.2.10", Path: "/a\tb", Query: "x=1", UserAgent: "norma/0.4", Status: 200}, "08:00:00"},
		{"zeek json", "zeek", `{"ts":1798012800.0,"id.orig_h":"192.0.2.10","method":"HEAD","uri":"/login","status_code":200,"user_agent":"x"}`,
			event.Event{SrcIP: "192.0.2.10", Path: "/login", UserAgent: "x", Status: 200}, "08:00:00"},
		{"zeek ssh", "zeek", zeekHead + "#fields\tts\tid.orig_h\tversion\tclient\tserver\n1798012800.0\t192.0.2.10\t2\tSSH-2.0-paramiko_3.5.0\tSSH-2.0-OpenSSH_9.6",
			event.Event{SrcIP: "192.0.2.10", SSHClient: "paramiko_3.5.0"}, "08:00:00"},
		{"zeek ssl", "zeek", `{"ts":1798012800.0,"id.orig_h":"192.0.2.10","server_name":"shop.example","ja3":"abc"}`,
			event.Event{SrcIP: "192.0.2.10", JA3: "abc"}, "08:00:00"},
		{"suricata http", "suricata", `{"timestamp":"2026-12-23T09:00:20.000300+0100","flow_id":1,"event_type":"http","src_ip":"192.0.2.10","http":{"hostname":"shop.example","url":"/docs","http_user_agent":"norma/0.4","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":294}}`,
			event.Event{SrcIP: "192.0.2.10", Path: "/docs", UserAgent: "norma/0.4", Status: 200}, "08:00:20"},
		{"suricata ssh", "suricata", `{"timestamp":"2026-12-23T09:00:20.000300+0100","flow_id":1,"event_type":"ssh","src_ip":"192.0.2.10","ssh":{"client":{"proto_version":"2.0","software_version":"paramiko_3.5.0"}}}`,
			event.Event{SrcIP: "192.0.2.10", SSHClient: "paramiko_3.5.0"}, "08:00:20"},
		{"suricata tls", "suricata", `{"timestamp":"2026-12-23T09:00:20.000300+0100","flow_id":1,"event_type":"tls","src_ip":"192.0.2.10","tls":{"sni":"shop.example","ja3":{"hash":"abc"},"ja4":"t13"}}`,
			event.Event{SrcIP: "192.0.2.10", JA3: "abc", JA4: "t13"}, "08:00:20"},
		{"audit", "auditd", `type=EXECVE msg=audit(1798012800.123:456): argc=3 a0="/x/artex" a1="__artex-exec-drop" a2=61206222`,
			event.Event{Computer: "localhost", CommandLine: "/x/artex __artex-exec-drop a b\""}, "08:00:00"},
		{"audit node", "auditd", `node=web1 type=EXECVE msg=audit(1798012800.123:456): argc=1 a0="id"`,
			event.Event{Computer: "web1", CommandLine: "id"}, "08:00:00"},
		{"sysmon winlogbeat", "sysmon", `{"@timestamp":"2026-12-23T08:00:00.000Z","winlog":{"provider_name":"Microsoft-Windows-Sysmon","event_id":"1","computer_name":"PC1","event_data":{"CommandLine":"a.exe b","UtcTime":"2026-12-23 08:00:00.000"}}}`,
			event.Event{Computer: "PC1", CommandLine: "a.exe b"}, "08:00:00"},
		{"sysmon flat", "sysmon", `{"SourceName":"Microsoft-Windows-Sysmon","EventID":1,"Hostname":"PC1","CommandLine":"a.exe b","UtcTime":"2026-12-23 08:00:00.000"}`,
			event.Event{Computer: "PC1", CommandLine: "a.exe b"}, "08:00:00"},
		{"osquery", "osquery", `{"name":"p","hostIdentifier":"mac1","unixTime":1798012800,"columns":{"cmdline":"a b","path":"/a"},"action":"added"}`,
			event.Event{Computer: "mac1", CommandLine: "a b"}, "08:00:00"},
	}
	for _, tt := range tests {
		for _, format := range []string{tt.format, "auto"} {
			t.Run(tt.name+"/"+format, func(t *testing.T) {
				p, err := New(format, Options{})
				if err != nil {
					t.Fatal(err)
				}
				var ev *event.Event
				for _, line := range strings.Split(tt.log, "\n") {
					if ev, err = p.Parse([]byte(line)); err != nil && !errors.Is(err, ErrSkip) {
						t.Fatal(err)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				got := event.Event{SrcIP: ev.SrcIP, Path: ev.Path, Query: ev.Query, UserAgent: ev.UserAgent, Status: ev.Status,
					SSHClient: ev.SSHClient, JA3: ev.JA3, JA4: ev.JA4, Computer: ev.Computer, CommandLine: ev.CommandLine}
				if got.Computer != tt.want.Computer || got.CommandLine != tt.want.CommandLine || got.SrcIP != tt.want.SrcIP ||
					got.Path != tt.want.Path || got.Query != tt.want.Query || got.UserAgent != tt.want.UserAgent || got.Status != tt.want.Status ||
					got.SSHClient != tt.want.SSHClient || got.JA3 != tt.want.JA3 || got.JA4 != tt.want.JA4 {
					t.Errorf("got  %+v\nwant %+v", got, tt.want)
				}
				if at := ev.Time.Format("15:04:05"); at != tt.at {
					t.Errorf("time %s, want %s", at, tt.at)
				}
			})
		}
	}
}

func TestSensorsSkipOtherRecords(t *testing.T) {
	for format, lines := range map[string][]string{
		"suricata": {`{"event_type":"flow","src_ip":"192.0.2.1"}`, `{"event_type":"alert","src_ip":"192.0.2.1","http":{"url":"/"}}`},
		"zeek":     {`{"ts":1.0,"id.orig_h":"192.0.2.1","proto":"tcp"}`, "#close\t2026"},
		"auditd":   {`type=SYSCALL msg=audit(1798012800.123:456): arch=c000003e syscall=59`},
		"sysmon":   {`{"SourceName":"Microsoft-Windows-Sysmon","EventID":3,"Hostname":"PC1"}`},
		"osquery":  {`{"hostIdentifier":"mac1","columns":{"cmdline":"a"},"action":"removed"}`, `{"hostIdentifier":"mac1","columns":{"name":"x"},"action":"added"}`},
	} {
		p, err := New(format, Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range lines {
			if _, err := p.Parse([]byte(line)); !errors.Is(err, ErrSkip) {
				t.Errorf("%s: %s: %v", format, line, err)
			}
		}
	}
	p, _ := New("zeek", Options{})
	if _, err := p.Parse([]byte("1.0\tx")); err == nil || errors.Is(err, ErrSkip) {
		t.Errorf("Zeek line without header: %v", err)
	}
}
