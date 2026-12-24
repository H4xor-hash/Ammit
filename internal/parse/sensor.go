package parse

import (
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/H4xor-hash/Ammit/internal/event"
)

// sensors makes parsers for sources that hold several kinds of record.
var sensors = map[string]func() Parser{
	"zeek":     func() Parser { return &zeekParser{} },
	"suricata": func() Parser { return suricataParser{} },
	"auditd":   func() Parser { return auditParser{} },
	"sysmon":   func() Parser { return sysmonParser{} },
	"osquery":  func() Parser { return osqueryParser{} },
}

// sensorFormat recognizes a JSON record from one of the sensors.
func sensorFormat(record map[string]any) string {
	has := func(path string) bool { return lookup(record, path) != nil }
	switch {
	case has("event_type") && has("src_ip") && has("flow_id"):
		return "suricata"
	case has("id.orig_h"):
		return "zeek"
	case has("hostIdentifier") && has("columns"):
		return "osquery"
	case sysmonProvider(record):
		return "sysmon"
	}
	return ""
}

// connection fills in what SSH and TLS records share. A record without a
// banner or fingerprint tells the rules nothing.
func connection(record map[string]any, timePath, ipPath string, ev *event.Event) (*event.Event, error) {
	ev.SrcIP = toString(lookup(record, ipPath))
	if ev.SrcIP == "" || ev.SSHClient == "" && ev.JA3 == "" && ev.JA4 == "" {
		return nil, ErrSkip
	}
	var err error
	ev.Time, err = parseTime(lookup(record, timePath))
	return ev, err
}

// bannerSoftware drops the protocol version from "SSH-2.0-software comment".
func bannerSoftware(banner string) string {
	if parts := strings.SplitN(banner, "-", 3); len(parts) == 3 && parts[0] == "SSH" {
		return parts[2]
	}
	return banner
}

// zeekParser reads http.log, ssh.log and ssl.log, tab-separated or as JSON.
// The column names come from the header lines, so it needs the file's start.
type zeekParser struct{ fields []string }

var zeekHTTP = mapping{
	time: "ts", srcIP: "id.orig_h", host: "host", method: "method", uri: "uri", protocol: "version",
	status: "status_code", bytes: "response_body_len", referer: "referrer", userAgent: "user_agent",
}

func (p *zeekParser) Parse(line []byte) (*event.Event, error) {
	text := strings.TrimRight(string(line), "\r\n")
	var record map[string]any
	switch {
	case strings.HasPrefix(text, "#"):
		if names, ok := strings.CutPrefix(text, "#fields\t"); ok {
			p.fields = strings.Split(names, "\t")
		}
		return nil, ErrSkip
	case strings.HasPrefix(text, "{"):
		var err error
		if record, err = decodeObject(line); err != nil {
			return nil, err
		}
	case p.fields == nil:
		return nil, errors.New("Zeek log without its #fields header line")
	default:
		values := strings.Split(text, "\t")
		if len(values) != len(p.fields) {
			return nil, errors.New("Zeek line does not match its #fields header")
		}
		record = make(map[string]any, len(values))
		for i, v := range values {
			if v != "-" && v != "(empty)" {
				record[p.fields[i]] = zeekUnescape(v)
			}
		}
	}
	str := func(key string) string { return toString(record[key]) }
	if client := str("client"); strings.HasPrefix(client, "SSH-") {
		return connection(record, "ts", "id.orig_h", &event.Event{SSHClient: bannerSoftware(client)})
	}
	if str("uri") == "" {
		return connection(record, "ts", "id.orig_h", &event.Event{Host: str("server_name"), JA3: str("ja3"), JA4: str("ja4")})
	}
	return (&jsonParser{m: zeekHTTP}).fromRecord(record)
}

var zeekEscape = regexp.MustCompile(`\\x[0-9a-fA-F]{2}`)

func zeekUnescape(s string) string {
	if !strings.Contains(s, `\x`) {
		return s
	}
	return zeekEscape.ReplaceAllStringFunc(s, func(m string) string {
		b, _ := hex.DecodeString(m[2:])
		return string(b)
	})
}

// suricataParser reads the http, ssh and tls events of eve.json.
type suricataParser struct{}

var suricataHTTP = mapping{
	time: "timestamp", srcIP: "src_ip", host: "http.hostname", method: "http.http_method", uri: "http.url",
	protocol: "http.protocol", status: "http.status", bytes: "http.length", referer: "http.http_refer",
	userAgent: "http.http_user_agent", headers: "http.request_headers",
}

func (suricataParser) Parse(line []byte) (*event.Event, error) {
	record, err := decodeObject(line)
	if err != nil {
		return nil, err
	}
	str := func(path string) string { return toString(lookup(record, path)) }
	switch str("event_type") {
	case "http":
		return (&jsonParser{m: suricataHTTP}).fromRecord(record)
	case "ssh":
		return connection(record, "timestamp", "src_ip", &event.Event{SSHClient: str("ssh.client.software_version")})
	case "tls":
		return connection(record, "timestamp", "src_ip", &event.Event{Host: str("tls.sni"), JA3: str("tls.ja3.hash"), JA4: str("tls.ja4")})
	}
	return nil, ErrSkip
}

// auditParser reads the EXECVE records of the Linux audit log.
type auditParser struct{}

var (
	auditRecord = regexp.MustCompile(`^(?:node=(\S+) )?type=([A-Z_]+) msg=audit\((\d+)\.(\d{3}):\d+\):`)
	auditArg    = regexp.MustCompile(` a\d+(?:\[\d+\])?=("[^"]*"|[0-9A-Fa-f]+)`)
)

func (auditParser) Parse(line []byte) (*event.Event, error) {
	text := strings.TrimRight(string(line), "\r\n")
	m := auditRecord.FindStringSubmatch(text)
	if m == nil {
		return nil, errors.New("not a Linux audit record")
	}
	if m[2] != "EXECVE" {
		return nil, ErrSkip
	}
	var args []string
	for _, a := range auditArg.FindAllStringSubmatch(text, -1) {
		arg, quoted := strings.CutPrefix(a[1], `"`)
		if quoted {
			arg = strings.TrimSuffix(arg, `"`)
		} else if b, err := hex.DecodeString(arg); err == nil {
			arg = string(b) // arguments with spaces or quotes are written in hex
		}
		args = append(args, arg)
	}
	if len(args) == 0 {
		return nil, ErrSkip
	}
	sec, _ := strconv.ParseInt(m[3], 10, 64)
	ms, _ := strconv.ParseInt(m[4], 10, 64)
	ev := &event.Event{Time: time.UnixMilli(sec*1000 + ms).UTC(), Computer: m[1], CommandLine: strings.Join(args, " ")}
	if ev.Computer == "" {
		ev.Computer = "localhost" // the log names no computer unless name_format is set
	}
	return ev, nil
}

// sysmonParser reads process creation, event 1, as JSON from Winlogbeat or
// from exporters that keep Sysmon's own field names.
type sysmonParser struct{}

func sysmonProvider(record map[string]any) bool {
	for _, path := range []string{"winlog.provider_name", "SourceName", "ProviderName", "Provider"} {
		if toString(lookup(record, path)) == "Microsoft-Windows-Sysmon" {
			return true
		}
	}
	return false
}

func (sysmonParser) Parse(line []byte) (*event.Event, error) {
	record, err := decodeObject(line)
	if err != nil {
		return nil, err
	}
	first := func(paths ...string) string {
		for _, p := range paths {
			if s := toString(lookup(record, p)); s != "" {
				return s
			}
		}
		return ""
	}
	ev := &event.Event{
		CommandLine: first("winlog.event_data.CommandLine", "process.command_line", "CommandLine"),
		Computer:    first("winlog.computer_name", "host.name", "Computer", "Hostname"),
	}
	if first("winlog.event_id", "event.code", "EventID", "EventId") != "1" || ev.CommandLine == "" || ev.Computer == "" {
		return nil, ErrSkip
	}
	if at := first("winlog.event_data.UtcTime", "UtcTime", "@timestamp"); at != "" {
		ev.Time, err = parseTime(at)
	}
	return ev, err
}

// osqueryParser reads differential results that have a cmdline column, such as
// those of a scheduled query on process_events or processes.
type osqueryParser struct{}

func (osqueryParser) Parse(line []byte) (*event.Event, error) {
	record, err := decodeObject(line)
	if err != nil {
		return nil, err
	}
	str := func(path string) string { return toString(lookup(record, path)) }
	ev := &event.Event{Computer: str("hostIdentifier"), CommandLine: str("columns.cmdline")}
	if str("action") == "removed" || ev.Computer == "" || ev.CommandLine == "" {
		return nil, ErrSkip
	}
	if at := str("unixTime"); at != "" {
		ev.Time, err = parseTime(at)
	}
	return ev, err
}
