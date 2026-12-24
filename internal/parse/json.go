package parse

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/H4xor-hash/Ammit/internal/event"
)

// mapping names the dotted JSON path that holds each event field.
type mapping struct {
	time, srcIP, host, method, uri, query, protocol string
	status, bytes, referer, userAgent, ja3, ja4     string
	computer, commandLine                           string
	// headers points at an object ({"Name": "v"} or {"Name": ["v"]}) or at a
	// list of {"name": ..., "value": ...}.
	headers string
	// headerPrefix marks top-level keys that hold request headers.
	headerPrefix string
}

var presets = map[string]mapping{
	"caddy": {
		time: "ts", srcIP: "request.remote_ip", host: "request.host", method: "request.method",
		uri: "request.uri", protocol: "request.proto", status: "status", bytes: "size",
		headers: "request.headers",
	},
	"traefik": {
		time: "StartUTC", srcIP: "ClientHost", host: "RequestHost", method: "RequestMethod",
		uri: "RequestPath", protocol: "RequestProtocol", status: "DownstreamStatus",
		bytes: "DownstreamContentSize", headerPrefix: "request_",
	},
	"cloudflare": {
		time: "EdgeStartTimestamp", srcIP: "ClientIP", host: "ClientRequestHost",
		method: "ClientRequestMethod", uri: "ClientRequestURI", protocol: "ClientRequestProtocol",
		status: "EdgeResponseStatus", bytes: "EdgeResponseBytes", referer: "ClientRequestReferer",
		userAgent: "ClientRequestUserAgent", ja3: "JA3Hash", ja4: "JA4", headers: "RequestHeaders",
	},
	"aws-waf": {
		time: "timestamp", srcIP: "httpRequest.clientIp", method: "httpRequest.httpMethod",
		uri: "httpRequest.uri", query: "httpRequest.args", protocol: "httpRequest.httpVersion",
		status: "responseCodeSent", ja3: "ja3Fingerprint", ja4: "ja4Fingerprint",
		headers: "httpRequest.headers",
	},
}

func mappingFromFields(fields map[string]string) (mapping, error) {
	var m mapping
	targets := map[string]*string{
		"time": &m.time, "src_ip": &m.srcIP, "host": &m.host, "method": &m.method,
		"uri": &m.uri, "query": &m.query, "protocol": &m.protocol, "status": &m.status,
		"bytes": &m.bytes, "referer": &m.referer, "user_agent": &m.userAgent,
		"ja3": &m.ja3, "ja4": &m.ja4, "headers": &m.headers,
		"computer": &m.computer, "command_line": &m.commandLine,
	}
	for name, path := range fields {
		target, ok := targets[name]
		if !ok {
			known := make([]string, 0, len(targets))
			for k := range targets {
				known = append(known, k)
			}
			sort.Strings(known)
			return m, fmt.Errorf("unknown field %q in json mapping (want one of %s)", name, strings.Join(known, ", "))
		}
		*target = path
	}
	if (m.srcIP == "" || m.uri == "") && (m.computer == "" || m.commandLine == "") {
		return m, errors.New(`format "json" needs a fields mapping with src_ip and uri, or with computer and command_line`)
	}
	return m, nil
}

type jsonParser struct{ m mapping }

func (p *jsonParser) Parse(line []byte) (*event.Event, error) {
	record, err := decodeObject(line)
	if err != nil {
		return nil, err
	}
	return p.fromRecord(record)
}

func (p *jsonParser) fromRecord(record map[string]any) (*event.Event, error) {
	m := p.m
	str := func(path string) string { return toString(lookup(record, path)) }

	ev := &event.Event{
		SrcIP:     str(m.srcIP),
		Host:      str(m.host),
		Method:    str(m.method),
		Protocol:  str(m.protocol),
		Referer:   str(m.referer),
		UserAgent: str(m.userAgent),
		JA3:       str(m.ja3),
		JA4:       str(m.ja4),
	}
	uri := str(m.uri)
	if command := str(m.commandLine); command != "" {
		ev = &event.Event{Computer: str(m.computer), CommandLine: command}
		if ev.Computer == "" {
			return nil, ErrSkip
		}
		uri = ""
	} else if ev.SrcIP == "" || uri == "" {
		return nil, ErrSkip
	}
	if q := str(m.query); q != "" && !strings.Contains(uri, "?") {
		uri += "?" + q
	}
	if uri != "" {
		ev.SetURI(uri)
	}
	ev.Status, _ = strconv.Atoi(str(m.status))
	ev.Bytes, _ = strconv.ParseInt(str(m.bytes), 10, 64)
	if v := lookup(record, m.time); v != nil {
		ts, err := parseTime(v)
		if err != nil {
			return nil, err
		}
		ev.Time = ts
	}

	switch h := lookup(record, m.headers).(type) {
	case map[string]any:
		for name, v := range h {
			ev.SetHeader(name, toString(v))
		}
	case []any:
		for _, item := range h {
			if kv, ok := item.(map[string]any); ok {
				ev.SetHeader(toString(kv["name"]), toString(kv["value"]))
			}
		}
	}
	if m.headerPrefix != "" {
		for key, v := range record {
			if name, ok := strings.CutPrefix(key, m.headerPrefix); ok {
				ev.SetHeader(name, toString(v))
			}
		}
	}
	if ev.Host == "" {
		ev.Host = ev.Headers["host"]
	}
	return ev, nil
}

func decodeObject(line []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var record map[string]any
	if err := dec.Decode(&record); err != nil {
		return nil, fmt.Errorf("invalid JSON record: %w", err)
	}
	if record == nil {
		return nil, errors.New("JSON record is not an object")
	}
	return record, nil
}

// lookup follows a dotted path. A literal key wins over a nested one, because
// some exporters write flat keys that contain dots.
func lookup(v any, path string) any {
	if path == "" {
		return nil
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	if val, ok := obj[path]; ok {
		return val
	}
	head, rest, ok := strings.Cut(path, ".")
	if !ok {
		return nil
	}
	return lookup(obj[head], rest)
}

func toString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	case []any:
		parts := make([]string, 0, len(t))
		for _, item := range t {
			parts = append(parts, toString(item))
		}
		return strings.Join(parts, ", ")
	}
	return ""
}

// parseTime accepts RFC 3339 text and Unix time in s, ms, us or ns, telling the
// units apart by magnitude.
func parseTime(v any) (time.Time, error) {
	s := toString(v)
	// The second form is Suricata's, the third Sysmon's, which is in UTC.
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999-0700", "2006-01-02 15:04:05.999"} {
		if ts, err := time.Parse(layout, s); err == nil {
			return ts.UTC(), nil
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		switch abs := math.Abs(float64(n)); {
		case abs < 1e11:
			return time.Unix(n, 0).UTC(), nil
		case abs < 1e14:
			return time.UnixMilli(n).UTC(), nil
		case abs < 1e17:
			return time.UnixMicro(n).UTC(), nil
		default:
			return time.Unix(0, n).UTC(), nil
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && math.Abs(f) < 1e11 {
		sec, frac := math.Modf(f)
		return time.Unix(int64(sec), int64(frac*1e9)).UTC(), nil
	}
	return time.Time{}, fmt.Errorf("unrecognized time %q", s)
}

// autoParser picks a format from the first line it recognizes.
type autoParser struct{ chosen Parser }

func (p *autoParser) Parse(line []byte) (*event.Event, error) {
	if p.chosen != nil {
		return p.chosen.Parse(line)
	}
	trimmed := bytes.TrimSpace(line)
	switch {
	case bytes.HasPrefix(trimmed, []byte("#separator")), bytes.HasPrefix(trimmed, []byte("#fields\t")):
		p.chosen = &zeekParser{}
		return p.chosen.Parse(line)
	case auditRecord.Match(trimmed):
		p.chosen = auditParser{}
		return p.chosen.Parse(line)
	}
	if !bytes.HasPrefix(trimmed, []byte("{")) {
		ev, err := combinedParser{}.Parse(line)
		if err == nil {
			p.chosen = combinedParser{}
		}
		return ev, err
	}
	record, err := decodeObject(line)
	if err != nil {
		return nil, err
	}
	if name := sensorFormat(record); name != "" {
		p.chosen = sensors[name]()
		return p.chosen.Parse(line)
	}
	for _, name := range []string{"caddy", "traefik", "cloudflare", "aws-waf"} {
		candidate := &jsonParser{m: presets[name]}
		if ev, err := candidate.fromRecord(record); err == nil {
			p.chosen = candidate
			return ev, nil
		}
	}
	return nil, errors.New("unrecognized JSON log; set the format, or use format \"json\" with a fields mapping")
}
