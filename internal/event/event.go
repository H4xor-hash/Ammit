// Package event defines the normalized record that every parser produces and
// every rule reads.
package event

import (
	"net/url"
	"path"
	"strings"
	"time"
)

// Event is one log record: an HTTP request, an SSH or TLS connection, or a
// started process. Empty fields mean the source did not record that value.
type Event struct {
	Time      time.Time
	Source    string // configured source name or file name
	SrcIP     string
	Host      string
	Method    string
	URI       string // request target as logged
	Path      string // decoded and tidied path, no query
	Query     string // decoded query, no leading "?"
	Protocol  string
	Status    int
	Bytes     int64
	Referer   string
	UserAgent string
	JA3       string
	JA4       string
	SSHClient string // software part of the client's SSH banner
	// Computer and CommandLine describe a started process. Such an event has
	// no SrcIP. Command lines can hold secrets, so they never leave the engine.
	Computer    string
	CommandLine string
	// Headers holds request headers when the source logs them, keyed by
	// lower-case name. Credential headers are stored as "[redacted]".
	Headers map[string]string
}

// Actor is what findings are grouped by: the client address, or the computer
// for a process.
func (e *Event) Actor() string {
	if e.SrcIP == "" {
		return e.Computer
	}
	return e.SrcIP
}

// SetURI stores the raw request target and derives the decoded path and query.
func (e *Event) SetURI(uri string) {
	e.URI = uri
	rest := uri
	// Absolute-form targets ("GET http://host/path") appear in proxy logs.
	if i := strings.Index(rest, "://"); i > 0 && !strings.ContainsAny(rest[:i], "/?") {
		rest = rest[i+3:]
		if j := strings.IndexAny(rest, "/?"); j >= 0 {
			if e.Host == "" {
				e.Host = rest[:j]
			}
			rest = rest[j:]
		} else {
			if e.Host == "" {
				e.Host = rest
			}
			rest = "/"
		}
	}
	target, query, _ := strings.Cut(rest, "?")
	e.Path = Decode(target)
	if strings.HasPrefix(e.Path, "/") {
		// Servers treat //a/./b/ like /a/b. The URI keeps what was sent.
		e.Path = path.Clean(e.Path)
	}
	e.Query = Decode(strings.ReplaceAll(query, "+", " "))
}

// SetHeader records a request header, dropping credential values.
func (e *Event) SetHeader(name, value string) {
	if e.Headers == nil {
		e.Headers = make(map[string]string)
	}
	name = strings.ToLower(name)
	switch name {
	case "authorization", "proxy-authorization", "cookie":
		value = "[redacted]"
	case "user-agent":
		if e.UserAgent == "" {
			e.UserAgent = value
		}
	case "referer":
		if e.Referer == "" {
			e.Referer = value
		}
	}
	e.Headers[name] = value
}

// Decode percent-decodes up to three times, which undoes the double encoding
// used to slip payloads past filters. Malformed escapes are left as they are.
func Decode(s string) string {
	for i := 0; i < 3 && strings.Contains(s, "%"); i++ {
		next := unescapeLenient(s)
		if next == s {
			break
		}
		s = next
	}
	return s
}

func unescapeLenient(s string) string {
	if out, err := url.PathUnescape(s); err == nil {
		return out
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if out, err := url.PathUnescape(s[i : i+3]); err == nil {
				b.WriteString(out)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
