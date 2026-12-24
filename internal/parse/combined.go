package parse

import (
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/H4xor-hash/Ammit/internal/event"
)

var errCombined = errors.New("not a common/combined log line")

// The user name before the timestamp is client-controlled and may contain
// spaces or a fake timestamp. Servers escape quotes inside it, so the first
// timestamp followed directly by a bare quote is the real one.
var combinedTime = regexp.MustCompile(` \[(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] "`)

// combinedParser reads the nginx and Apache common and combined formats, with
// an optional leading virtual host and an optional trailing quoted
// X-Forwarded-For field.
type combinedParser struct{}

func (combinedParser) Parse(line []byte) (*event.Event, error) {
	s := strings.TrimRight(string(line), "\r\n")
	loc := combinedTime.FindStringSubmatchIndex(s)
	if loc == nil {
		return nil, errCombined
	}
	ts, err := time.Parse("02/Jan/2006:15:04:05 -0700", s[loc[2]:loc[3]])
	if err != nil {
		return nil, errCombined
	}
	ev := &event.Event{Time: ts.UTC()}

	head := strings.Fields(s[:loc[0]])
	if len(head) < 3 {
		return nil, errCombined
	}
	ev.SrcIP = head[0]
	if !isIP(head[0]) && len(head) >= 4 && isIP(head[1]) {
		ev.Host, ev.SrcIP = head[0], head[1]
	}

	request, rest, ok := quoted(s[loc[1]-1:])
	if !ok {
		return nil, errCombined
	}
	parseRequestLine(ev, request)

	fields := strings.Fields(rest)
	if len(fields) < 2 {
		return nil, errCombined
	}
	if ev.Status, err = strconv.Atoi(fields[0]); err != nil {
		return nil, errCombined
	}
	ev.Bytes, _ = strconv.ParseInt(fields[1], 10, 64) // "-" means zero

	var extra []string
	for len(extra) < 3 {
		i := strings.IndexByte(rest, '"')
		if i < 0 {
			break
		}
		var v string
		if v, rest, ok = quoted(rest[i:]); !ok {
			break
		}
		if v == "-" {
			v = ""
		}
		extra = append(extra, v)
	}
	if len(extra) > 0 {
		ev.Referer = extra[0]
	}
	if len(extra) > 1 {
		ev.UserAgent = extra[1]
	}
	if len(extra) > 2 && extra[2] != "" {
		ev.SetHeader("X-Forwarded-For", extra[2])
	}
	return ev, nil
}

// parseRequestLine splits `METHOD target HTTP/x`. A malformed line, which is
// common for scanner probes, is kept whole as the URI.
func parseRequestLine(ev *event.Event, line string) {
	method, rest, ok := strings.Cut(line, " ")
	if !ok {
		ev.SetURI(line)
		return
	}
	ev.Method = method
	if i := strings.LastIndex(rest, " HTTP/"); i >= 0 {
		ev.Protocol = rest[i+1:]
		rest = rest[:i]
	}
	ev.SetURI(rest)
}

// quoted reads a double-quoted string at the start of s, undoing the \" \\ and
// \xHH escapes that nginx and Apache write.
func quoted(s string) (value, rest string, ok bool) {
	if s == "" || s[0] != '"' {
		return "", s, false
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			return b.String(), s[i+1:], true
		case c == '\\' && i+1 < len(s):
			if s[i+1] == 'x' && i+3 < len(s) {
				if n, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
					b.WriteByte(byte(n))
					i += 3
					continue
				}
			}
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(s[i])
			}
		default:
			b.WriteByte(c)
		}
	}
	return "", s, false
}

func isIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}
