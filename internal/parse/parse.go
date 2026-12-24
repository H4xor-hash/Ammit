// Package parse turns log lines into normalized events.
package parse

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/H4xor-hash/Ammit/internal/event"
)

// ErrSkip marks a line that is valid but holds nothing the rules look at.
var ErrSkip = errors.New("not a record the rules use")

// Parser converts one log line into an event.
type Parser interface {
	Parse(line []byte) (*event.Event, error)
}

// Options tune a parser.
type Options struct {
	// Fields maps event fields to dotted JSON paths, for format "json".
	Fields map[string]string
	// TrustedProxies lists peers whose X-Forwarded-For header is believed.
	TrustedProxies []netip.Prefix
}

// Formats lists the accepted format names.
func Formats() []string {
	names := []string{"auto", "combined", "json"}
	for name := range presets {
		names = append(names, name)
	}
	for name := range sensors {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// New returns the parser for a format name. "auto" decides from the first line
// it can recognize and keeps that choice, so use one parser per file.
func New(format string, opts Options) (Parser, error) {
	var p Parser
	switch format {
	case "auto", "":
		p = &autoParser{}
	case "combined":
		p = combinedParser{}
	case "json":
		m, err := mappingFromFields(opts.Fields)
		if err != nil {
			return nil, err
		}
		p = &jsonParser{m: m}
	default:
		if sensor, ok := sensors[format]; ok {
			p = sensor()
			break
		}
		m, ok := presets[format]
		if !ok {
			return nil, fmt.Errorf("unknown log format %q (want one of %s)", format, strings.Join(Formats(), ", "))
		}
		p = &jsonParser{m: m}
	}
	return &clientIPParser{next: p, trusted: opts.TrustedProxies}, nil
}

// clientIPParser replaces the peer address with the real client when the peer
// is a trusted proxy.
type clientIPParser struct {
	next    Parser
	trusted []netip.Prefix
}

func (p *clientIPParser) Parse(line []byte) (*event.Event, error) {
	ev, err := p.next.Parse(line)
	if err != nil {
		return nil, err
	}
	ev.SrcIP = normalizeIP(ev.SrcIP)
	if len(p.trusted) > 0 && p.isTrusted(ev.SrcIP) {
		// Walk from the right: entries left of the first untrusted hop can be
		// forged by the client.
		hops := strings.Split(ev.Headers["x-forwarded-for"], ",")
		for i := len(hops) - 1; i >= 0; i-- {
			hop := normalizeIP(strings.TrimSpace(hops[i]))
			if _, err := netip.ParseAddr(hop); err != nil {
				break
			}
			ev.SrcIP = hop
			if !p.isTrusted(hop) {
				break
			}
		}
	}
	return ev, nil
}

func (p *clientIPParser) isTrusted(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, prefix := range p.trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// normalizeIP strips a port and unmaps IPv4-in-IPv6. Other text is unchanged.
func normalizeIP(s string) string {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().String()
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return a.Unmap().String()
	}
	return s
}
