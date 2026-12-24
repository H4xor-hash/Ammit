package ingest

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// CheckListen validates a syslog address such as udp://127.0.0.1:5514.
func CheckListen(address string) error {
	_, _, err := splitListen(address)
	return err
}

func splitListen(address string) (network, host string, err error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "udp" && u.Scheme != "tcp" || u.Port() == "" || u.Path != "" {
		return "", "", fmt.Errorf("%q: use udp://address:port or tcp://address:port", address)
	}
	return u.Scheme, u.Host, nil
}

// Headers of RFC 5424 and of the older BSD form that nginx and rsyslog send. In
// the older form the time, the host and the tag can each be missing. A log line
// can itself begin with an IPv6 address, so a host with colons must look like
// one, and a tag's colon must end the word.
var syslogHeaders = []*regexp.Regexp{
	regexp.MustCompile(`^<\d{1,3}>1 (?:\S+ ){5}(?:-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(?:\x{FEFF})?`),
	regexp.MustCompile(`^<\d{1,3}>` + syslogTime + `?(?:(?:[^\s:]+|[0-9a-fA-F.]*:[0-9a-fA-F:.]*[0-9a-fA-F]) )?[^ :\[]+(?:\[\d+\])?:(?: |$)`),
	regexp.MustCompile(`^<\d{1,3}>` + syslogTime + `?`),
}

const syslogTime = `(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d |\d{4}-\d\d-\d\dT\S+ )`

// Message returns the log line inside a syslog message.
func Message(data []byte) []byte {
	for _, header := range syslogHeaders {
		if loc := header.FindIndex(data); loc != nil {
			return data[loc[1]:]
		}
	}
	return data
}

// Syslog receives log lines sent by other computers. Only peers in allow are
// heard; an empty list means this computer only.
type Syslog struct {
	Listen string
	Allow  []netip.Prefix
	Line   func([]byte)

	mu     sync.Mutex
	open   map[io.Closer]bool
	closed bool
	wait   sync.WaitGroup
	Addr   net.Addr
}

const (
	maxConns  = 64
	idleLimit = 10 * time.Minute // a silent connection must not keep its place for ever
)

// Start opens the port. Receiving goes on until ctx ends.
func (s *Syslog) Start(ctx context.Context) error {
	network, address, err := splitListen(s.Listen)
	if err != nil {
		return err
	}
	if network == "udp" {
		conn, err := net.ListenPacket("udp", address)
		if err != nil {
			return err
		}
		s.Addr = conn.LocalAddr()
		s.track(conn)
		s.wait.Go(func() { s.packets(conn) })
	} else {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			return err
		}
		s.Addr = listener.Addr()
		s.track(listener)
		s.wait.Go(func() { s.accept(listener) })
	}
	context.AfterFunc(ctx, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.closed = true
		for c := range s.open {
			c.Close()
		}
	})
	return nil
}

// Wait returns when receiving has ended and every line was handed on.
func (s *Syslog) Wait() { s.wait.Wait() }

// track remembers what to close at the end.
func (s *Syslog) track(c io.Closer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open == nil {
		s.open = make(map[io.Closer]bool)
	}
	if s.open[c] = true; s.closed {
		c.Close()
	}
}

func (s *Syslog) release(c io.Closer) {
	c.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, c)
}

func (s *Syslog) allowed(addr net.Addr) bool {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	return len(s.Allow) == 0 && ip.IsLoopback() ||
		slices.ContainsFunc(s.Allow, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func (s *Syslog) packets(conn net.PacketConn) {
	buf := make([]byte, 64<<10)
	for {
		n, peer, err := conn.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err == nil && s.allowed(peer) {
			s.Line(Message(buf[:n]))
		}
	}
}

func (s *Syslog) accept(listener net.Listener) {
	slots := make(chan struct{}, maxConns)
	for {
		conn, err := listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !s.allowed(conn.RemoteAddr()) {
			conn.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			s.track(conn)
			s.wait.Go(func() {
				defer func() { <-slots }()
				defer s.release(conn)
				s.stream(conn)
			})
		default:
			conn.Close()
		}
	}
}

func (s *Syslog) stream(conn net.Conn) {
	sc := bufio.NewScanner(conn)
	sc.Buffer(nil, MaxLine)
	for conn.SetReadDeadline(time.Now().Add(idleLimit)) == nil && sc.Scan() {
		// Some senders put the length in front of each message.
		line := sc.Text()
		if n, rest, ok := strings.Cut(line, " "); ok && strings.HasPrefix(rest, "<") && strings.Trim(n, "0123456789") == "" {
			line = rest
		}
		s.Line(Message([]byte(line)))
	}
	if errors.Is(sc.Err(), bufio.ErrTooLong) {
		s.Line(nil)
	}
}
