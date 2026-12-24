package ingest

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type tail struct {
	t     *testing.T
	f     *Follower
	lines chan string
	stop  func()
}

func follow(t *testing.T, path string, start *Position, fromStart bool) *tail {
	t.Helper()
	lines := make(chan string, 100)
	f := &Follower{Path: path, Start: start, FromStart: fromStart, Poll: 5 * time.Millisecond,
		Open: func() {}, Error: func(error) {},
		Line: func(b []byte) { lines <- strings.TrimSpace(string(b)) }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		f.Run(ctx)
		close(done)
	}()
	stop := func() { cancel(); <-done }
	t.Cleanup(stop)
	return &tail{t, f, lines, stop}
}

func (l *tail) want(lines ...string) {
	l.t.Helper()
	for _, want := range lines {
		select {
		case got := <-l.lines:
			if got != want {
				l.t.Fatalf("got line %q, want %q", got, want)
			}
		case <-time.After(5 * time.Second):
			l.t.Fatalf("no line, want %q", want)
		}
	}
}

func (l *tail) quiet() {
	l.t.Helper()
	select {
	case got := <-l.lines:
		l.t.Fatalf("unexpected line %q", got)
	case <-time.After(60 * time.Millisecond):
	}
}

func add(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func TestFollowRotationAndTruncation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	add(t, path, "#fields\ta\nold\n")
	l := follow(t, path, nil, false)
	l.want("#fields\ta") // header lines are read, old entries are not
	l.quiet()
	add(t, path, "one\ntw")
	l.want("one")
	l.quiet()
	add(t, path, "o\n")
	l.want("two")

	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	add(t, path+".1", "late\n")
	l.want("late")
	add(t, path, "")
	l.quiet()
	add(t, path+".1", "later\n") // the server has not opened the new file yet
	l.want("later")
	add(t, path, "three\n")
	l.want("three")
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	l.quiet()
	add(t, path, "4\n")
	l.want("4")
}

func TestFollowResumes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	add(t, path, "one\n")
	l := follow(t, path, nil, true)
	l.want("one")
	add(t, path, "unfinished")
	l.quiet()
	l.stop()
	pos := l.f.Position()
	add(t, path, " line\nthree\n")
	follow(t, path, pos, false).want("unfinished line", "three")

	// Another file under the same name is read from its start.
	if err := os.WriteFile(path, []byte("new file\nx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	follow(t, path, pos, false).want("new file", "x")
}

func TestFollowFileThatAppearsLater(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	l := follow(t, path, nil, false)
	l.quiet()
	add(t, path, "first\n")
	l.want("first")
}

func TestFollowDropsLongLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	add(t, path, strings.Repeat("x", MaxLine+10)+"\nnext\n")
	follow(t, path, nil, true).want("", "next")
}

func TestSyslogMessage(t *testing.T) {
	for in, want := range map[string]string{
		`<190>Dec 23 10:00:00 web1 nginx: 192.0.2.1 - - [x] "GET /"`:  `192.0.2.1 - - [x] "GET /"`,
		`<190>Dec  3 10:00:00 web1 nginx[12]: a: b`:                   `a: b`,
		`<190>1 2026-12-23T10:00:00Z web1 app 12 - - {"a":1}`:         `{"a":1}`,
		`<190>1 2026-12-23T10:00:00Z web1 app 12 - [x@1 a="b"] {}`:    `{}`,
		`<190>Dec 23 10:00:00 nginx: 2001:db8::1 - - [x]`:             `2001:db8::1 - - [x]`,
		`<190>Dec 23 10:00:00 2001:db8::5 nginx: 2001:db8::1 - - [x]`: `2001:db8::1 - - [x]`,
		`<190>Dec 23 10:00:00 2001:db8::1 - - [x]`:                    `2001:db8::1 - - [x]`,
		`<190>Dec 23 10:00:00 192.0.2.1 - - [x]`:                      `192.0.2.1 - - [x]`,
		`<190>nginx: 2001:db8::1 - - [x]`:                             `2001:db8::1 - - [x]`,
		`<190>2026-12-23T10:00:00+01:00 web1 nginx: a`:                `a`,
		`192.0.2.1 - - plain`:                                         `192.0.2.1 - - plain`,
	} {
		if got := string(Message([]byte(in))); got != want {
			t.Errorf("%q: got %q", in, got)
		}
	}
}

func TestSyslogReceives(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		for _, allow := range [][]netip.Prefix{nil, {netip.MustParsePrefix("198.51.100.0/24")}} {
			lines := make(chan string, 1)
			s := &Syslog{Listen: network + "://127.0.0.1:0", Allow: allow, Line: func(b []byte) { lines <- string(b) }}
			ctx, cancel := context.WithCancel(context.Background())
			if err := s.Start(ctx); err != nil {
				t.Fatal(err)
			}
			conn, err := net.Dial(network, s.Addr.String())
			if err != nil {
				t.Fatal(err)
			}
			conn.Write([]byte("<190>Dec 23 10:00:00 web1 nginx: hello\n"))
			select {
			case got := <-lines:
				if allow != nil || strings.TrimSpace(got) != "hello" {
					t.Errorf("%s: got %q with allow %v", network, got, allow)
				}
			case <-time.After(300 * time.Millisecond):
				if allow == nil {
					t.Errorf("%s: nothing received", network)
				}
			}
			conn.Close()
			cancel()
		}
	}
	for _, bad := range []string{"", "127.0.0.1:514", "http://x:1", "udp://127.0.0.1"} {
		if CheckListen(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestFollowResumesAnEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	add(t, path, "")
	l := follow(t, path, nil, false)
	l.quiet()
	l.stop()
	add(t, path, "while stopped\n")
	follow(t, path, l.f.Position(), false).want("while stopped")
}

func TestSyslogForgetsClosedConnections(t *testing.T) {
	lines := make(chan string, 200)
	s := &Syslog{Listen: "tcp://127.0.0.1:0", Line: func(b []byte) { lines <- string(b) }}
	ctx, cancel := context.WithCancel(context.Background())
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	for range 100 { // more than may be open at a time
		conn, err := net.Dial("tcp", s.Addr.String())
		if err != nil {
			t.Fatal(err)
		}
		conn.Write([]byte("x\n"))
		<-lines
		conn.Close()
	}
	open := func() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.open) }
	for end := time.Now().Add(5 * time.Second); open() > 1 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	if n := open(); n != 1 { // the listener
		t.Errorf("%d still remembered", n)
	}
	cancel()
	s.Wait()
}
