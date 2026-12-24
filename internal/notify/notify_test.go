package notify

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/H4xor-hash/Ammit/internal/config"
)

type memory struct {
	sync.Mutex
	lines []string
}

func (m *memory) log(format string, args ...any) {
	m.Lock()
	defer m.Unlock()
	m.lines = append(m.lines, fmt.Sprintf(format, args...))
}

func TestWebhookSignsAndRetries(t *testing.T) {
	t.Setenv("HOOK_SECRET", "s3cret")
	t.Setenv("HOOK_KEY", "key1")
	calls := 0
	var signature, body, key string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls++; calls < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		data, _ := io.ReadAll(r.Body)
		signature, body, key = r.Header.Get(HeaderSignature), string(data), r.Header.Get("X-Key")
	}))
	defer server.Close()
	var out memory
	target, err := NewWebhook(context.Background(), config.Webhook{Name: "hook", URL: server.URL, Secret: "env:HOOK_SECRET", Header: "X-Key", HeaderValue: "env:HOOK_KEY"}, out.log)
	if err != nil {
		t.Fatal(err)
	}
	target.wait = time.Millisecond
	target.Send(Message{Event: "alert", Body: []byte(`{"id":"a"}`)})
	target.Close()
	if calls != 3 || body != `{"id":"a"}` || key != "key1" || len(out.lines) != 0 {
		t.Fatalf("%d calls, body %q, key %q, log %q", calls, body, key, out.lines)
	}
	var stamp int64
	if _, err := fmt.Sscanf(signature, "t=%d,", &stamp); err != nil || signature != Sign("s3cret", time.Unix(stamp, 0), []byte(body)) {
		t.Errorf("signature %q", signature)
	}
}

func TestWebhookGivesUp(t *testing.T) {
	calls := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls[r.URL.Path]++
		switch r.URL.Path {
		case "/bad":
			w.WriteHeader(http.StatusBadRequest)
		case "/move":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	for path, want := range map[string]int{"/bad": 1, "/move": 1, "/down": attempts} {
		var out memory
		target, err := NewWebhook(context.Background(), config.Webhook{Name: "hook", URL: server.URL + path}, out.log)
		if err != nil {
			t.Fatal(err)
		}
		target.wait = time.Microsecond
		target.Send(Message{Event: "alert"})
		target.Close()
		if calls[path] != want || len(out.lines) != 1 || strings.Contains(out.lines[0], server.URL) {
			t.Errorf("%s: %d calls, log %q", path, calls[path], out.lines)
		}
	}
	if calls["/elsewhere"] != 0 {
		t.Error("followed a redirect")
	}
}

func TestSyslog(t *testing.T) {
	const want = " ammit - alert - CEF:0|x"
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	got := make(chan string, 2)
	go func() {
		buf := make([]byte, 1000)
		n, _, _ := udp.ReadFrom(buf)
		got <- string(buf[:n])
	}()
	go func() {
		conn, err := tcp.Accept()
		if err == nil {
			line, _ := bufio.NewReader(conn).ReadString('\n')
			got <- strings.TrimSuffix(line, "\n")
		}
	}()
	for _, address := range []string{"udp://" + udp.LocalAddr().String(), "tcp://" + tcp.Addr().String()} {
		target, err := NewSyslog(context.Background(), config.Syslog{Name: "s", Address: address}, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		target.Send(Message{Event: "alert", Body: []byte("CEF:0|x\n")})
		target.Close()
	}
	for range 2 {
		select {
		case line := <-got:
			if !strings.HasPrefix(line, "<84>1 ") || !strings.HasSuffix(line, want) {
				t.Errorf("got %q", line)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("nothing received")
		}
	}
}

// A client can make its alert too big for UDP. That must not hold up others.
func TestSyslogOversized(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	target, err := NewSyslog(context.Background(), config.Syslog{Name: "s", Address: "udp://" + udp.LocalAddr().String()}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	big := bytes.Repeat([]byte("x"), 100_000)
	target.Send(Message{Event: "alert", Body: big})
	target.Send(Message{Event: "alert", Body: big, Short: []byte("short")})
	begin := time.Now()
	target.Close()
	if took := time.Since(begin); took > time.Second {
		t.Errorf("took %s", took)
	}
	udp.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1000)
	if n, _, err := udp.ReadFrom(buf); err != nil || !strings.HasSuffix(string(buf[:n]), " short") {
		t.Errorf("got %q, %v", buf[:n], err)
	}
}
