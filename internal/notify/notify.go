// Package notify sends alerts to other systems: signed webhooks and syslog.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/H4xor-hash/Ammit/internal/config"
)

// Headers on every webhook request.
const (
	HeaderEvent     = "X-Ammit-Event" // alert, scan or action
	HeaderDelivery  = "X-Ammit-Delivery"
	HeaderSignature = "X-Ammit-Signature"
)

const (
	queueSize = 1000
	attempts  = 6
)

// Message is one thing to deliver.
type Message struct {
	Event string
	Body  []byte
	Short []byte // sent instead where Body does not fit; optional
}

// maxDatagram is what every system can send in one UDP packet.
const maxDatagram = 8000

// permanent marks an error that a retry will not cure.
type permanent struct{ error }

// Target delivers messages to one destination, in order, retrying when it is
// not reachable. Waiting messages are lost when the program stops.
type Target struct {
	Name   string
	Format string

	send  func(context.Context, Message) error
	log   func(string, ...any)
	queue chan Message
	wait  time.Duration // before the second attempt; doubles after each
	done  sync.WaitGroup
}

func (t *Target) start(ctx context.Context) {
	t.done.Go(func() {
		for m := range t.queue {
			t.deliver(ctx, m)
		}
	})
}

func (t *Target) deliver(ctx context.Context, m Message) {
	wait := t.wait
	for try := 1; ; try++ {
		err := t.send(ctx, m)
		if err == nil {
			return
		}
		if errors.As(err, new(permanent)) || try == attempts || ctx.Err() != nil {
			t.log("%s: gave up on one %s: %v", t.Name, m.Event, err)
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
		wait *= 2
	}
}

// Send queues a message without waiting for it.
func (t *Target) Send(m Message) {
	select {
	case t.queue <- m:
	default:
		t.log("%s: too many waiting messages, dropped one %s", t.Name, m.Event)
	}
}

// Close stops accepting messages and waits for the queue to empty. Cancel the
// context given to the constructor to stop sooner.
func (t *Target) Close() {
	close(t.queue)
	t.done.Wait()
}

func newTarget(ctx context.Context, name, format string, log func(string, ...any), send func(context.Context, Message) error) *Target {
	t := &Target{Name: name, Format: format, send: send, log: log, queue: make(chan Message, queueSize), wait: time.Second}
	t.start(ctx)
	return t
}

// NewWebhook posts messages to an HTTP address.
func NewWebhook(ctx context.Context, w config.Webhook, log func(string, ...any)) (*Target, error) {
	post, err := Poster(w)
	if err != nil {
		return nil, err
	}
	return newTarget(ctx, w.Name, w.Format, log, post), nil
}

// Poster returns a function that posts one message, once.
func Poster(w config.Webhook) (func(context.Context, Message) error, error) {
	secret, err := w.Secret.Read()
	if err != nil {
		return nil, fmt.Errorf("webhook %s: %w", w.Name, err)
	}
	value, err := w.HeaderValue.Read()
	if err != nil {
		return nil, fmt.Errorf("webhook %s: %w", w.Name, err)
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		// A redirect could carry the alert somewhere the operator did not name.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(ctx context.Context, m Message) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(m.Body))
		if err != nil {
			return permanent{err}
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "ammit")
		req.Header.Set(HeaderEvent, m.Event)
		req.Header.Set(HeaderDelivery, rand.Text())
		if w.Header != "" {
			req.Header.Set(w.Header, value)
		}
		if secret != "" {
			req.Header.Set(HeaderSignature, Sign(secret, time.Now(), m.Body))
		}
		resp, err := client.Do(req)
		if err != nil {
			// The address can hold a token, so leave it out of the message.
			var u *url.Error
			if errors.As(err, &u) {
				err = u.Err
			}
			return err
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		switch {
		case resp.StatusCode < 300:
			return nil
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			return errors.New("answered " + resp.Status)
		}
		return permanent{errors.New("answered " + resp.Status)}
	}, nil
}

// Sign returns the signature header for a body: the time and an HMAC-SHA256
// over "<time>.<body>".
func Sign(secret string, now time.Time, body []byte) string {
	stamp := strconv.FormatInt(now.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(stamp + "."))
	mac.Write(body)
	return "t=" + stamp + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// NewSyslog sends RFC 5424 messages over UDP, TCP or TLS.
func NewSyslog(ctx context.Context, s config.Syslog, log func(string, ...any)) (*Target, error) {
	u, err := url.Parse(s.Address)
	if err != nil {
		return nil, err
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "-"
	}
	var conn net.Conn
	dial := func(ctx context.Context) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if u.Scheme == "tls" {
			return (&tls.Dialer{}).DialContext(ctx, "tcp", u.Host)
		}
		return (&net.Dialer{}).DialContext(ctx, u.Scheme, u.Host)
	}
	return newTarget(ctx, s.Name, s.Format, log, func(ctx context.Context, m Message) error {
		if conn == nil {
			c, err := dial(ctx)
			if err != nil {
				return err
			}
			conn = c
		}
		body := m.Body
		if u.Scheme == "udp" && len(body) > maxDatagram && m.Short != nil {
			body = m.Short
		}
		// Facility 10 (security), severity 4 (warning).
		line := fmt.Sprintf("<84>1 %s %s ammit - %s - %s", time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
			strings.ReplaceAll(hostname, " ", "-"), m.Event, bytes.TrimSpace(body))
		switch u.Scheme {
		case "tcp":
			line += "\n"
		case "tls":
			line = strconv.Itoa(len(line)) + " " + line // RFC 5425
		}
		conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write([]byte(line)); err != nil {
			conn.Close()
			conn = nil
			if errors.Is(err, syscall.EMSGSIZE) {
				return permanent{err}
			}
			return err
		}
		return nil
	}), nil
}
