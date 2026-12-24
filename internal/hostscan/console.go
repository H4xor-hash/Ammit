package hostscan

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxTargets = 4096
	maxBody    = 2 << 20
)

// newClient returns a client that sends plain GET requests straight to the
// address: no proxy from the environment, no redirects. Certificates are not
// checked, because consoles often have self-signed ones and nothing secret is
// sent.
func newClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			TLSHandshakeTimeout: timeout,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type answer struct {
	status int
	header http.Header
	body   []byte
}

func get(ctx context.Context, client *http.Client, url string) (*answer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ammit-scan")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	return &answer{resp.StatusCode, resp.Header, body}, nil
}

// console compares a web server with what the ARTEX console answers before
// login. It reports whether anything answered.
func (s *scanner) console(ctx context.Context, client *http.Client, base string) (bool, error) {
	home, err := get(ctx, client, base+"/")
	if err != nil {
		return false, err
	}
	title, logo := s.ind["AX-5013"].Values[0], s.ind["AX-5013"].Values[1]
	if strings.Contains(string(home.body), "<title>"+title+"</title>") {
		s.add("AX-5013", base, "console page title")
		return true, nil
	}
	if a, err := get(ctx, client, base+"/logo.png"); err == nil && a.status == http.StatusOK {
		if sum := sha256.Sum256(a.body); hex.EncodeToString(sum[:]) == logo {
			s.add("AX-5013", base, "console logo")
			return true, nil
		}
	}
	paths := s.ind["AX-5014"].Values
	health, err := get(ctx, client, base+paths[0])
	if err != nil || health.status != http.StatusOK || !sameJSON(health.body, `{"ok":true}`) || !artexHeaders(health.header) {
		return true, nil
	}
	status, err := get(ctx, client, base+paths[1])
	if err != nil || status.status != http.StatusOK || !(sameJSON(status.body, `{"initialized":true}`) || sameJSON(status.body, `{"initialized":false}`)) {
		return true, nil
	}
	refused, err := get(ctx, client, base+paths[2])
	if err == nil && refused.status == http.StatusUnauthorized && sameJSON(refused.body, `{"error":"Unauthorized"}`) {
		s.add("AX-5014", base, "health, status and refusal answers match")
	}
	return true, nil
}

func (s *scanner) proxy(ctx context.Context, client *http.Client, base string) {
	a, err := get(ctx, client, base+"/")
	if err == nil && a.status == http.StatusBadRequest && strings.Contains(string(a.body), s.ind["AX-5015"].Values[0]) {
		s.add("AX-5015", base, "answer to a direct request")
	}
}

func artexHeaders(h http.Header) bool {
	return h.Get("Server") == "" && h.Get("X-Content-Type-Options") == "nosniff" &&
		h.Get("Referrer-Policy") == "same-origin" && h.Get("X-Frame-Options") == "SAMEORIGIN" &&
		h.Get("Content-Security-Policy") == "frame-ancestors 'self'"
}

func sameJSON(body []byte, want string) bool {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return false
	}
	got, err := json.Marshal(v)
	return err == nil && string(got) == want
}

// reason drops the "Get <url>" prefix that the HTTP client adds.
func reason(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err
	}
	return err
}

// ParseTargets turns addresses, CIDR ranges, host names, host:port pairs and
// http(s) URLs into base URLs. port applies where a target names none.
func ParseTargets(targets []string, port int) ([]string, error) {
	var out []string
	add := func(host string) { out = append(out, "http://"+net.JoinHostPort(host, fmt.Sprint(port))) }
	for _, t := range targets {
		if strings.Contains(t, "://") {
			u, err := url.Parse(t)
			if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" || u.User != nil {
				return nil, fmt.Errorf("target %q: use http://host:port or https://host:port", t)
			}
			out = append(out, u.Scheme+"://"+u.Host)
		} else if prefix, err := netip.ParsePrefix(t); err == nil {
			prefix = prefix.Masked()
			if bits := prefix.Addr().BitLen() - prefix.Bits(); bits > 12 {
				return nil, fmt.Errorf("target %q: larger than %d addresses, split it up", t, maxTargets)
			}
			for a := prefix.Addr(); a.IsValid() && prefix.Contains(a); a = a.Next() {
				add(a.String())
			}
		} else if a, err := netip.ParseAddr(t); err == nil {
			add(a.String())
		} else if host, p, err := net.SplitHostPort(t); err == nil && host != "" && p != "" {
			out = append(out, "http://"+net.JoinHostPort(host, p))
		} else if t != "" && !strings.ContainsAny(t, ":/ ") {
			add(t)
		} else {
			return nil, fmt.Errorf("target %q: not an address, range, host name or URL", t)
		}
		if len(out) > maxTargets {
			return nil, fmt.Errorf("more than %d addresses; scan them in parts", maxTargets)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no targets")
	}
	return out, nil
}

// ScanNet asks each base URL whether it is an ARTEX console, with GET requests
// only. It returns one report per base URL, in order.
func ScanNet(ctx context.Context, bases []string, timeout time.Duration) ([]*Report, error) {
	reports := make([]*Report, len(bases))
	client := newClient(timeout)
	var wg sync.WaitGroup
	slots := make(chan struct{}, 32)
	for i, base := range bases {
		s, err := newScanner(system{hostname: strings.SplitN(base, "://", 2)[1]}, "net")
		if err != nil {
			return nil, err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			if answered, err := s.console(ctx, client, base); answered {
				s.check("console", "ok", "")
				s.proxy(ctx, client, base)
			} else {
				s.check("console", "skipped", "no web server answered: "+short(reason(err)))
			}
			s.report.finish()
			reports[i] = s.report
		}()
	}
	wg.Wait()
	return reports, ctx.Err()
}
