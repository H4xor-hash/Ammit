// Package api serves the REST interface described in api/openapi.yaml.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	spec "github.com/H4xor-hash/Ammit/api"
	"github.com/H4xor-hash/Ammit/internal/alert"
	"github.com/H4xor-hash/Ammit/internal/hostscan"
	"github.com/H4xor-hash/Ammit/internal/respond"
	"github.com/H4xor-hash/Ammit/internal/store"
)

const (
	maxEvents = 10 << 20
	maxJSON   = 64 << 10
)

// Status is the answer of /status.
type Status struct {
	Version    string    `json:"version"`
	Started    time.Time `json:"started"`
	Records    int64     `json:"records"`
	Unreadable int64     `json:"unreadable"`
	Rules      int       `json:"rules"`
	Sources    []string  `json:"sources"`
	Response   string    `json:"response"` // off, dry-run or on
}

// Scan is one scan started here or by the schedule.
type Scan struct {
	ID      string             `json:"id"`
	Kind    string             `json:"kind"`
	State   string             `json:"state"` // running, done or failed
	Started time.Time          `json:"started"`
	Ended   *time.Time         `json:"ended,omitempty"`
	Error   string             `json:"error,omitempty"`
	Reports []*hostscan.Report `json:"reports,omitempty"`
}

// ErrBusy means a scan is already running.
var ErrBusy = errors.New("a scan is already running")

// Counts says what became of pushed log lines.
type Counts struct {
	Accepted   int `json:"accepted"`
	Skipped    int `json:"skipped"`
	Unreadable int `json:"unreadable"`
}

// Backend is what the running program offers to the API.
type Backend interface {
	Status() Status
	Rules() ([]byte, error)
	Push(ctx context.Context, format, source string, lines io.Reader) (Counts, error)
	StartScan(kind string, bases []string) (Scan, error)
	Scans() []Scan
}

// Server answers API requests.
type Server struct {
	Token       string
	ScanTargets []netip.Prefix
	Store       *store.Store
	Respond     *respond.Manager
	Backend     Backend
	Log         func(string, ...any)
}

// problem is an error with the HTTP status to answer.
type problem struct {
	status int
	error
}

func bad(format string, args ...any) error {
	return problem{http.StatusBadRequest, fmt.Errorf(format, args...)}
}

type handler func(r *http.Request) (status int, body any, err error)

func (s *Server) routes() map[string]handler {
	return map[string]handler{
		"GET /api/v1/status":               func(*http.Request) (int, any, error) { return 200, s.Backend.Status(), nil },
		"GET /api/v1/alerts":               s.alerts,
		"GET /api/v1/alerts/{id}":          s.alert,
		"POST /api/v1/alerts/{id}/ack":     s.acknowledge,
		"POST /api/v1/events":              s.events,
		"GET /api/v1/rules":                s.rules,
		"GET /api/v1/scans":                func(*http.Request) (int, any, error) { return 200, wrap("scans", s.Backend.Scans()), nil },
		"POST /api/v1/scans":               s.startScan,
		"GET /api/v1/scans/{id}":           s.scan,
		"GET /api/v1/actions":              s.actions,
		"POST /api/v1/actions":             s.block,
		"POST /api/v1/actions/{id}/revert": s.revert,
		"GET /api/v1/audit":                s.audit,
	}
}

func wrap(name string, v any) map[string]any { return map[string]any{name: v} }

// Handler returns the whole API.
func (s *Server) Handler() http.Handler {
	private := http.NewServeMux()
	for pattern, h := range s.routes() {
		private.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			status, body, err := h(r)
			if err != nil {
				s.fail(w, r, err)
				return
			}
			reply(w, status, body)
		})
	}
	private.HandleFunc("GET /api/v1/openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		w.Write(spec.Spec)
	})
	private.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		reply(w, http.StatusNotFound, wrap("error", "no such path or method"))
	})

	public := http.NewServeMux()
	public.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, wrap("ok", true)) })
	want := sha256.Sum256([]byte(s.Token))
	public.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		got := sha256.Sum256([]byte(token)) // equal lengths, for a comparison in constant time
		if !ok || s.Token == "" || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			reply(w, http.StatusUnauthorized, wrap("error", "missing or wrong token"))
			return
		}
		private.ServeHTTP(w, r)
	})
	return public
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	status := http.StatusInternalServerError
	var p problem
	switch {
	case errors.As(err, &p):
		status = p.status
	case errors.As(err, new(*http.MaxBytesError)):
		status = http.StatusRequestEntityTooLarge
	case errors.Is(err, store.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, respond.ErrRefused), errors.Is(err, respond.ErrDisabled):
		status = http.StatusForbidden
	case errors.Is(err, ErrBusy):
		status = http.StatusConflict
	default:
		s.Log("api: %s %s: %v", r.Method, r.URL.Path, err)
	}
	reply(w, status, wrap("error", err.Error()))
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(body)
}

// decode reads a JSON body. Unknown keys are errors, so that a typo in a
// block request does not go unnoticed.
func decode(r *http.Request, v any, optional bool) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !(optional && errors.Is(err, io.EOF)) {
		return bad("request body: %w", err)
	}
	return nil
}

func limit(r *http.Request) (int, error) {
	text := r.URL.Query().Get("limit")
	if text == "" {
		return 100, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > 1000 {
		return 0, bad("limit must be from 1 to 1000")
	}
	return n, nil
}

func (s *Server) alerts(r *http.Request) (int, any, error) {
	n, err := limit(r)
	if err != nil {
		return 0, nil, err
	}
	q := r.URL.Query()
	var since time.Time
	if text := q.Get("since"); text != "" {
		if since, err = time.Parse(time.RFC3339, text); err != nil {
			return 0, nil, bad("since must look like 2026-01-31T12:00:00Z")
		}
	}
	level := 0
	if text := q.Get("min_attribution"); text != "" {
		if level = slices.Index(alert.Attributions, text); level < 0 {
			return 0, nil, bad("min_attribution must be one of %s", strings.Join(alert.Attributions, ", "))
		}
	}
	var acknowledged *bool
	if text := q.Get("acknowledged"); text != "" {
		v, err := strconv.ParseBool(text)
		if err != nil {
			return 0, nil, bad("acknowledged must be true or false")
		}
		acknowledged = &v
	}
	ip := q.Get("src_ip")
	return 200, wrap("alerts", s.Store.Alerts(n, func(a *store.Alert) bool {
		return !a.Updated.Before(since) && slices.Index(alert.Attributions, a.Attribution) >= level &&
			(ip == "" || a.SrcIP == ip) && (acknowledged == nil || *acknowledged == (a.Acknowledged != nil))
	})), nil
}

func (s *Server) alert(r *http.Request) (int, any, error) {
	a, err := s.Store.Alert(r.PathValue("id"))
	return 200, a, err
}

func (s *Server) acknowledge(r *http.Request) (int, any, error) {
	var body struct{ By, Note string }
	if err := decode(r, &body, true); err != nil {
		return 0, nil, err
	}
	id := r.PathValue("id")
	a, err := s.Store.Acknowledge(id, store.Ack{Time: time.Now().UTC(), By: body.By, Note: body.Note})
	if err == nil {
		err = s.Store.Record("api", "alert acknowledged", id, strings.TrimSpace(body.By+" "+body.Note))
	}
	return 200, a, err
}

func (s *Server) events(r *http.Request) (int, any, error) {
	format, source := r.URL.Query().Get("format"), r.URL.Query().Get("source")
	if format == "" {
		format = "auto"
	}
	if source == "" {
		source = "api"
	}
	counts, err := s.Backend.Push(r.Context(), format, source, http.MaxBytesReader(nil, r.Body, maxEvents))
	if err != nil && !errors.As(err, new(*http.MaxBytesError)) {
		err = bad("%w", err)
	}
	return 200, counts, err
}

func (s *Server) rules(*http.Request) (int, any, error) {
	data, err := s.Backend.Rules()
	return 200, json.RawMessage(data), err
}

func (s *Server) startScan(r *http.Request) (int, any, error) {
	var body struct {
		Kind    string
		Targets []string
		Port    int
	}
	if err := decode(r, &body, false); err != nil {
		return 0, nil, err
	}
	var bases []string
	switch body.Kind {
	case "host":
		if len(body.Targets) > 0 {
			return 0, nil, bad("targets are for kind net")
		}
	case "net":
		if body.Port == 0 {
			body.Port = 8787
		}
		if body.Port < 1 || body.Port > 65535 {
			return 0, nil, bad("port must be from 1 to 65535")
		}
		for _, t := range body.Targets {
			if err := s.allowTarget(t); err != nil {
				return 0, nil, err
			}
		}
		var err error
		if bases, err = hostscan.ParseTargets(body.Targets, body.Port); err != nil {
			return 0, nil, bad("%w", err)
		}
	default:
		return 0, nil, bad("kind must be host or net")
	}
	scan, err := s.Backend.StartScan(body.Kind, bases)
	if err == nil {
		err = s.Store.Record("api", body.Kind+" scan started", strings.Join(body.Targets, " "), "scan "+scan.ID)
	}
	return http.StatusAccepted, scan, err
}

// allowTarget keeps a leaked token from turning the program into a scanner of
// any address. Names are refused, since they can change what they point to.
func (s *Server) allowTarget(target string) error {
	prefix, err := netip.ParsePrefix(target)
	if err != nil {
		addr, err := netip.ParseAddr(target)
		if err != nil {
			return bad("target %q: only addresses and ranges can be scanned through the API", target)
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	for _, p := range s.ScanTargets {
		if p.Bits() <= prefix.Bits() && p.Contains(prefix.Addr()) {
			return nil
		}
	}
	return problem{http.StatusForbidden, fmt.Errorf("target %q is not covered by api.scan_targets", target)}
}

func (s *Server) scan(r *http.Request) (int, any, error) {
	for _, scan := range s.Backend.Scans() {
		if scan.ID == r.PathValue("id") {
			return 200, scan, nil
		}
	}
	return 0, nil, store.ErrNotFound
}

func (s *Server) actions(r *http.Request) (int, any, error) {
	state := r.URL.Query().Get("state")
	if state != "" && !slices.Contains([]string{"active", "reverted", "failed"}, state) {
		return 0, nil, bad("state must be active, reverted or failed")
	}
	return 200, wrap("actions", s.Store.Actions(1000, func(a *store.Action) bool { return state == "" || a.State == state })), nil
}

func (s *Server) block(r *http.Request) (int, any, error) {
	var body struct {
		IP       string `json:"ip"`
		Duration string `json:"duration"`
		Via      string `json:"via"`
		Reason   string `json:"reason"`
		AlertID  string `json:"alert_id"`
	}
	if err := decode(r, &body, false); err != nil {
		return 0, nil, err
	}
	request := respond.Request{IP: body.IP, Via: body.Via, Reason: body.Reason, AlertID: body.AlertID, Actor: "api"}
	if body.Duration != "" {
		d, err := time.ParseDuration(body.Duration)
		if err != nil || d <= 0 {
			return 0, nil, bad("duration must look like 30m or 2h")
		}
		request.Duration = d
	}
	// A caller that hangs up must not stop a firewall change half way.
	a, err := s.Respond.Block(context.WithoutCancel(r.Context()), request)
	if err != nil && !errors.Is(err, respond.ErrRefused) && !errors.Is(err, respond.ErrDisabled) {
		err = problem{http.StatusBadGateway, err}
	}
	return http.StatusCreated, a, err
}

func (s *Server) revert(r *http.Request) (int, any, error) {
	a, err := s.Respond.Revert(context.WithoutCancel(r.Context()), r.PathValue("id"), "api")
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		err = problem{http.StatusBadGateway, err}
	}
	return 200, a, err
}

func (s *Server) audit(r *http.Request) (int, any, error) {
	n, err := limit(r)
	return 200, wrap("audit", s.Store.AuditTrail(n)), err
}
