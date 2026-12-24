// Package daemon is the long-running part of the program: it reads logs as
// they grow, raises alerts and serves the API.
package daemon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/H4xor-hash/Ammit/internal/alert"
	"github.com/H4xor-hash/Ammit/internal/api"
	"github.com/H4xor-hash/Ammit/internal/config"
	"github.com/H4xor-hash/Ammit/internal/detect"
	"github.com/H4xor-hash/Ammit/internal/event"
	"github.com/H4xor-hash/Ammit/internal/hostscan"
	"github.com/H4xor-hash/Ammit/internal/ingest"
	"github.com/H4xor-hash/Ammit/internal/notify"
	"github.com/H4xor-hash/Ammit/internal/output"
	"github.com/H4xor-hash/Ammit/internal/parse"
	"github.com/H4xor-hash/Ammit/internal/respond"
	"github.com/H4xor-hash/Ammit/internal/store"
)

// Options are what the command line adds to the config.
type Options struct {
	Config    *config.Config
	Rules     []*detect.Rule
	RulesJSON func() ([]byte, error)
	Version   string
	FromStart bool
	Stdout    io.Writer
	Log       func(string, ...any)
	// Ready is called once with the API address, or nil without an API.
	Ready func(net.Addr)
}

type daemon struct {
	Options
	cfg       *config.Config
	store     *store.Store
	respond   *respond.Manager
	out       *output.Writer
	targets   []*notify.Target
	events    chan *event.Event
	last      chan struct{} // closed when no more events will come
	finished  chan struct{} // closed when all events were checked
	blocks    chan *alert.Alert
	started   time.Time
	records   atomic.Int64
	bad       atomic.Int64
	sources   []string
	followers []*ingest.Follower
	listeners []*ingest.Syslog

	outMu sync.Mutex // guards out

	scanMu sync.Mutex
	scans  []api.Scan // newest first
	scan   sync.WaitGroup
	ctx    context.Context
}

// Run works until ctx ends.
func Run(ctx context.Context, opts Options) (err error) {
	d := &daemon{Options: opts, cfg: opts.Config, started: time.Now().UTC(), ctx: ctx,
		events: make(chan *event.Event, 1000), last: make(chan struct{}), finished: make(chan struct{}), blocks: make(chan *alert.Alert, 1000)}
	if d.out, err = output.New(opts.Stdout, d.cfg.Output.Format, opts.Version); err != nil {
		return err
	}
	if d.store, err = store.Open(d.cfg.StateDir); err != nil {
		return fmt.Errorf("state_dir: %w", err)
	}
	defer d.store.Close()
	protected := slices.Concat(config.Prefixes(d.cfg.TrustedProxies), config.Prefixes(d.cfg.Detection.IgnoreSources))
	if d.respond, err = respond.New(ctx, d.cfg.Response, protected, d.store, opts.Log); err != nil {
		return err
	}
	// The deliveries get a little time of their own when the program stops.
	deliver, stopDelivery := context.WithCancel(context.WithoutCancel(ctx))
	defer stopDelivery()
	if err := d.connect(deliver); err != nil {
		return err
	}

	var readers sync.WaitGroup
	if err := d.read(&readers); err != nil {
		return err
	}
	server, addr, err := d.serve()
	if err != nil {
		return err
	}
	if opts.Ready != nil {
		opts.Ready(addr)
	}
	if d.cfg.Scan.HostEvery > 0 {
		readers.Go(d.schedule)
	}

	go d.process()
	var response sync.WaitGroup
	response.Go(func() { d.respondTo(ctx) })
	<-ctx.Done()

	// Stop reading first, then check what was read, then save how far that was.
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if server != nil {
		server.Shutdown(stop)
	}
	readers.Wait()
	for _, s := range d.listeners {
		s.Wait()
	}
	d.scan.Wait()
	close(d.last)
	<-d.finished
	d.savePositions()
	response.Wait()
	d.respond.Close(stop)
	context.AfterFunc(stop, stopDelivery)
	for _, t := range d.targets {
		t.Close()
	}
	return nil
}

func (d *daemon) connect(ctx context.Context) error {
	for _, w := range d.cfg.Notify.Webhooks {
		t, err := notify.NewWebhook(ctx, w, d.Log)
		if err != nil {
			return err
		}
		d.targets = append(d.targets, t)
	}
	for _, s := range d.cfg.Notify.Syslog {
		t, err := notify.NewSyslog(ctx, s, d.Log)
		if err != nil {
			return err
		}
		d.targets = append(d.targets, t)
	}
	return nil
}

// read starts one reader per source.
func (d *daemon) read(readers *sync.WaitGroup) error {
	positions := d.store.Positions()
	for _, src := range d.cfg.Sources {
		if !src.IsEnabled() {
			continue
		}
		d.sources = append(d.sources, src.Name)
		line, reset, err := d.liner(src)
		if err != nil {
			return err
		}
		if src.Listen != "" {
			s := &ingest.Syslog{Listen: src.Listen, Allow: config.Prefixes(src.Allow), Line: line}
			if err := s.Start(d.ctx); err != nil {
				return fmt.Errorf("source %s: %w", src.Name, err)
			}
			d.listeners = append(d.listeners, s)
			continue
		}
		f := &ingest.Follower{
			Path: src.Path, Start: positions[src.Path], FromStart: d.FromStart, Open: reset, Line: line,
			Error: func(err error) { d.Log("source %s: %v", src.Name, err) },
		}
		d.followers = append(d.followers, f)
		readers.Go(func() { f.Run(d.ctx) })
	}
	return nil
}

// liner returns a function that parses one line of a source, and one that
// starts over for a new file. The first problem of each file is logged.
func (d *daemon) liner(src config.Source) (line func([]byte), reset func(), err error) {
	opts := parse.Options{Fields: src.Fields, TrustedProxies: config.Prefixes(d.cfg.TrustedProxies)}
	var mu sync.Mutex // syslog has a goroutine per connection
	parser, err := parse.New(src.Format, opts)
	complained := false
	reset = func() {
		mu.Lock()
		defer mu.Unlock()
		parser, _ = parse.New(src.Format, opts)
		complained = false
	}
	line = func(data []byte) {
		mu.Lock()
		ev, err := parseLine(parser, data)
		first := err != nil && !errors.Is(err, parse.ErrSkip) && !complained
		complained = complained || first
		mu.Unlock()
		if first {
			d.Log("source %s: a line could not be read: %v", src.Name, err)
		}
		d.take(ev, err, src.Name)
	}
	return line, reset, err
}

func parseLine(p parse.Parser, data []byte) (*event.Event, error) {
	if data == nil {
		return nil, fmt.Errorf("longer than %d bytes", ingest.MaxLine)
	}
	return p.Parse(data)
}

// take counts a parsed line and passes its event on.
func (d *daemon) take(ev *event.Event, err error, source string) {
	if err != nil {
		if !errors.Is(err, parse.ErrSkip) {
			d.bad.Add(1)
		}
		return
	}
	ev.Source = source
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	select {
	case d.events <- ev:
	case <-d.finished:
	}
}

// process runs the rules. It is the only user of the engine.
func (d *daemon) process() {
	defer close(d.finished)
	det := d.cfg.Detection
	engine := detect.NewEngine(d.Options.Rules, detect.Options{MinScore: det.MinScore, SessionGap: det.SessionGap, Live: true})
	ignored := config.Prefixes(det.IgnoreSources)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	check := func(ev *event.Event) {
		d.records.Add(1)
		if addr, err := netip.ParseAddr(ev.SrcIP); err == nil && slices.ContainsFunc(ignored, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			return
		}
		for _, a := range engine.Process(ev) {
			d.alert(a)
		}
	}
	for {
		select {
		case ev := <-d.events:
			check(ev)
		case now := <-tick.C:
			for _, a := range engine.Expire(now) {
				d.alert(a)
			}
		case <-d.last:
			for len(d.events) > 0 {
				check(<-d.events)
			}
			for _, a := range engine.Flush() {
				d.alert(a)
			}
			return
		}
	}
}

// respondTo blocks and unblocks. It is apart from process because a firewall or
// a webhook can take long to answer.
func (d *daemon) respondTo(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case a := <-d.blocks:
			d.respond.Automatic(ctx, a)
		case <-tick.C:
			d.respond.Expire(ctx)
		}
	}
}

// alert stores every version of an alert and announces the ones with news. A
// client that goes on is blocked again if its block has ended or failed.
func (d *daemon) alert(a *alert.Alert) {
	if !a.Closed {
		defer func() {
			select {
			case d.blocks <- a:
			default: // comes again while the client goes on
			}
		}()
	}
	if a.Repeat {
		d.warn(d.store.PutAlert(a))
		return
	}
	if a.Closed {
		if _, err := d.store.Alert(a.ID); err == nil {
			d.warn(d.store.PutAlert(a))
			return
		}
		a.Closed = false // ended before it was ever reported
	}
	d.warn(d.store.PutAlert(a))
	d.outMu.Lock()
	d.warn(d.out.Write(a))
	d.outMu.Unlock()
	if slices.Index(alert.Attributions, a.Attribution) >= slices.Index(alert.Attributions, d.cfg.Notify.MinAttribution) {
		short := *a
		short.Rules = slices.Clone(a.Rules)
		for i := range short.Rules {
			short.Rules[i].Samples = []alert.Sample{}
		}
		d.send("alert", func(w *output.Writer) error { return w.Write(a) }, func(w *output.Writer) error { return w.Write(&short) })
	}
}

func (d *daemon) warn(err error) {
	if err != nil {
		d.Log("%v", err)
	}
}

// send queues a message for every target. short may be nil.
func (d *daemon) send(kind string, full, short func(*output.Writer) error) {
	for _, t := range d.targets {
		body, err := d.render(t.Format, full)
		var brief []byte
		if err == nil && short != nil {
			brief, err = d.render(t.Format, short)
		}
		if d.warn(err); err == nil && len(body) > 0 {
			t.Send(notify.Message{Event: kind, Body: body, Short: brief})
		}
	}
}

func (d *daemon) render(format string, write func(*output.Writer) error) ([]byte, error) {
	var out bytes.Buffer
	w, err := output.New(&out, format, d.Version)
	if err == nil {
		err = write(w)
	}
	return out.Bytes(), err
}

func (d *daemon) savePositions() {
	positions := make(map[string]*ingest.Position)
	for _, f := range d.followers {
		if p := f.Position(); p != nil {
			positions[f.Path] = p
		}
	}
	d.warn(d.store.SavePositions(positions))
}

// serve starts the API when it is switched on.
func (d *daemon) serve() (*http.Server, net.Addr, error) {
	c := d.cfg.API
	if !c.Enabled {
		return nil, nil, nil
	}
	token, err := d.token()
	if err != nil {
		return nil, nil, err
	}
	listener, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return nil, nil, fmt.Errorf("api: %w", err)
	}
	if ap, err := netip.ParseAddrPort(listener.Addr().String()); err == nil && !ap.Addr().IsLoopback() && c.TLSCert == "" {
		d.Log("api: %s can be reached from other computers without encryption; set tls_cert and tls_key", listener.Addr())
	}
	s := &api.Server{Token: token, ScanTargets: config.Prefixes(c.ScanTargets), Store: d.store, Respond: d.respond, Backend: d, Log: d.Log}
	server := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, WriteTimeout: time.Minute, IdleTimeout: time.Minute}
	go func() {
		var err error
		if c.TLSCert != "" {
			err = server.ServeTLS(listener, c.TLSCert, c.TLSKey)
		} else {
			err = server.Serve(listener)
		}
		if !errors.Is(err, http.ErrServerClosed) {
			d.Log("api: stopped: %v", err)
		}
	}()
	return server, listener.Addr(), nil
}

// token returns the configured API token, or makes one in the state folder.
func (d *daemon) token() (string, error) {
	if d.cfg.API.Token != "" {
		token, err := d.cfg.API.Token.Read()
		if err != nil {
			return "", fmt.Errorf("api.token: %w", err)
		}
		if len(token) < 16 {
			return "", errors.New("api.token: use at least 16 characters")
		}
		return token, nil
	}
	if d.cfg.StateDir == "" {
		return "", errors.New("the API needs a token: set api.token, or state_dir to have one made")
	}
	path := filepath.Join(d.cfg.StateDir, "api-token")
	if token, err := config.Secret("file:" + path).Read(); err == nil {
		return token, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("api token: %w", err)
	}
	token := rand.Text()
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return "", err
	}
	d.Log("api: made a token, see %s", path)
	return token, nil
}

func (d *daemon) Status() api.Status {
	response := "off"
	if r := d.cfg.Response; r.Enabled && r.DryRun {
		response = "dry-run"
	} else if r.Enabled {
		response = "on"
	}
	return api.Status{
		Version: d.Version, Started: d.started, Records: d.records.Load(), Unreadable: d.bad.Load(),
		Rules: len(d.Options.Rules), Sources: append([]string{}, d.sources...), Response: response,
	}
}

func (d *daemon) Rules() ([]byte, error) { return d.RulesJSON() }

// Push checks log lines that came through the API.
func (d *daemon) Push(_ context.Context, format, source string, lines io.Reader) (api.Counts, error) {
	var counts api.Counts
	parser, err := parse.New(format, parse.Options{TrustedProxies: config.Prefixes(d.cfg.TrustedProxies)})
	if err != nil {
		return counts, err
	}
	sc := bufio.NewScanner(lines)
	sc.Buffer(nil, ingest.MaxLine)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		ev, err := parser.Parse(sc.Bytes())
		switch {
		case err == nil:
			counts.Accepted++
		case errors.Is(err, parse.ErrSkip):
			counts.Skipped++
		default:
			counts.Unreadable++
		}
		d.take(ev, err, source)
	}
	return counts, sc.Err()
}

// StartScan begins a scan in the background.
func (d *daemon) StartScan(kind string, bases []string) (api.Scan, error) {
	d.scanMu.Lock()
	defer d.scanMu.Unlock()
	if len(d.scans) > 0 && d.scans[0].State == "running" {
		return api.Scan{}, api.ErrBusy
	}
	scan := api.Scan{ID: rand.Text(), Kind: kind, State: "running", Started: time.Now().UTC()}
	d.scans = append([]api.Scan{scan}, d.scans[:min(len(d.scans), 49)]...)
	d.scan.Go(func() {
		var reports []*hostscan.Report
		var err error
		if kind == "host" {
			var r *hostscan.Report
			if r, err = hostscan.ScanHost(d.ctx, hostscan.Options{}); err == nil {
				reports = []*hostscan.Report{r}
			}
		} else {
			reports, err = hostscan.ScanNet(d.ctx, bases, 5*time.Second)
		}
		ended := time.Now().UTC()
		scan.State, scan.Ended, scan.Reports = "done", &ended, reports
		if err != nil {
			scan.State, scan.Error = "failed", err.Error()
		}
		d.scanMu.Lock()
		d.scans[0] = scan
		d.scanMu.Unlock()
		for _, r := range reports {
			if len(r.Findings) == 0 {
				continue
			}
			d.outMu.Lock()
			d.warn(d.out.WriteReport(r))
			d.outMu.Unlock()
			d.send("scan", func(w *output.Writer) error { return w.WriteReport(r) }, nil)
		}
	})
	return scan, nil
}

// Scans returns the recent scans, newest first.
func (d *daemon) Scans() []api.Scan {
	d.scanMu.Lock()
	defer d.scanMu.Unlock()
	return append([]api.Scan{}, d.scans...)
}

func (d *daemon) schedule() {
	for {
		if _, err := d.StartScan("host", nil); err != nil {
			d.Log("scheduled scan: %v", err)
		}
		select {
		case <-d.ctx.Done():
			return
		case <-time.After(d.cfg.Scan.HostEvery):
		}
	}
}
