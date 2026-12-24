package hostscan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// Options tune a host scan. Zero values select the defaults.
type Options struct {
	// Paths replaces the default folders to search.
	Paths []string
	// Timeout ends the file search. Default 10 minutes.
	Timeout time.Duration
}

// process is one running program. Arguments and environment stay in memory
// only long enough to be matched; they can hold secrets.
type process struct {
	pid       int
	name, exe string
	args      string
	env       []string
}

// system is everything the scan reads from the machine, so tests can fake it.
type system struct {
	hostname  string
	goos      string
	roots     []string
	browsers  []string // Chromium user-data folders
	units     []string // systemd unit folders
	consoles  []string // base URLs that may be the console
	proxies   []string // base URLs that may be the recording proxy
	processes func(context.Context) ([]process, error)
	run       func(ctx context.Context, name string, args ...string) ([]byte, error)
}

type scanner struct {
	sys     system
	ind     map[string]Indicator
	regex   map[string][]*regexp.Regexp
	modules sync.Map // program path to whether it is ARTEX

	mu     sync.Mutex // guards the rest
	report *Report
	seen   map[string]bool // ID and target already reported
	closed bool            // report handed over; a late file check must not touch it
}

// ScanHost checks this computer.
func ScanHost(ctx context.Context, opts Options) (*Report, error) {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "this computer"
	}
	sys := system{
		hostname: hostname, goos: runtime.GOOS,
		roots: defaultRoots(), browsers: browserFolders(),
		consoles: []string{"http://127.0.0.1:8787"}, proxies: []string{"http://127.0.0.1:8788"},
		processes: listProcesses, run: runCommand,
	}
	if runtime.GOOS == "linux" {
		sys.units = []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}
	}
	if len(opts.Paths) > 0 {
		for _, p := range opts.Paths {
			if _, err := os.Stat(p); err != nil {
				return nil, err
			}
		}
		sys.roots = opts.Paths
	}
	return scan(ctx, sys, opts)
}

func newScanner(sys system, kind string) (*scanner, error) {
	list, err := Indicators()
	if err != nil {
		return nil, err
	}
	s := &scanner{
		sys: sys, ind: make(map[string]Indicator), regex: make(map[string][]*regexp.Regexp), seen: make(map[string]bool),
		report: &Report{Kind: kind, Host: sys.hostname, OS: sys.goos, Time: time.Now().UTC(), Findings: []Finding{}, Checks: []Check{}},
	}
	for _, in := range list {
		s.ind[in.ID] = in
		if slices.Contains([]string{"AX-5002", "AX-5017", "AX-5018"}, in.ID) {
			for _, v := range in.Values {
				re, err := regexp.Compile(v)
				if err != nil {
					return nil, fmt.Errorf("host.yaml: %s: %w", in.ID, err)
				}
				s.regex[in.ID] = append(s.regex[in.ID], re)
			}
		}
	}
	return s, nil
}

func scan(ctx context.Context, sys system, opts Options) (*Report, error) {
	s, err := newScanner(sys, "host")
	if err != nil {
		return nil, err
	}
	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Minute
	}
	s.checkProcesses(ctx)
	s.checkConsole(ctx)
	s.checkContainers(ctx)
	if sys.goos == "linux" {
		s.checkFirewall(ctx)
		s.checkUnits()
	}
	s.checkBrowsers()
	walkCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	s.checkFiles(walkCtx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.report.finish()
	return s.report, nil
}

// add reports an indicator once per target.
func (s *scanner) add(id, target, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key := id + "\x00" + target; !s.seen[key] && !s.closed {
		s.seen[key] = true
		in := s.ind[id]
		s.report.Findings = append(s.report.Findings, Finding{ID: id, Title: in.Title, Level: in.Level, Target: target, Detail: detail})
	}
}

func (s *scanner) check(name, status, note string) {
	s.report.Checks = append(s.report.Checks, Check{Name: name, Status: status, Note: note})
}

func (s *scanner) matches(id, text string) bool {
	return slices.ContainsFunc(s.regex[id], func(re *regexp.Regexp) bool { return re.MatchString(text) })
}

func (s *scanner) checkProcesses(ctx context.Context) {
	list, err := s.sys.processes(ctx)
	if err != nil {
		s.check("processes", "skipped", err.Error())
		return
	}
	drop, pace := s.ind["AX-5011"].Values[0], s.ind["AX-5011"].Values[1]
	dropArg := regexp.MustCompile(`(^|\s)` + regexp.QuoteMeta(drop) + `\s+\d+\s+\d+\s+--(\s|$)`)
	name, prefix := s.ind["AX-5012"].Values[0], s.ind["AX-5012"].Values[1]
	hidden := 0
	for _, p := range list {
		if p.pid == os.Getpid() {
			continue
		}
		target := fmt.Sprintf("pid %d (%s)", p.pid, p.name)
		if p.exe == "" {
			hidden++
		} else if s.artexModule(p.exe) {
			s.add("AX-5011", target, "running program built from the ARTEX module: "+p.exe)
		}
		switch {
		case dropArg.MatchString(p.args):
			s.add("AX-5011", target, "argument "+drop)
		case strings.Contains(p.args, pace):
			s.add("AX-5011", target, "ARTEX proxy marker in the arguments")
		case slices.ContainsFunc(p.env, func(v string) bool { return strings.Contains(v, pace) }):
			s.add("AX-5011", target, "ARTEX proxy marker in the environment")
		}
		if strings.EqualFold(strings.TrimSuffix(p.name, ".exe"), name) {
			s.add("AX-5012", target, "process name")
		} else if slices.ContainsFunc(p.env, func(v string) bool { return strings.HasPrefix(v, prefix) }) {
			s.add("AX-5012", target, prefix+"* environment variable")
		}
	}
	if hidden > 0 {
		s.check("processes", "partial", fmt.Sprintf("program file unknown for %d of %d processes; run as administrator to see more", hidden, len(list)))
		return
	}
	s.check("processes", "ok", fmt.Sprintf("%d processes", len(list)))
}

func (s *scanner) checkConsole(ctx context.Context) {
	client := newClient(3 * time.Second)
	for _, base := range s.sys.consoles {
		s.console(ctx, client, base)
	}
	for _, base := range s.sys.proxies {
		s.proxy(ctx, client, base)
	}
	s.check("local ports", "ok", "asked "+strings.Join(append(slices.Clone(s.sys.consoles), s.sys.proxies...), " and "))
}

func (s *scanner) checkFirewall(ctx context.Context) {
	out, err := s.sys.run(ctx, "iptables", "-S")
	if err != nil {
		s.check("firewall", "skipped", short(err))
		return
	}
	for _, line := range strings.Split(string(out), "\n") {
		if chain, ok := strings.CutPrefix(strings.TrimSpace(line), "-N "); ok && slices.Contains(s.ind["AX-5019"].Values, chain) {
			s.add("AX-5019", "iptables", "chain "+chain)
		}
	}
	s.check("firewall", "ok", "")
}

// runCommand runs a read-only helper program and explains a failure briefly.
func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	var exit *exec.ExitError
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return nil, fmt.Errorf("%s is not installed", name)
	case errors.As(err, &exit) && len(exit.Stderr) > 0:
		return nil, fmt.Errorf("%s: %s", name, strings.TrimSpace(string(exit.Stderr)))
	case err != nil:
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// short keeps the first line of an error.
func short(err error) string {
	line, _, _ := strings.Cut(err.Error(), "\n")
	if len(line) > 200 {
		line = strings.ToValidUTF8(line[:200], "") + "..."
	}
	return line
}
