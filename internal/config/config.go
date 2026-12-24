// Package config loads and validates the configuration file.
package config

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/H4xor-hash/Ammit/internal/alert"
	"github.com/H4xor-hash/Ammit/internal/ingest"
	"github.com/H4xor-hash/Ammit/internal/output"
	"github.com/H4xor-hash/Ammit/internal/parse"
)

// Example is a commented configuration file, written by "ammit init".
//
//go:embed example.yaml
var Example string

// Config is the whole configuration file.
type Config struct {
	Version        int       `yaml:"version"`
	Sources        []Source  `yaml:"sources"`
	TrustedProxies []Prefix  `yaml:"trusted_proxies"`
	Detection      Detection `yaml:"detection"`
	Output         Output    `yaml:"output"`
	StateDir       string    `yaml:"state_dir"`
	API            API       `yaml:"api"`
	Notify         Notify    `yaml:"notify"`
	Response       Response  `yaml:"response"`
	Scan           Scan      `yaml:"scan"`
}

// API is the REST interface of "ammit run".
type API struct {
	Enabled     bool     `yaml:"enabled"`
	Listen      string   `yaml:"listen"`
	Token       Secret   `yaml:"token"`
	TLSCert     string   `yaml:"tls_cert"`
	TLSKey      string   `yaml:"tls_key"`
	ScanTargets []Prefix `yaml:"scan_targets"`
}

// Notify sends alerts elsewhere as they happen.
type Notify struct {
	MinAttribution string    `yaml:"min_attribution"`
	Webhooks       []Webhook `yaml:"webhooks"`
	Syslog         []Syslog  `yaml:"syslog"`
}

// Webhook is an HTTP address that receives JSON.
type Webhook struct {
	Name   string `yaml:"name"`
	URL    string `yaml:"url"`
	Format string `yaml:"format"` // json, ocsf or ecs
	Secret Secret `yaml:"secret"`
	// Header carries a fixed credential, for receivers that want one.
	Header      string `yaml:"header"`
	HeaderValue Secret `yaml:"header_value"`
}

// Syslog is a syslog server.
type Syslog struct {
	Name    string `yaml:"name"`
	Address string `yaml:"address"`
	Format  string `yaml:"format"` // cef, json, ocsf or ecs
}

// Response controls actions against client addresses.
type Response struct {
	Enabled     bool          `yaml:"enabled"`
	DryRun      bool          `yaml:"dry_run"`
	Duration    time.Duration `yaml:"duration"`
	MaxDuration time.Duration `yaml:"max_duration"`
	NeverBlock  []Prefix      `yaml:"never_block"`
	Webhooks    []Webhook     `yaml:"webhooks"`
	Automatic   Automatic     `yaml:"automatic"`
}

// Automatic blocks without a person asking.
type Automatic struct {
	Enabled        bool   `yaml:"enabled"`
	MinAttribution string `yaml:"min_attribution"`
	Via            string `yaml:"via"`
}

// Scan repeats the host scan.
type Scan struct {
	HostEvery time.Duration `yaml:"host_every"`
}

// Secret names where a secret is kept: "env:NAME" or "file:/path". The secret
// itself does not belong in the config file.
type Secret string

func (s Secret) check() error {
	kind, name, _ := strings.Cut(string(s), ":")
	if s != "" && (kind != "env" && kind != "file" || name == "") {
		return errors.New("use env:NAME or file:/path, not the secret itself")
	}
	return nil
}

// Read returns the secret, or "" when none is configured.
func (s Secret) Read() (string, error) {
	kind, name, _ := strings.Cut(string(s), ":")
	var value string
	switch kind {
	case "":
		return "", nil
	case "env":
		value = os.Getenv(name)
	case "file":
		data, err := os.ReadFile(name)
		if err != nil {
			return "", err
		}
		value = string(data)
	}
	if value = strings.TrimSpace(value); value == "" {
		return "", fmt.Errorf("%s is empty", s)
	}
	return value, nil
}

// Source is one log to read.
type Source struct {
	Name    string            `yaml:"name"`
	Enabled *bool             `yaml:"enabled"` // default true
	Path    string            `yaml:"path"`
	Listen  string            `yaml:"listen"` // syslog, instead of Path
	Allow   []Prefix          `yaml:"allow_from"`
	Format  string            `yaml:"format"`
	Fields  map[string]string `yaml:"fields"`
}

// IsEnabled reports whether the source is switched on.
func (s Source) IsEnabled() bool { return s.Enabled == nil || *s.Enabled }

// Detection tunes scoring.
type Detection struct {
	MinScore      int           `yaml:"min_score"`
	SessionGap    time.Duration `yaml:"session_gap"`
	DisabledRules []string      `yaml:"disabled_rules"`
	IgnoreSources []Prefix      `yaml:"ignore_sources"`
	RulesDir      string        `yaml:"rules_dir"`
}

// Output selects how alerts are written.
type Output struct {
	Format string `yaml:"format"`
}

// Prefix is an address range that also accepts a single address. Ranges written
// in the IPv4-mapped form become IPv4, as client addresses do.
type Prefix struct{ netip.Prefix }

// UnmarshalYAML parses "192.0.2.0/24" or "192.0.2.1".
func (p *Prefix) UnmarshalYAML(node *yaml.Node) error {
	if prefix, err := netip.ParsePrefix(node.Value); err == nil {
		if addr := prefix.Addr(); addr.Is4In6() {
			if prefix.Bits() < 96 {
				return fmt.Errorf("line %d: write %q as an IPv4 range", node.Line, node.Value)
			}
			prefix = netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96)
		}
		p.Prefix = prefix.Masked()
		return nil
	}
	addr, err := netip.ParseAddr(node.Value)
	if err != nil {
		return fmt.Errorf("line %d: %q is not an IP address or CIDR range", node.Line, node.Value)
	}
	addr = addr.Unmap()
	p.Prefix = netip.PrefixFrom(addr, addr.BitLen())
	return nil
}

// Default returns the settings used without a configuration file.
func Default() *Config {
	return &Config{
		Version:   1,
		Detection: Detection{MinScore: 50, SessionGap: 30 * time.Minute},
		Output:    Output{Format: "text"},
		API:       API{Listen: "127.0.0.1:8750"},
		Notify:    Notify{MinAttribution: alert.Attributions[0]},
		Response: Response{
			DryRun: true, Duration: time.Hour, MaxDuration: 24 * time.Hour,
			Automatic: Automatic{MinAttribution: "artex-confirmed", Via: "firewall"},
		},
	}
}

// Load reads and validates a file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes configuration text over the defaults. Unknown keys are errors.
func Parse(data []byte) (*Config, error) {
	cfg := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return cfg, cfg.validate()
}

func (c *Config) validate() error {
	var errs []error
	if c.Version != 1 {
		errs = append(errs, fmt.Errorf("version: %d is not supported, use 1", c.Version))
	}
	if c.Detection.MinScore < 1 || c.Detection.MinScore > 100 {
		errs = append(errs, errors.New("detection.min_score: must be 1 to 100"))
	}
	if c.Detection.SessionGap <= 0 {
		errs = append(errs, errors.New("detection.session_gap: must be positive, for example 30m"))
	}
	if !slices.Contains(output.Formats, c.Output.Format) {
		errs = append(errs, fmt.Errorf("output.format: unknown format %q (want one of %s)", c.Output.Format, strings.Join(output.Formats, ", ")))
	}
	names := make(map[string]bool)
	for i, s := range c.Sources {
		label := fmt.Sprintf("sources[%d]", i)
		if s.Name == "" {
			errs = append(errs, fmt.Errorf("%s.name: missing", label))
		} else if names[s.Name] {
			errs = append(errs, fmt.Errorf("%s.name: %q is used twice", label, s.Name))
		}
		names[s.Name] = true
		if (s.Path == "") == (s.Listen == "") {
			errs = append(errs, fmt.Errorf("%s.path: set either path or listen", label))
		} else if s.Listen != "" {
			if err := ingest.CheckListen(s.Listen); err != nil {
				errs = append(errs, fmt.Errorf("%s.listen: %w", label, err))
			}
		}
		if _, err := parse.New(s.Format, parse.Options{Fields: s.Fields}); err != nil {
			errs = append(errs, fmt.Errorf("%s.format: %w", label, err))
		}
	}
	return errors.Join(append(errs, c.validateServices()...)...)
}

func (c *Config) validateServices() []error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	attribution := func(key, value string) {
		if !slices.Contains(alert.Attributions, value) {
			fail("%s: unknown level %q (want one of %s)", key, value, strings.Join(alert.Attributions, ", "))
		}
	}
	names := make(map[string]bool)
	name := func(key, value string) {
		if value == "" || value == "firewall" || names[value] {
			fail("%s.name: needs a name of its own", key)
		}
		names[value] = true
	}
	webhooks := func(key string, list []Webhook) {
		for i := range list {
			w, label := &list[i], fmt.Sprintf("%s[%d]", key, i)
			name(label, w.Name)
			if u, err := url.Parse(w.URL); err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
				fail("%s.url: needs an http or https address", label)
			}
			if w.Format == "" {
				w.Format = "json"
			}
			if !slices.Contains([]string{"json", "ocsf", "ecs"}, w.Format) {
				fail("%s.format: use json, ocsf or ecs", label)
			}
			if err := errors.Join(w.Secret.check(), w.HeaderValue.check()); err != nil {
				fail("%s: %w", label, err)
			}
			if (w.Header == "") != (w.HeaderValue == "") {
				fail("%s: header and header_value go together", label)
			}
		}
	}

	if _, _, err := net.SplitHostPort(c.API.Listen); err != nil {
		fail("api.listen: %w", err)
	}
	if err := c.API.Token.check(); err != nil {
		fail("api.token: %w", err)
	}
	if (c.API.TLSCert == "") != (c.API.TLSKey == "") {
		fail("api: tls_cert and tls_key go together")
	}
	attribution("notify.min_attribution", c.Notify.MinAttribution)
	webhooks("notify.webhooks", c.Notify.Webhooks)
	for i := range c.Notify.Syslog {
		s, label := &c.Notify.Syslog[i], fmt.Sprintf("notify.syslog[%d]", i)
		name(label, s.Name)
		if u, err := url.Parse(s.Address); err != nil || !slices.Contains([]string{"udp", "tcp", "tls"}, u.Scheme) || u.Port() == "" {
			fail("%s.address: use udp://, tcp:// or tls://host:port", label)
		}
		if s.Format == "" {
			s.Format = "cef"
		}
		if s.Format == "text" || !slices.Contains(output.Formats, s.Format) {
			fail("%s.format: use cef, json, ocsf or ecs", label)
		}
	}
	r := &c.Response
	webhooks("response.webhooks", r.Webhooks)
	if r.Duration < time.Minute || r.MaxDuration < r.Duration {
		fail("response: duration must be at least 1m and no longer than max_duration")
	}
	attribution("response.automatic.min_attribution", r.Automatic.MinAttribution)
	if via := r.Automatic.Via; via != "firewall" && !slices.ContainsFunc(r.Webhooks, func(w Webhook) bool { return w.Name == via }) {
		fail("response.automatic.via: use firewall or the name of a response webhook")
	}
	if r.Automatic.Enabled && !r.Enabled {
		fail("response.automatic: needs response.enabled")
	}
	if c.Scan.HostEvery != 0 && c.Scan.HostEvery < 10*time.Minute {
		fail("scan.host_every: must be at least 10m")
	}
	return errs
}

// Prefixes unwraps a list of configured ranges.
func Prefixes(in []Prefix) []netip.Prefix {
	out := make([]netip.Prefix, len(in))
	for i, p := range in {
		out[i] = p.Prefix
	}
	return out
}
