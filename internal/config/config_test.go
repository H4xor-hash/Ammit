package config

import (
	"strings"
	"testing"
)

func TestExampleIsValid(t *testing.T) {
	cfg, err := Parse([]byte(Example))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Sources) != 2 || !cfg.Sources[0].IsEnabled() || cfg.Sources[1].IsEnabled() {
		t.Errorf("sources = %+v", cfg.Sources)
	}
}

func TestEmptyFileMeansDefaults(t *testing.T) {
	cfg, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Detection.MinScore != 50 {
		t.Errorf("min score = %d", cfg.Detection.MinScore)
	}
}

func TestErrorsNameTheSetting(t *testing.T) {
	tests := map[string]string{
		"versoin: 1":                                        "versoin",
		"version: 2":                                        "version",
		"detection: {min_score: 0}":                         "min_score",
		"detection: {session_gap: -1s}":                     "session_gap",
		"output: {format: xml}":                             "xml",
		"trusted_proxies: [nope]":                           "nope",
		"sources: [{name: a, path: x, format: q}]":          "sources[0].format",
		"sources: [{name: a}]":                              "sources[0].path",
		"sources: [{name: a, path: x}, {name: a, path: y}]": "used twice",
	}
	for in, want := range tests {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%q) error = %v, want mention of %q", in, err, want)
		}
	}
}

func TestMappedRanges(t *testing.T) {
	c, err := Parse([]byte("version: 1\ntrusted_proxies: ['::ffff:192.0.2.0/120', '::ffff:198.51.100.1']\n"))
	if err != nil || c.TrustedProxies[0].String() != "192.0.2.0/24" || c.TrustedProxies[1].String() != "198.51.100.1/32" {
		t.Errorf("%v, %v", c, err)
	}
	if _, err := Parse([]byte("version: 1\ntrusted_proxies: ['::ffff:0.0.0.0/80']\n")); err == nil {
		t.Error("a range wider than IPv4 was accepted")
	}
}
