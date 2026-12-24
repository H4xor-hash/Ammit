// Command ammit detects ARTEX activity in logs and ARTEX installs on computers.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"text/tabwriter"

	"go.yaml.in/yaml/v3"

	"github.com/H4xor-hash/Ammit/internal/config"
	"github.com/H4xor-hash/Ammit/internal/detect"
	"github.com/H4xor-hash/Ammit/rules"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func init() {
	if info, ok := debug.ReadBuildInfo(); ok {
		version = pickVersion(version, info.Main.Version)
	}
}

// pickVersion falls back to the module version that Go records, so that a
// program installed with "go install" knows its release too.
func pickVersion(set, module string) string {
	if set != "dev" || module == "" || module == "(devel)" {
		return set
	}
	return module
}

const usage = `Ammit finds signs of the ARTEX pentest platform in your logs and on your computers.

Usage:
  ammit replay access.log       check a log file (add more files, .gz works)
  ammit replay -c config.yaml   check the logs named in a config file
  ammit run access.log          watch a log and alert as it grows
  ammit run -c config.yaml      watch the configured logs, serve the API
  ammit scan host               look for ARTEX on this computer
  ammit scan net target ...     look for ARTEX consoles on your network
  ammit init [file]             write a commented example config
  ammit check-config file       validate a config file
  ammit rules                   list the detection rules (-o json for tools)
  ammit version                 print the version

Add -h to replay, run, scan host or scan net to see its options.
`

// errUsage marks mistakes in how the command was called.
type errUsage struct{ error }

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch cmd, rest := args[0], args[1:]; cmd {
	case "replay":
		err = replay(rest, stdin, stdout, stderr)
	case "run":
		err = runDaemon(rest, stdout, stderr)
	case "scan":
		err = scan(rest, stdout, stderr)
	case "init":
		err = initConfig(rest, stdout)
	case "check-config":
		err = checkConfig(rest, stdout)
	case "rules":
		err = listRules(rest, stdout)
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "ammit", version)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
	default:
		err = errUsage{fmt.Errorf("unknown command %q; run \"ammit help\"", cmd)}
	}
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	fmt.Fprintln(stderr, "ammit:", err)
	if errors.As(err, new(errUsage)) {
		return 2
	}
	return 1
}

func initConfig(args []string, stdout io.Writer) error {
	path := "ammit.yaml"
	if len(args) > 1 {
		return errUsage{errors.New("init takes at most one file name")}
	}
	if len(args) == 1 {
		path = args[0]
	}
	if strings.HasPrefix(path, "-") {
		return errUsage{errors.New("usage: ammit init [file]")}
	}
	// O_EXCL: never overwrite a config someone has edited.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(config.Example); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Wrote %s. Set the log paths in it, then run: ammit replay -c %s\n", path, path)
	return nil
}

func checkConfig(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errUsage{errors.New("usage: ammit check-config file")}
	}
	cfg, err := config.Load(args[0])
	if err != nil {
		return err
	}
	active, err := loadRules(cfg)
	if err != nil {
		return err
	}
	enabled := 0
	for _, s := range cfg.Sources {
		if s.IsEnabled() {
			enabled++
		}
	}
	fmt.Fprintf(stdout, "%s is valid: %d of %d sources enabled, %d rules active\n", args[0], enabled, len(cfg.Sources), len(active))
	return nil
}

func listRules(args []string, stdout io.Writer) error {
	if len(args) == 2 && args[0] == "-o" && args[1] == "json" {
		return rulesJSON(stdout)
	}
	if len(args) != 0 {
		return errUsage{errors.New("usage: ammit rules [-o json]")}
	}
	all, err := loadRules(config.Default())
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTIER\tSCORE\tATTRIBUTION\tTITLE")
	for _, r := range all {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%s\t%s\n", r.ID, r.Tier, r.Score, r.Attribution, r.Title)
	}
	return tw.Flush()
}

// rulesJSON writes every built-in rule and host indicator as one JSON object
// with the keys "rules" and "host", so other tools need no YAML parser.
func rulesJSON(stdout io.Writer) error {
	all := map[string][]any{}
	for _, pattern := range []string{"indicators/*.yaml", "host/*.yaml"} {
		names, err := fs.Glob(rules.FS, pattern)
		if err != nil {
			return err
		}
		for _, name := range names {
			data, err := rules.FS.ReadFile(name)
			if err != nil {
				return err
			}
			var file map[string][]any
			if err := yaml.Unmarshal(data, &file); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			for key, list := range file {
				all[key] = append(all[key], list...)
			}
		}
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(all)
}

// loadRules returns the built-in rules plus the operator's own, minus those
// switched off.
func loadRules(cfg *config.Config) ([]*detect.Rule, error) {
	all, err := detect.Load(rules.FS, "indicators")
	if err != nil {
		return nil, err
	}
	if dir := cfg.Detection.RulesDir; dir != "" {
		extra, err := detect.Load(os.DirFS(dir), ".")
		if err != nil {
			return nil, fmt.Errorf("detection.rules_dir: %w", err)
		}
		if all, err = detect.Merge(all, extra); err != nil {
			return nil, fmt.Errorf("detection.rules_dir: %w", err)
		}
	}
	for _, id := range cfg.Detection.DisabledRules {
		i := slices.IndexFunc(all, func(r *detect.Rule) bool { return r.ID == id })
		if i < 0 {
			return nil, fmt.Errorf("detection.disabled_rules: no rule %q", id)
		}
		all = slices.Delete(all, i, i+1)
	}
	return all, nil
}
