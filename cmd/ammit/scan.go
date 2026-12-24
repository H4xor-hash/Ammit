package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/H4xor-hash/Ammit/internal/hostscan"
	"github.com/H4xor-hash/Ammit/internal/output"
)

const scanUsage = `Usage:
  ammit scan host [options]             check this computer for ARTEX
  ammit scan net [options] target ...   check addresses for an ARTEX console

Run "ammit scan host -h" or "ammit scan net -h" for the options.
`

func scan(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errUsage{errors.New("say what to scan: \"ammit scan host\" or \"ammit scan net target\"")}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	switch args[0] {
	case "host":
		return scanHost(ctx, args[1:], stdout, stderr)
	case "net":
		return scanNet(ctx, args[1:], stdout, stderr)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, scanUsage)
		return nil
	}
	return errUsage{fmt.Errorf("cannot scan %q; use \"host\" or \"net\"", args[0])}
}

func formatFlag(fs *flag.FlagSet) *string {
	return fs.String("o", "text", "output `format`: "+strings.Join(output.Formats, ", "))
}

func scanHost(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scan host", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := formatFlag(fs)
	var opts hostscan.Options
	fs.Func("path", "search this `folder` instead of the default ones; repeat for more", func(p string) error {
		opts.Paths = append(opts.Paths, p)
		return nil
	})
	fs.DurationVar(&opts.Timeout, "timeout", 10*time.Minute, "stop the file search after this `time`")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: ammit scan host [options]\n\nLooks for ARTEX in processes, containers, local ports, browser extensions and\nfiles on this computer. It only reads, and never shows secret values.\n\nOptions:\n")
		fs.PrintDefaults()
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return errUsage{fmt.Errorf("unexpected %q; name a folder with -path", rest[0])}
	}
	if opts.Timeout <= 0 {
		return errUsage{errors.New("-timeout must be positive")}
	}
	out, err := output.New(stdout, *format, version)
	if err != nil {
		return errUsage{err}
	}
	report, err := hostscan.ScanHost(ctx, opts)
	if err != nil {
		return err
	}
	return out.WriteReport(report)
}

func scanNet(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scan net", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := formatFlag(fs)
	port := fs.Int("port", 8787, "`port` for targets that name none")
	timeout := fs.Duration("timeout", 5*time.Second, "`time` to wait for each answer")
	all := fs.Bool("all", false, "also list addresses where nothing was found")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: ammit scan net [options] target ...\n\nAsks each target whether it is an ARTEX console. A target is an address, a\nrange such as 192.0.2.0/24, a host name, host:port or a URL. Only GET requests\nare sent. Scan only systems you are responsible for.\n\nOptions:\n")
		fs.PrintDefaults()
	}
	targets, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if *port < 1 || *port > 65535 || *timeout <= 0 {
		return errUsage{errors.New("-port must be 1 to 65535 and -timeout positive")}
	}
	bases, err := hostscan.ParseTargets(targets, *port)
	if err != nil {
		return errUsage{err}
	}
	out, err := output.New(stdout, *format, version)
	if err != nil {
		return errUsage{err}
	}
	reports, err := hostscan.ScanNet(ctx, bases, *timeout)
	if err != nil {
		return err
	}
	answered, found := 0, 0
	for _, r := range reports {
		if r.Checks[0].Status == "ok" {
			answered++
		}
		if len(r.Findings) > 0 {
			found++
		} else if !*all {
			continue
		}
		if err := out.WriteReport(r); err != nil {
			return err
		}
	}
	fmt.Fprintf(stderr, "Asked %d targets, %d answered, %d with signs of ARTEX.\n", len(reports), answered, found)
	return nil
}

// parseArgs parses options placed before or after the other arguments, which
// it returns.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, errUsage{errors.New("bad option")}
		}
		if args = fs.Args(); len(args) == 0 {
			return rest, nil
		}
		rest = append(rest, args[0])
		args = args[1:]
	}
}
