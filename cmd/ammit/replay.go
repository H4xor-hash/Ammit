package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/H4xor-hash/Ammit/internal/alert"
	"github.com/H4xor-hash/Ammit/internal/config"
	"github.com/H4xor-hash/Ammit/internal/detect"
	"github.com/H4xor-hash/Ammit/internal/output"
	"github.com/H4xor-hash/Ammit/internal/parse"
)

// maxLine bounds memory use per log line. Longer lines count as unreadable.
const maxLine = 1 << 20

type input struct {
	name, path, format string
	fields             map[string]string
}

type stats struct {
	requests, skipped, unreadable int
	firstErr                      error
	alerts                        map[string]int
	table                         *table // set by -stats
}

func replay(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, inFormat, outFormat string
	var minScore int
	var quiet, showStats bool
	fs.StringVar(&configPath, "c", "", "config `file`")
	fs.StringVar(&inFormat, "f", "auto", "log `format`: "+strings.Join(parse.Formats(), ", "))
	fs.StringVar(&outFormat, "o", "", "output `format`: "+strings.Join(output.Formats, ", ")+" (default text)")
	fs.IntVar(&minScore, "min-score", 0, "alert at this `score`, 1 to 100 (default 50)")
	fs.BoolVar(&showStats, "stats", false, "print how many clients each rule matched, instead of alerts")
	fs.BoolVar(&quiet, "q", false, "do not print the summary")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: ammit replay [options] [file ...]\n\nReads the files, or standard input for \"-\", or the enabled sources in the\nconfig file when no file is given. Alerts go to standard output, the summary\nto standard error.\n\nOptions:\n")
		fs.PrintDefaults()
	}
	files, err := parseArgs(fs, args)
	if err != nil {
		return err
	}

	cfg := config.Default()
	if configPath != "" {
		if cfg, err = config.Load(configPath); err != nil {
			return err
		}
	}
	if outFormat != "" {
		cfg.Output.Format = outFormat
	}
	if minScore != 0 {
		if minScore < 1 || minScore > 100 {
			return errUsage{errors.New("-min-score must be 1 to 100")}
		}
		cfg.Detection.MinScore = minScore
	}
	if !slices.Contains(parse.Formats(), inFormat) || inFormat == "json" {
		return errUsage{fmt.Errorf("-f %s: use one of the listed formats; \"json\" needs a config file with a fields mapping", inFormat)}
	}

	var inputs []input
	for _, path := range files {
		name := filepath.Base(path)
		if path == "-" {
			name = "stdin"
		}
		inputs = append(inputs, input{name: name, path: path, format: inFormat})
	}
	if len(files) == 0 {
		for _, s := range cfg.Sources {
			if s.IsEnabled() && s.Path != "" {
				inputs = append(inputs, input{name: s.Name, path: s.Path, format: s.Format, fields: s.Fields})
			}
		}
	}
	if len(inputs) == 0 {
		return errUsage{errors.New("nothing to read: name a log file, or a config file with an enabled source")}
	}

	active, err := loadRules(cfg)
	if err != nil {
		return err
	}
	out, err := output.New(stdout, cfg.Output.Format, version)
	if err != nil {
		return errUsage{err}
	}
	st := &stats{alerts: make(map[string]int)}
	engineScore := cfg.Detection.MinScore
	if showStats {
		// Also collect the matches that are too weak to raise an alert.
		st.table = newTable(cfg.Detection.MinScore)
		engineScore = 1
	}
	engine := detect.NewEngine(active, detect.Options{MinScore: engineScore, SessionGap: cfg.Detection.SessionGap})
	emit := func(alerts []*alert.Alert) error {
		for _, a := range alerts {
			if st.table != nil {
				st.table.add(a)
				continue
			}
			st.alerts[a.Attribution]++
			if err := out.Write(a); err != nil {
				return err
			}
		}
		return nil
	}

	for _, in := range inputs {
		if err := readInput(in, cfg, stdin, engine, st, emit); err != nil {
			return err
		}
	}
	if err := emit(engine.Flush()); err != nil {
		return err
	}
	if st.table != nil {
		if err := st.table.print(stdout, active); err != nil {
			return err
		}
	}
	if !quiet {
		st.print(stderr)
	}
	if st.requests == 0 && st.unreadable > 0 {
		return fmt.Errorf("no line could be read as a request; first problem: %w", st.firstErr)
	}
	return nil
}

func readInput(in input, cfg *config.Config, stdin io.Reader, engine *detect.Engine, st *stats, emit func([]*alert.Alert) error) error {
	parser, err := parse.New(in.format, parse.Options{Fields: in.fields, TrustedProxies: config.Prefixes(cfg.TrustedProxies)})
	if err != nil {
		return err
	}
	r := stdin
	if in.path != "-" {
		f, err := os.Open(in.path)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	br := bufio.NewReaderSize(r, 64<<10)
	if magic, _ := br.Peek(2); bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("%s: %w", in.path, err)
		}
		br = bufio.NewReaderSize(zr, 64<<10)
	}

	ignored := config.Prefixes(cfg.Detection.IgnoreSources)
	for number := 1; ; number++ {
		line, tooLong, err := readLine(br)
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("%s: %w", in.path, err)
		}
		if tooLong {
			st.bad(fmt.Errorf("%s line %d: longer than %d bytes", in.name, number, maxLine))
		} else if len(bytes.TrimSpace(line)) > 0 {
			ev, perr := parser.Parse(line)
			switch {
			case errors.Is(perr, parse.ErrSkip):
				st.skipped++
			case perr != nil:
				st.bad(fmt.Errorf("%s line %d: %w", in.name, number, perr))
			default:
				st.requests++
				ev.Source = in.name
				if !contains(ignored, ev.SrcIP) {
					if st.table != nil {
						st.table.clients[ev.Actor()] = true
					}
					if err := emit(engine.Process(ev)); err != nil {
						return err
					}
				}
			}
		}
		if err != nil {
			return nil
		}
	}
}

// readLine returns the next line. The content of an over-long line is dropped.
func readLine(br *bufio.Reader) (line []byte, tooLong bool, err error) {
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(chunk) > maxLine {
				line, tooLong = nil, true
			} else {
				line = append(line, chunk...)
			}
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, tooLong, err
		}
	}
}

func contains(prefixes []netip.Prefix, ip string) bool {
	addr, err := netip.ParseAddr(ip)
	return err == nil && slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}

func (s *stats) bad(err error) {
	s.unreadable++
	if s.firstErr == nil {
		s.firstErr = err
	}
}

func (s *stats) print(w io.Writer) {
	total := 0
	for _, n := range s.alerts {
		total += n
	}
	if s.table != nil {
		fmt.Fprintf(w, "Read %d records", s.requests)
	} else {
		fmt.Fprintf(w, "Read %d records, raised %d alerts", s.requests, total)
	}
	sep := ": "
	for _, level := range []detect.Attribution{detect.ArtexConfirmed, detect.ArtexLikely, detect.AutomatedTooling} {
		if n := s.alerts[string(level)]; n > 0 {
			fmt.Fprintf(w, "%s%d %s", sep, n, level)
			sep = ", "
		}
	}
	fmt.Fprintln(w, ".")
	if s.skipped > 0 {
		fmt.Fprintf(w, "Skipped %d records of other kinds.\n", s.skipped)
	}
	if s.unreadable > 0 {
		fmt.Fprintf(w, "Could not read %d lines. First: %v\n", s.unreadable, s.firstErr)
	}
}
