package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/H4xor-hash/Ammit/internal/config"
	"github.com/H4xor-hash/Ammit/internal/daemon"
	"github.com/H4xor-hash/Ammit/internal/output"
)

func runDaemon(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("c", "", "config `file`")
	format := fs.String("o", "", "output `format`: "+strings.Join(output.Formats, ", ")+" (default text)")
	fromStart := fs.Bool("from-start", false, "also check what the logs already hold")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: ammit run [options] [file ...]\n\nWatches the files, or the enabled sources in the config file, and prints an\nalert as soon as there is one. Stop it with Ctrl+C.\n\nOptions:\n")
		fs.PrintDefaults()
	}
	files, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	cfg := config.Default()
	if *configPath != "" {
		if cfg, err = config.Load(*configPath); err != nil {
			return err
		}
	}
	if len(files) > 0 {
		cfg.Sources = nil
		for _, path := range files {
			cfg.Sources = append(cfg.Sources, config.Source{Name: filepath.Base(path), Path: path, Format: "auto"})
		}
	}
	if *format != "" {
		cfg.Output.Format = *format
	}
	if _, err := output.New(io.Discard, cfg.Output.Format, version); err != nil {
		return errUsage{err}
	}
	enabled := 0
	for _, s := range cfg.Sources {
		if s.IsEnabled() {
			enabled++
		}
	}
	if enabled == 0 && !cfg.API.Enabled && cfg.Scan.HostEvery == 0 {
		return errUsage{errors.New("nothing to do: name a log file, or a config file with an enabled source")}
	}
	active, err := loadRules(cfg)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := log.New(stderr, "ammit: ", 0)
	return daemon.Run(ctx, daemon.Options{
		Config: cfg, Rules: active, Version: version, FromStart: *fromStart, Stdout: stdout, Log: logger.Printf,
		RulesJSON: func() ([]byte, error) {
			var buf bytes.Buffer
			err := rulesJSON(&buf)
			return buf.Bytes(), err
		},
		Ready: func(api net.Addr) {
			logger.Printf("watching %d sources with %d rules", enabled, len(active))
			if api != nil {
				logger.Printf("API on %s", api)
			}
		},
	})
}
