package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/maile456/pgvalve/internal/demo"
	"github.com/maile456/pgvalve/internal/policy"
	"github.com/maile456/pgvalve/internal/proxy"
	"github.com/maile456/pgvalve/internal/report"
	"github.com/maile456/pgvalve/internal/rules"
	"github.com/maile456/pgvalve/internal/webui"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Stdin))
}

func run(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	switch args[0] {
	case "demo":
		return cmdDemo(args[1:], stdout, stderr)
	case "proxy":
		return cmdProxy(args[1:], stdout, stderr)
	case "wrap":
		return cmdWrap(args[1:], stdout, stderr, stdin)
	case "check":
		return cmdCheck(args[1:], stdout, stderr, stdin)
	case "rules":
		return cmdRules(stdout)
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "pgvalve %s\n", version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "pgvalve: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `pgvalve — Zero-dependency PostgreSQL wire-protocol safety valve

Blocks destructive queries & table-locking DDL, catches ORM N+1 query storms
across any language or AI coding agent, and gates CI — zero app code changes.

USAGE:
  pgvalve demo  [--ui 127.0.0.1:5434] [--json]
      Run a 3-second real PostgreSQL v3 wire-protocol demo (no Postgres needed)

  pgvalve proxy --upstream <host:port|postgres://...> [--listen :5433] [--mode guard] [--ui :5434]
      Start a live transparent PostgreSQL v3 intercepting proxy

  pgvalve wrap  [--upstream postgres://...] [--mode guard] [--fail-on block] -- <cmd...>
      Run a test suite or AI agent behind an ephemeral pgvalve proxy & gate CI

  pgvalve check [--mode guard|strict] [--json] [--sarif] <file.sql | ->
      Statically analyze SQL migration files using the exact same lock & safety rules

  pgvalve rules
      List all built-in safety, DDL lock-hazard, hygiene, and runtime rules

  pgvalve init [--out pgvalve.yaml]
      Write an annotated starter pgvalve.yaml policy file

MODES:
  observe   Never block; log, profile N+1, and report all findings
  guard     Default; block destructive DML/DDL & high-impact table locks, warn on N+1/hygiene
  strict    Block all destructive queries & DDL lock hazards (incl. missing lock_timeout)
  readonly  Block ALL writes, DML, and DDL (ideal for giving AI agents safe DB access)
`)
}

func cmdDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	uiAddr := fs.String("ui", "", "optional WebUI listen address to keep running after demo (e.g. 127.0.0.1:5434)")
	jsonOut := fs.Bool("json", false, "print final audit snapshot as JSON")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	waitCh := make(chan struct{})
	if *uiAddr != "" {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		go func() {
			<-sigCh
			close(waitCh)
		}()
	}

	out := stdout
	if *jsonOut {
		out = io.Discard
	}
	snap, err := demo.Run(demo.Options{
		UIAddr: *uiAddr,
		Color:  !*noColor && !*jsonOut,
		Out:    out,
		WaitCh: waitCh,
	})
	if err != nil {
		fmt.Fprintf(stderr, "pgvalve demo error: %v\n", err)
		return 1
	}
	if *jsonOut && snap != nil {
		_ = report.WriteJSON(stdout, *snap)
	}
	return 0
}

func cmdProxy(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:5433", "local listen address for PostgreSQL clients")
	upstream := fs.String("upstream", envOr("PGVALVE_UPSTREAM", envOr("DATABASE_URL", "127.0.0.1:5432")), "upstream Postgres host:port or postgres:// URL")
	modeStr := fs.String("mode", "", "enforcement mode: observe | guard | strict | readonly")
	cfgPath := fs.String("config", "", "path to pgvalve.yaml or JSON policy file")
	uiAddr := fs.String("ui", "", "optional embedded WebUI address (e.g. 127.0.0.1:5434)")
	upSSL := fs.Bool("upstream-ssl", false, "upgrade proxy->upstream connection via PostgreSQL SSLRequest + TLS")
	upSSLInsecure := fs.Bool("upstream-ssl-insecure", false, "skip TLS certificate verification for upstream SSL")
	quiet := fs.Bool("quiet", false, "suppress per-query live log lines")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := loadPolicy(*cfgPath, *modeStr)
	if err != nil {
		fmt.Fprintf(stderr, "pgvalve: %v\n", err)
		return 2
	}

	upAddr, urlSSL, err := resolveUpstream(*upstream)
	if err != nil {
		fmt.Fprintf(stderr, "pgvalve: %v\n", err)
		return 2
	}

	useSSL := *upSSL || urlSSL
	var onEv func(proxy.QueryEvent)
	if !*quiet {
		onEv = func(ev proxy.QueryEvent) {
			fmt.Fprintln(stdout, report.FormatEventLine(ev, !*noColor))
		}
	}

	p := proxy.New(proxy.Options{
		ListenAddr:          *listen,
		UpstreamAddr:        upAddr,
		UpstreamSSL:         useSSL,
		UpstreamSSLNoVerify: *upSSLInsecure,
		Config:              cfg,
		OnEvent:             onEv,
	})
	if err := p.Start(); err != nil {
		fmt.Fprintf(stderr, "pgvalve: failed to listen on %s: %v\n", *listen, err)
		return 1
	}
	defer p.Close()

	var uiSrv *webui.Server
	if *uiAddr != "" {
		uiSrv = webui.New(p)
		if err := uiSrv.Start(*uiAddr); err != nil {
			fmt.Fprintf(stderr, "pgvalve: failed to start WebUI on %s: %v\n", *uiAddr, err)
			return 1
		}
		defer uiSrv.Close()
	}

	fmt.Fprintf(stdout, "pgvalve %s listening on %s -> upstream %s (mode=%s, ssl=%v)\n",
		version, p.Addr(), upAddr, cfg.Mode, useSSL)
	if uiSrv != nil {
		fmt.Fprintf(stdout, "pgvalve WebUI listening on http://%s\n", uiSrv.Addr())
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	report.WriteSummary(stdout, p.Snapshot(), !*noColor)
	return 0
}

func cmdWrap(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	// Split flags before `--` and wrapped command after `--`
	flagArgs := args
	var cmdArgs []string
	for i, a := range args {
		if a == "--" {
			flagArgs = args[:i]
			cmdArgs = args[i+1:]
			break
		}
	}

	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	upstream := fs.String("upstream", envOr("DATABASE_URL", "postgres://postgres@127.0.0.1:5432/postgres"), "upstream Postgres URL or host:port")
	modeStr := fs.String("mode", "", "enforcement mode: observe | guard | strict | readonly")
	cfgPath := fs.String("config", "", "path to pgvalve.yaml or JSON policy file")
	envVar := fs.String("env", "DATABASE_URL", "environment variable to rewrite for the child command")
	failOn := fs.String("fail-on", "block", "non-zero exit condition: none | block | nplus1 | warn")
	jsonFile := fs.String("json", "", "write JSON audit report to file path (or '-' for stdout)")
	sarifFile := fs.String("sarif", "", "write SARIF 2.1.0 report to file path")
	upSSL := fs.Bool("upstream-ssl", false, "force TLS upgrade to upstream Postgres")
	upSSLInsecure := fs.Bool("upstream-ssl-insecure", false, "skip TLS certificate verification for upstream SSL")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if len(cmdArgs) == 0 {
		cmdArgs = fs.Args()
	}
	if len(cmdArgs) == 0 {
		fmt.Fprintln(stderr, "pgvalve wrap: missing command after -- (e.g. pgvalve wrap -- npm test)")
		return 2
	}

	cfg, err := loadPolicy(*cfgPath, *modeStr)
	if err != nil {
		fmt.Fprintf(stderr, "pgvalve wrap: %v\n", err)
		return 2
	}

	upAddr, urlSSL, err := resolveUpstream(*upstream)
	if err != nil {
		fmt.Fprintf(stderr, "pgvalve wrap: %v\n", err)
		return 2
	}
	upURL := ""
	if strings.HasPrefix(strings.ToLower(*upstream), "postgres://") || strings.HasPrefix(strings.ToLower(*upstream), "postgresql://") {
		upURL = *upstream
	}

	p := proxy.New(proxy.Options{
		ListenAddr:          "127.0.0.1:0",
		UpstreamAddr:        upAddr,
		UpstreamSSL:         *upSSL || urlSSL,
		UpstreamSSLNoVerify: *upSSLInsecure,
		Config:              cfg,
	})

	res, err := proxy.RunWrap(p, proxy.WrapOptions{
		UpstreamURL:  upURL,
		UpstreamAddr: upAddr,
		UpstreamSSL:  *upSSL || urlSSL,
		EnvVar:       *envVar,
		Command:      cmdArgs,
		Stdout:       stdout,
		Stderr:       stderr,
		Stdin:        stdin,
	})
	if err != nil {
		fmt.Fprintf(stderr, "pgvalve wrap: %v\n", err)
		return 1
	}

	if *jsonFile == "-" {
		_ = report.WriteJSON(stdout, res.Snapshot)
	} else {
		report.WriteSummary(stderr, res.Snapshot, !*noColor)
		if *jsonFile != "" {
			if f, err := os.Create(*jsonFile); err == nil {
				_ = report.WriteJSON(f, res.Snapshot)
				f.Close()
			} else {
				fmt.Fprintf(stderr, "pgvalve wrap: failed writing JSON report: %v\n", err)
			}
		}
	}
	if *sarifFile != "" {
		if f, err := os.Create(*sarifFile); err == nil {
			_ = report.WriteSARIF(f, res.Snapshot, strings.Join(cmdArgs, " "))
			f.Close()
		} else {
			fmt.Fprintf(stderr, "pgvalve wrap: failed writing SARIF report: %v\n", err)
		}
	}

	if res.ChildExitCode != 0 {
		return res.ChildExitCode
	}
	switch strings.ToLower(*failOn) {
	case "none", "off":
		return 0
	case "block":
		if res.Snapshot.BlockedCount > 0 {
			return 1
		}
	case "nplus1":
		if res.Snapshot.BlockedCount > 0 || len(res.Snapshot.BurstAlerts) > 0 {
			return 1
		}
	case "warn":
		if res.Snapshot.BlockedCount > 0 || res.Snapshot.WarnedCount > 0 || len(res.Snapshot.BurstAlerts) > 0 {
			return 1
		}
	}
	return 0
}

func cmdCheck(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	modeStr := fs.String("mode", "guard", "enforcement mode: observe | guard | strict | readonly")
	cfgPath := fs.String("config", "", "path to pgvalve.yaml or JSON policy file")
	jsonOut := fs.Bool("json", false, "output findings as JSON")
	sarifOut := fs.Bool("sarif", false, "output findings as SARIF 2.1.0")
	failOn := fs.String("fail-on", "block", "exit non-zero on: none | block | warn")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := loadPolicy(*cfgPath, *modeStr)
	if err != nil {
		fmt.Fprintf(stderr, "pgvalve check: %v\n", err)
		return 2
	}
	eval := rules.NewEvaluator(cfg)

	targets := fs.Args()
	if len(targets) == 0 {
		targets = []string{"-"}
	}

	var allFindings []rules.Finding
	totalStmts := 0
	for _, target := range targets {
		var raw []byte
		var err error
		label := target
		if target == "-" {
			label = "<stdin>"
			raw, err = io.ReadAll(stdin)
		} else {
			raw, err = os.ReadFile(target)
		}
		if err != nil {
			fmt.Fprintf(stderr, "pgvalve check: cannot read %s: %v\n", target, err)
			return 2
		}

		sess := &rules.SessionState{}
		stmts, findings := eval.EvaluateSQL(string(raw), sess)
		totalStmts += len(stmts)
		allFindings = append(allFindings, findings...)

		if !*jsonOut && !*sarifOut {
			report.WriteCheckFindings(stdout, label, len(stmts), findings, !*noColor)
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"statements": totalStmts,
			"findings":   allFindings,
		})
	} else if *sarifOut {
		snap := proxy.Snapshot{
			Mode: cfg.Mode,
		}
		for _, f := range allFindings {
			snap.RecentEvents = append(snap.RecentEvents, proxy.QueryEvent{
				SQL:      f.SQLSnippet,
				Action:   string(f.Action),
				Findings: []rules.Finding{f},
			})
		}
		_ = report.WriteSARIF(stdout, snap, targets[0])
	}

	blocks, warns := 0, 0
	for _, f := range allFindings {
		if f.Action == policy.ActionBlock {
			blocks++
		} else {
			warns++
		}
	}
	switch strings.ToLower(*failOn) {
	case "warn":
		if blocks > 0 || warns > 0 {
			return 1
		}
	case "block":
		if blocks > 0 {
			return 1
		}
	}
	return 0
}

func cmdRules(stdout io.Writer) int {
	fmt.Fprintf(stdout, "%-6s %-30s %-11s %-7s %-7s %-22s %s\n",
		"ID", "NAME", "CATEGORY", "GUARD", "STRICT", "PG LOCK MODE", "SUMMARY")
	fmt.Fprintln(stdout, strings.Repeat("-", 124))
	for _, r := range rules.Catalog() {
		lock := string(r.LockMode)
		if lock == "" {
			lock = "-"
		}
		fmt.Fprintf(stdout, "%-6s %-30s %-11s %-7s %-7s %-22s %s\n",
			r.ID, r.Name, r.Category, r.DefaultGuard, r.DefaultStrict, lock, r.Summary)
	}
	return 0
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("out", "pgvalve.yaml", "destination file path")
	force := fs.Bool("force", false, "overwrite existing file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			fmt.Fprintf(stderr, "pgvalve init: %s already exists (pass --force to overwrite)\n", *outPath)
			return 1
		}
	}
	if err := os.WriteFile(*outPath, []byte(policy.StarterYAML()), 0o644); err != nil {
		fmt.Fprintf(stderr, "pgvalve init: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Wrote starter policy to %s\n", *outPath)
	return 0
}

func loadPolicy(cfgPath, modeFlag string) (*policy.Config, error) {
	var cfg *policy.Config
	if cfgPath != "" {
		var err error
		cfg, err = policy.LoadFile(cfgPath)
		if err != nil {
			return nil, fmt.Errorf("loading config %s: %w", cfgPath, err)
		}
	} else {
		cfg = policy.DefaultConfig(policy.ModeGuard)
	}
	if modeFlag != "" {
		m, err := policy.ParseMode(modeFlag)
		if err != nil {
			return nil, err
		}
		cfg.Mode = m
	}
	return cfg, nil
}

func resolveUpstream(raw string) (addr string, useSSL bool, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "127.0.0.1:5432", false, nil
	}
	if strings.HasPrefix(strings.ToLower(raw), "postgres://") || strings.HasPrefix(strings.ToLower(raw), "postgresql://") {
		_, upAddr, ssl, err := proxy.RewriteDatabaseURL(raw, "127.0.0.1:5433")
		return upAddr, ssl, err
	}
	if _, _, splitErr := net.SplitHostPort(raw); splitErr != nil {
		return net.JoinHostPort(raw, "5432"), false, nil
	}
	return raw, false, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
