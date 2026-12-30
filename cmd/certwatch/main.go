// Command certwatch finds where cluster certificates and the public edge disagree.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/vikozs/certwatch/internal/collect"
	"github.com/vikozs/certwatch/internal/model"
	"github.com/vikozs/certwatch/internal/output"
	"github.com/vikozs/certwatch/internal/rules"
)

// version is set by the release build.
var version = ""

const (
	exitOK         = 0
	exitFindings   = 1 // --fail-on threshold reached
	exitUsage      = 2 // bad command line
	exitIncomplete = 3 // the scan failed, or something could not be checked
)

const usage = `certwatch - find where cluster certificates and the public edge disagree.

USAGE
  certwatch scan [flags]      Find certificate problems, worst first
  certwatch explain [flags]   Full detail and the safe fix for each finding
  certwatch rules             List the checks
  certwatch version

FLAGS
  --probe-edge             Also inspect the certificate served at each host
  --edge-port <port>       Port for --probe-edge (default 443)
  --edge-timeout <dur>     Timeout per host (default 5s)
  --from <dir>             Read an offline dump instead of a live cluster
  --kubectl <bin>          CLI to use (default: oc, then kubectl)
  --context <ctx>          kubeconfig context
  --warn-days <n>          Days left that count as a warning (default 30)
  --critical-days <n>      Days left that count as critical (default 7)
  --rule <id,...>          Only run these checks
  -o <format>              table | json (default table)
  --no-color               Disable ANSI colour
  --fail-on <sev>          Exit 1 if a finding at or above this severity exists
                           (critical | warning | info)
  --allow-incomplete       Exit 0 even if something could not be checked

EXIT CODES
  0 done   1 --fail-on reached   2 bad command line   3 failed or incomplete

certwatch never writes to your cluster.
`

func main() {
	if fi, err := os.Stdout.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 || os.Getenv("NO_COLOR") != "" {
		output.Color = false
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch cmd := args[0]; cmd {
	case "scan", "explain":
		return scan(cmd, args[1:], stdout, stderr)
	case "rules":
		for _, r := range rules.All() {
			fmt.Fprintf(stdout, "%-24s %s\n", r.ID(), r.Summary())
		}
		return exitOK
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "certwatch "+buildVersion())
		return exitOK
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		return bad(stderr, "unknown command %q", cmd)
	}
}

func buildVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "dev"
}

func bad(stderr io.Writer, format string, a ...any) int {
	fmt.Fprintf(stderr, "error: "+format+"\nRun 'certwatch help' for usage.\n", a...)
	return exitUsage
}

func scan(cmd string, args []string, stdout, stderr io.Writer) int {
	def := rules.DefaultConfig()
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	probe := fs.Bool("probe-edge", false, "")
	port := fs.Int("edge-port", 443, "")
	timeout := fs.Duration("edge-timeout", 5*time.Second, "")
	from := fs.String("from", "", "")
	kubectl := fs.String("kubectl", "", "")
	kctx := fs.String("context", "", "")
	warnDays := fs.Int("warn-days", def.WarnDays, "")
	critDays := fs.Int("critical-days", def.CriticalDays, "")
	ruleList := fs.String("rule", "", "")
	format := fs.String("o", "table", "")
	noColor := fs.Bool("no-color", false, "")
	failOn := fs.String("fail-on", "", "")
	allowIncomplete := fs.Bool("allow-incomplete", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		return bad(stderr, "%v", err)
	}

	// Validate everything before touching the cluster. A mistyped option must
	// not quietly turn a gate off.
	if fs.NArg() > 0 {
		return bad(stderr, "unexpected argument %q", fs.Arg(0))
	}
	if *format != "table" && *format != "json" {
		return bad(stderr, "unknown format %q (table, json)", *format)
	}
	if *critDays < 0 || *warnDays < *critDays {
		return bad(stderr, "--warn-days must be at least --critical-days, and neither may be negative")
	}
	if *port < 1 || *port > 65535 || *timeout <= 0 {
		return bad(stderr, "--edge-port must be 1 to 65535 and --edge-timeout positive")
	}
	threshold, gate := map[string]model.Severity{
		"info": model.SevInfo, "warning": model.SevWarning, "critical": model.SevCritical,
	}[strings.ToLower(*failOn)]
	if *failOn != "" && !gate {
		return bad(stderr, "unknown severity %q for --fail-on (critical, warning, info)", *failOn)
	}
	known := map[string]bool{}
	for _, r := range rules.All() {
		known[r.ID()] = true
	}
	only := map[string]bool{}
	for _, id := range strings.Split(*ruleList, ",") {
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		if !known[id] {
			return bad(stderr, "unknown rule %q (see 'certwatch rules')", id)
		}
		only[id] = true
	}

	if *noColor {
		output.Color = false
	}
	var src collect.Source = &collect.KubectlSource{Bin: *kubectl, Context: *kctx}
	if *from != "" {
		src = collect.DirSource{Dir: *from}
	}
	st, err := collect.Collect(src, collect.Options{
		ProbeEdge: *probe, EdgePort: *port, EdgeTimeout: *timeout,
	}, func(msg string) { fmt.Fprintln(stderr, "warning: "+output.Clean(msg)) })
	if err != nil {
		fmt.Fprintln(stderr, "error: "+output.Clean(err.Error()))
		return exitIncomplete
	}

	found := rules.Run(st, rules.Config{WarnDays: *warnDays, CriticalDays: *critDays, EdgeProbed: *probe}, only)
	switch {
	case *format == "json":
		if err := output.JSON(stdout, found, st.Incomplete); err != nil {
			fmt.Fprintln(stderr, "error: "+err.Error())
			return exitIncomplete
		}
	case cmd == "explain":
		output.Explain(stdout, found, st.Incomplete)
	default:
		output.Table(stdout, found, st.Incomplete)
	}

	if gate {
		for _, f := range found {
			if f.Severity >= threshold {
				return exitFindings
			}
		}
	}
	if len(st.Incomplete) > 0 && !*allowIncomplete {
		return exitIncomplete
	}
	return exitOK
}
