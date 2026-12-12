// Command keyward audits credentials that developer CLIs (gh, aws, kubectl,
// ssh, az, gcloud) leave on the local machine.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/illumination-k/keyward/internal/check"
	"github.com/illumination-k/keyward/internal/checkers/aws"
	"github.com/illumination-k/keyward/internal/checkers/az"
	"github.com/illumination-k/keyward/internal/checkers/gcloud"
	"github.com/illumination-k/keyward/internal/checkers/gh"
	"github.com/illumination-k/keyward/internal/checkers/kube"
	"github.com/illumination-k/keyward/internal/checkers/ssh"
	"github.com/illumination-k/keyward/internal/report"
)

// version is overwritten at release time via -ldflags "-X main.version=...".
var version = "dev"

// Exit codes.
const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

func checkers() []check.Checker {
	return []check.Checker{ssh.New(), aws.New(), az.New(), gcloud.New(), kube.New(), gh.New()}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `keyward audits credentials that developer CLIs leave on this machine.

Usage:
  keyward scan [flags]   report credentials worth attention
  keyward version        print the version

Exit status: 0 no findings at or above --fail-on, 1 there are, 2 error.
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, version)
		return exitOK
	case "scan":
		return scan(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "keyward: unknown command %q\n\n%s", args[0], usage)
		return exitError
	}
}

func scan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print findings as JSON")
	only := fs.String("tools", "", "comma-separated tools to check (default: all of ssh,aws,az,gcloud,kubectl,gh)")
	failOn := fs.String("fail-on", "high", "exit 1 when a finding is at least this severe: high, medium, low, info or none")
	minSev := fs.String("min-severity", "low", "hide findings less severe than this: high, medium, low or info")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}

	threshold := check.Severity(-1)
	if *failOn != "none" {
		s, err := check.ParseSeverity(*failOn)
		if err != nil {
			fmt.Fprintln(stderr, "keyward:", err)
			return exitError
		}
		threshold = s
	}

	floor, err := check.ParseSeverity(*minSev)
	if err != nil {
		fmt.Fprintln(stderr, "keyward:", err)
		return exitError
	}

	selected, err := selectCheckers(*only)
	if err != nil {
		fmt.Fprintln(stderr, "keyward:", err)
		return exitError
	}

	env, err := check.HostEnv(runtime.GOOS)
	if err != nil {
		fmt.Fprintln(stderr, "keyward:", err)
		return exitError
	}

	var findings []check.Finding
	failed := false
	for _, c := range selected {
		got, err := c.Check(env)
		if err != nil {
			fmt.Fprintf(stderr, "keyward: %s: %v\n", c.Name(), err)
			failed = true
			continue
		}
		findings = append(findings, got...)
	}
	report.Sort(findings)

	shown := findings[:0:0]
	for _, f := range findings {
		if f.Severity >= floor {
			shown = append(shown, f)
		}
	}
	if *asJSON {
		err = report.JSON(stdout, shown)
	} else {
		err = report.Text(stdout, shown, env.Home, env.Now())
		if hidden := len(findings) - len(shown); err == nil && hidden > 0 {
			_, err = fmt.Fprintf(stdout, "(%d finding(s) below %s hidden; --min-severity info shows them)\n", hidden, floor)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "keyward:", err)
		return exitError
	}

	if failed {
		return exitError
	}
	if threshold >= 0 {
		for _, f := range findings {
			if f.Severity >= threshold {
				return exitFindings
			}
		}
	}
	return exitOK
}

func selectCheckers(only string) ([]check.Checker, error) {
	all := checkers()
	if only == "" {
		return all, nil
	}
	byName := map[string]check.Checker{}
	for _, c := range all {
		byName[c.Name()] = c
	}
	var selected []check.Checker
	for _, name := range strings.Split(only, ",") {
		name = strings.TrimSpace(name)
		c, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("unknown tool %q", name)
		}
		selected = append(selected, c)
	}
	return selected, nil
}
