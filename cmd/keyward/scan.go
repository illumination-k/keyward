package main

import (
	"errors"
	"flag"
	"fmt"

	"github.com/illumination-k/keyward/internal/check"
	"github.com/illumination-k/keyward/internal/report"
)

func (a *app) scan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	fs.Usage = func() {
		fmt.Fprint(a.stderr, "Usage: keyward scan [flags]\n\nReport credentials worth attention.\nExit status: 0 none at or above --fail-on, 1 some, 2 error.\n\n")
		fs.PrintDefaults()
	}
	asJSON := fs.Bool("json", false, "print findings as JSON")
	only := fs.String("tools", "", "comma-separated tools to check (default: all of ssh,aws,az,gcloud,kubectl,gh,git,docker,npm,cargo,pypi)")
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
			return a.errorf("%v", err)
		}
		threshold = s
	}
	floor, err := check.ParseSeverity(*minSev)
	if err != nil {
		return a.errorf("%v", err)
	}

	findings, env, ok, err := a.collect(*only)
	if err != nil {
		return a.errorf("%v", err)
	}

	shown := findings[:0:0]
	for _, f := range findings {
		if f.Severity >= floor {
			shown = append(shown, f)
		}
	}
	if *asJSON {
		err = report.JSON(a.stdout, shown)
	} else {
		err = report.Text(a.stdout, shown, env.Home, env.Now())
		if hidden := len(findings) - len(shown); err == nil && hidden > 0 {
			_, err = fmt.Fprintf(a.stdout, "(%d finding(s) below %s hidden; --min-severity info shows them)\n", hidden, floor)
		}
	}
	if err != nil {
		return a.errorf("%v", err)
	}

	if !ok {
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
