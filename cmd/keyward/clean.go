package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/illumination-k/keyward/internal/check"
	"github.com/illumination-k/keyward/internal/clean"
)

func (a *app) clean(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("clean", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	fs.Usage = func() {
		fmt.Fprint(a.stderr, `Usage: keyward clean [flags]

Remove credentials that can no longer be used, and with --logout also revoke
or remove live ones. Without --apply this only prints the plan.

`)
		fs.PrintDefaults()
	}
	only := fs.String("tools", "", "comma-separated tools to clean (default: all)")
	logout := fs.Bool("logout", false, "also revoke or remove credentials that still work; you will have to log in again")
	apply := fs.Bool("apply", false, "carry out the plan (default: dry run)")
	yes := fs.Bool("yes", false, "with --apply, do not ask before each step")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if *apply && !*yes && !a.interactive {
		return a.errorf("--apply needs a terminal to confirm each step; pass --yes to skip confirmation")
	}

	findings, env, ok, err := a.collect(*only)
	if err != nil {
		return a.errorf("%v", err)
	}
	steps := clean.Plan(findings, *logout)
	withLogout := len(clean.Plan(findings, true)) - len(steps)
	manual := 0
	for _, f := range findings {
		if f.Action == nil && f.Severity >= check.Low {
			manual++
		}
	}

	footer := func() {
		if withLogout > 0 {
			fmt.Fprintf(a.stdout, "%d more step(s) would sign you out of live sessions; add --logout to include them.\n", withLogout)
		}
		if manual > 0 {
			fmt.Fprintf(a.stdout, "%d finding(s) need a manual fix; see keyward scan.\n", manual)
		}
	}

	if len(steps) == 0 {
		fmt.Fprintln(a.stdout, "Nothing to clean.")
		footer()
		return exitCode(ok)
	}

	for i, s := range steps {
		fmt.Fprintf(a.stdout, "%2d. %s\n    %s\n", i+1, tilde(clean.Describe(s), env.Home), reason(s))
	}
	if !*apply {
		fmt.Fprintln(a.stdout, "\nDry run: nothing changed. Re-run with --apply to carry this out.")
		footer()
		return exitCode(ok)
	}

	fmt.Fprintln(a.stdout)
	in := bufio.NewReader(a.stdin)
	done, skipped, failed := 0, 0, 0
	for i, s := range steps {
		if !*yes {
			fmt.Fprintf(a.stdout, "[%d/%d] %s? [y/N] ", i+1, len(steps), tilde(clean.Describe(s), env.Home))
			answer, err := in.ReadString('\n')
			if err != nil && answer == "" {
				fmt.Fprintln(a.stdout)
				return a.errorf("no answer on stdin; stopped before step %d", i+1)
			}
			if ans := strings.ToLower(strings.TrimSpace(answer)); ans != "y" && ans != "yes" {
				skipped++
				continue
			}
		}
		if err := clean.Execute(ctx, s, a.runCommand); err != nil {
			fmt.Fprintf(a.stderr, "keyward: step %d failed: %v\n", i+1, tilde(err.Error(), env.Home))
			failed++
			continue
		}
		done++
	}
	fmt.Fprintf(a.stdout, "\n%d done, %d skipped, %d failed.\n", done, skipped, failed)
	footer()
	if failed > 0 {
		return exitError
	}
	return exitCode(ok)
}

func exitCode(ok bool) int {
	if ok {
		return exitOK
	}
	return exitError
}

func reason(s clean.Step) string {
	ids := make([]string, 0, len(s.Findings))
	seen := map[string]bool{}
	for _, f := range s.Findings {
		if !seen[f.ID] {
			seen[f.ID] = true
			ids = append(ids, f.ID)
		}
	}
	what := "already unusable"
	if s.Action.Logout {
		what = "signs you out"
	}
	return fmt.Sprintf("%s; resolves %s", what, strings.Join(ids, ", "))
}

func tilde(s, home string) string {
	if home == "" {
		return s
	}
	return strings.ReplaceAll(s, home+string(filepath.Separator), "~"+string(filepath.Separator))
}
