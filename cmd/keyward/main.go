// Command keyward audits credentials that developer CLIs (gh, git, aws,
// kubectl, ssh, az, gcloud) leave on the local machine, and cleans them up.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/illumination-k/keyward/internal/check"
	"github.com/illumination-k/keyward/internal/checkers/aws"
	"github.com/illumination-k/keyward/internal/checkers/az"
	"github.com/illumination-k/keyward/internal/checkers/cargo"
	"github.com/illumination-k/keyward/internal/checkers/docker"
	"github.com/illumination-k/keyward/internal/checkers/gcloud"
	"github.com/illumination-k/keyward/internal/checkers/gh"
	"github.com/illumination-k/keyward/internal/checkers/git"
	"github.com/illumination-k/keyward/internal/checkers/kube"
	"github.com/illumination-k/keyward/internal/checkers/npm"
	"github.com/illumination-k/keyward/internal/checkers/pypi"
	"github.com/illumination-k/keyward/internal/checkers/ssh"
	"github.com/illumination-k/keyward/internal/clean"
	"github.com/illumination-k/keyward/internal/report"
)

// version is overwritten at release time via -ldflags "-X main.version=...".
var version = "dev"

// buildVersion is the release version, or for `go install ...@v1.2.3` the
// module version recorded in the binary.
func buildVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return strings.TrimPrefix(bi.Main.Version, "v")
	}
	return version
}

// Exit codes.
const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

const usage = `keyward audits credentials that developer CLIs leave on this machine.

Usage:
  keyward scan [flags]    report credentials worth attention
  keyward clean [flags]   remove or revoke them (dry run unless --apply)
  keyward version         print the version

Run "keyward <command> -h" for the flags of a command.
`

// app is the process's view of the outside world; tests replace it.
type app struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	// interactive is true when stdin is a terminal a person can answer
	// prompts on.
	interactive bool
	runCommand  clean.Runner
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	a := &app{
		stdin:       os.Stdin,
		stdout:      os.Stdout,
		stderr:      os.Stderr,
		interactive: isTerminal(os.Stdin),
		runCommand:  runAttached,
	}
	code := a.run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func (a *app) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.stderr, usage)
		return exitError
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(a.stdout, buildVersion())
		return exitOK
	case "scan":
		return a.scan(args[1:])
	case "clean":
		return a.clean(ctx, args[1:])
	case "-h", "--help", "help":
		fmt.Fprint(a.stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(a.stderr, "keyward: unknown command %q\n\n%s", args[0], usage)
		return exitError
	}
}

func (a *app) errorf(format string, args ...any) int {
	fmt.Fprintf(a.stderr, "keyward: "+format+"\n", args...)
	return exitError
}

func checkers() []check.Checker {
	return []check.Checker{ssh.New(), aws.New(), az.New(), gcloud.New(), kube.New(), gh.New(), git.New(), docker.New(), npm.New(), cargo.New(), pypi.New()}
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

// collect runs the selected checkers. A checker that fails is reported on
// stderr and makes ok false; the others' findings are still returned.
func (a *app) collect(only string) (findings []check.Finding, env check.Env, ok bool, err error) {
	selected, err := selectCheckers(only)
	if err != nil {
		return nil, check.Env{}, false, err
	}
	env, err = check.HostEnv(runtime.GOOS)
	if err != nil {
		return nil, check.Env{}, false, err
	}
	ok = true
	for _, c := range selected {
		got, err := c.Check(env)
		if err != nil {
			fmt.Fprintf(a.stderr, "keyward: %s: %v\n", c.Name(), err)
			ok = false
			continue
		}
		findings = append(findings, got...)
	}
	report.Sort(findings)
	return findings, env, ok, nil
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// runAttached runs argv with the user's terminal, so the CLI can prompt.
func runAttached(ctx context.Context, argv []string) error {
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return fmt.Errorf("%s is not on PATH", argv[0])
	}
	cmd := exec.CommandContext(ctx, path, argv[1:]...) //nolint:gosec // argv comes from keyward's own fixed actions, not from input
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Errorf("%s exited with status %d", argv[0], exit.ExitCode())
		}
		return err
	}
	return nil
}
