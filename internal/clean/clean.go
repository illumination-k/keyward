// Package clean turns findings into steps that remove or revoke credentials,
// and carries them out.
package clean

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/illumination-k/keyward/internal/check"
)

// Step is one action, with the findings it resolves.
type Step struct {
	Action   check.Action
	Findings []check.Finding
}

// Plan returns the steps for findings that carry an action. Actions that
// sign the user out are included only when logout is true. Identical actions
// (e.g. one `aws sso logout` for several cache files) appear once. Commands
// come first: a CLI's own logout may remove the files a later step targets.
func Plan(findings []check.Finding, logout bool) []Step {
	var steps []Step
	index := map[string]int{}
	for _, f := range findings {
		a := f.Action
		if a == nil || (a.Logout && !logout) {
			continue
		}
		key := string(a.Kind) + "\x00" + a.Path + "\x00" + strings.Join(a.Argv, "\x00")
		if i, ok := index[key]; ok {
			steps[i].Findings = append(steps[i].Findings, f)
			continue
		}
		index[key] = len(steps)
		steps = append(steps, Step{Action: *a, Findings: []check.Finding{f}})
	}
	slices.SortStableFunc(steps, func(a, b Step) int {
		return rank(a.Action.Kind) - rank(b.Action.Kind)
	})
	return steps
}

func rank(k check.ActionKind) int {
	if k == check.RunCommand {
		return 0
	}
	return 1
}

// Describe renders a step as a single line, without credential values
// (actions never hold any).
func Describe(s Step) string {
	switch s.Action.Kind {
	case check.RunCommand:
		return "run " + strings.Join(s.Action.Argv, " ")
	case check.DeleteFile:
		return "delete " + s.Action.Path
	default:
		return string(s.Action.Kind)
	}
}

// Runner runs a command, attached to the user's terminal.
type Runner func(ctx context.Context, argv []string) error

// Execute carries out one step.
func Execute(ctx context.Context, s Step, run Runner) error {
	switch s.Action.Kind {
	case check.RunCommand:
		if len(s.Action.Argv) == 0 {
			return errors.New("empty command")
		}
		return run(ctx, s.Action.Argv)
	case check.DeleteFile:
		return removeRegular(s.Action.Path)
	default:
		return fmt.Errorf("unknown action %q", s.Action.Kind)
	}
}

// removeRegular deletes path only if it is a regular file. It never follows
// a symlink, so a planted link cannot point the deletion elsewhere. A file
// that is already gone counts as done.
func removeRegular(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file (%s), left in place", path, info.Mode().Type())
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
