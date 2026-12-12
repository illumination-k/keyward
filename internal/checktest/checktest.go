// Package checktest builds fake home directories for checker tests.
package checktest

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/illumination-k/keyward/internal/check"
)

// Now is the fixed clock every test Env reports.
var Now = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

// Env returns an Env rooted at a fresh temporary home with the given
// environment variables (values may refer to the home as "$HOME").
func Env(t *testing.T, goos string, vars map[string]string) check.Env {
	t.Helper()
	home := t.TempDir()
	return check.Env{
		Home: home,
		GOOS: goos,
		Getenv: func(k string) string {
			v := vars[k]
			if len(v) >= 5 && v[:5] == "$HOME" {
				return home + v[5:]
			}
			return v
		},
		Now: func() time.Time { return Now },
	}
}

// Write creates a file under the home with mode 0600 and its parents.
func Write(t *testing.T, env check.Env, rel, content string) string {
	t.Helper()
	return WriteMode(t, env, rel, content, 0o600)
}

// WriteMode is Write with an explicit mode.
func WriteMode(t *testing.T, env check.Env, rel, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(env.Home, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // WriteFile's mode is subject to umask
		t.Fatal(err)
	}
	return path
}

// IDs runs c and returns the sorted "id path-relative-to-home" of its findings.
func IDs(t *testing.T, c check.Checker, env check.Env) []string {
	t.Helper()
	findings, err := c.Check(env)
	if err != nil {
		t.Fatalf("%s.Check: %v", c.Name(), err)
	}
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		rel, err := filepath.Rel(env.Home, f.Path)
		if err != nil {
			rel = f.Path
		}
		out = append(out, f.ID+" "+filepath.ToSlash(rel))
	}
	slices.Sort(out)
	return out
}

// Equal fails the test unless got and want hold the same strings.
func Equal(t *testing.T, got, want []string) {
	t.Helper()
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("findings mismatch\n got: %q\nwant: %q", got, want)
	}
}
