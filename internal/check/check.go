// Package check defines what a credential checker reports and the
// environment it runs in.
//
// A Finding never carries a credential value: only where it is, what kind it
// is and, when known, until when it can be used.
package check

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Severity ranks how much a finding exposes if the machine is compromised.
type Severity int

// Severities, from least to most urgent.
const (
	Info Severity = iota
	Low
	Medium
	High
)

var severityNames = [...]string{"info", "low", "medium", "high"}

func (s Severity) String() string {
	if s < Info || s > High {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// ParseSeverity is the inverse of Severity.String.
func ParseSeverity(name string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(n, name) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (want one of %s)", name, strings.Join(severityNames[:], ", "))
}

// MarshalText renders the severity by name.
func (s Severity) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// Finding is one credential, or one setting, worth the user's attention.
type Finding struct {
	Tool        string     `json:"tool"`
	ID          string     `json:"id"`
	Severity    Severity   `json:"severity"`
	Path        string     `json:"path"`
	Detail      string     `json:"detail"`
	Expires     *time.Time `json:"expires,omitempty"`
	Remediation string     `json:"remediation,omitempty"`
	// Action is what keyward clean can do about the finding; nil when the
	// fix needs a person (a passphrase, a config edit).
	Action *Action `json:"action,omitempty"`
}

// ActionKind is how an Action fixes a finding.
type ActionKind string

// Action kinds.
const (
	// DeleteFile removes Path.
	DeleteFile ActionKind = "delete-file"
	// RunCommand runs Argv, e.g. a CLI's own revoke or logout.
	RunCommand ActionKind = "run-command"
)

// Action is one step keyward clean can take.
type Action struct {
	Kind ActionKind `json:"kind"`
	Path string     `json:"path,omitempty"`
	Argv []string   `json:"argv,omitempty"`
	// Logout is true when the credential still works: acting on it signs
	// the user out and they will have to log in again. Only expired
	// leftovers have Logout false.
	Logout bool `json:"logout"`
}

// Delete returns an Action that removes path.
func Delete(path string, logout bool) *Action {
	return &Action{Kind: DeleteFile, Path: path, Logout: logout}
}

// Command returns an Action that runs argv; such commands always sign out.
func Command(argv ...string) *Action {
	return &Action{Kind: RunCommand, Argv: argv, Logout: true}
}

// Env is what a checker may observe of the machine. Tests substitute it.
type Env struct {
	Home   string
	GOOS   string
	Getenv func(string) string
	Now    func() time.Time
}

// HostEnv returns the Env of the running process.
func HostEnv(goos string) (Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Env{}, err
	}
	return Env{Home: home, GOOS: goos, Getenv: os.Getenv, Now: time.Now}, nil
}

// Path joins elem under the home directory.
func (e Env) Path(elem ...string) string {
	return filepath.Join(append([]string{e.Home}, elem...)...)
}

// DirFromEnv returns the directory named by the environment variable key,
// or fallback under the home directory when it is unset.
func (e Env) DirFromEnv(key string, fallback ...string) string {
	if v := e.Getenv(key); v != "" {
		return v
	}
	return e.Path(fallback...)
}

// Checker inspects the credentials of one tool.
type Checker interface {
	Name() string
	Check(env Env) ([]Finding, error)
}
