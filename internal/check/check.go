// Package check defines what a credential checker reports and the
// environment it runs in.
//
// A Finding never carries a credential value: only where it is, what kind it
// is and, when known, until when it can be used.
package check

import (
	"encoding/json"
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

// MarshalJSON renders the severity by name.
func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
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
