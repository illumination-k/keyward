// Package gh checks whether the GitHub CLI keeps its tokens in hosts.yml
// rather than in the OS keychain.
package gh

import (
	"fmt"
	"path/filepath"
	"sort"

	"go.yaml.in/yaml/v3"

	"github.com/illumination-k/keyward/internal/check"
	"github.com/illumination-k/keyward/internal/secret"
)

const tool = "gh"

// Checker inspects hosts.yml under $GH_CONFIG_DIR, $XDG_CONFIG_HOME/gh or
// ~/.config/gh.
type Checker struct{}

// New returns the gh checker.
func New() Checker { return Checker{} }

// Name implements check.Checker.
func (Checker) Name() string { return tool }

type host struct {
	OAuthToken secret.Value `yaml:"oauth_token"`
	Users      map[string]struct {
		OAuthToken secret.Value `yaml:"oauth_token"`
	} `yaml:"users"`
}

// Check implements check.Checker.
func (Checker) Check(env check.Env) ([]check.Finding, error) {
	dir := env.Getenv("GH_CONFIG_DIR")
	if dir == "" {
		if x := env.Getenv("XDG_CONFIG_HOME"); x != "" {
			dir = filepath.Join(x, "gh")
		} else {
			dir = env.Path(".config", "gh")
		}
	}
	path := filepath.Join(dir, "hosts.yml")
	data, ok, err := check.ReadFile(path)
	if err != nil || !ok {
		return nil, err
	}
	var hosts map[string]host
	if err := yaml.Unmarshal(data, &hosts); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	names := make([]string, 0, len(hosts))
	for name := range hosts {
		names = append(names, name)
	}
	sort.Strings(names)

	var findings []check.Finding
	for _, name := range names {
		h := hosts[name]
		n := 0
		if h.OAuthToken.Present() {
			n++
		}
		for _, u := range h.Users {
			if u.OAuthToken.Present() {
				n++
			}
		}
		if n == 0 {
			continue
		}
		findings = append(findings, check.Finding{
			Tool:        tool,
			ID:          "gh.plaintext-token",
			Severity:    check.High,
			Path:        path,
			Detail:      fmt.Sprintf("%s: %d token(s) stored in plaintext instead of the keychain", name, n),
			Remediation: fmt.Sprintf("gh auth logout --hostname %s, then gh auth login (stores the token in the keychain)", name),
		})
	}
	if len(findings) > 0 {
		if f := check.PermissionFinding(tool, path); f != nil {
			findings = append(findings, *f)
		}
	}
	return findings, nil
}
