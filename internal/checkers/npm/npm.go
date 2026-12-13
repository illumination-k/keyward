// Package npm checks the user .npmrc for registry tokens and passwords,
// a favourite target of npm worms.
package npm

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"

	"github.com/illumination-k/keyward/internal/check"
)

const tool = "npm"

// Checker inspects $NPM_CONFIG_USERCONFIG (default ~/.npmrc).
type Checker struct{}

// New returns the npm checker.
func New() Checker { return Checker{} }

// Name implements check.Checker.
func (Checker) Name() string { return tool }

// Check implements check.Checker.
func (Checker) Check(env check.Env) ([]check.Finding, error) {
	path := env.Getenv("NPM_CONFIG_USERCONFIG")
	if path == "" {
		path = env.Getenv("npm_config_userconfig")
	}
	if path == "" {
		path = env.Path(".npmrc")
	}
	data, ok, err := check.ReadFile(path)
	if err != nil || !ok {
		return nil, err
	}
	var findings []check.Finding
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		kind := credentialKind(key)
		if kind == "" {
			continue
		}
		// "${NPM_TOKEN}" reads the token from the environment: nothing on
		// disk. Only the shape of the value is looked at, never kept.
		if v := strings.Trim(strings.TrimSpace(value), `"'`); v == "" || strings.HasPrefix(v, "${") {
			continue
		}
		scope, _, _ := strings.Cut(key, ":_")
		if scope == key {
			scope = "default registry"
		}
		findings = append(findings, check.Finding{
			Tool:        tool,
			ID:          "npm.plaintext-token",
			Severity:    check.High,
			Path:        fmt.Sprintf("%s:%d", path, n),
			Detail:      fmt.Sprintf("%s for %s stored in plaintext", kind, scope),
			Remediation: "npm logout (or revoke it on npmjs.com), then reference it as ${NPM_TOKEN} or use npm login's 2-hour session tokens; publish from CI with trusted publishing",
		})
	}
	if len(findings) > 0 {
		if f := check.PermissionFinding(tool, path); f != nil {
			findings = append(findings, *f)
		}
	}
	return findings, nil
}

func credentialKind(key string) string {
	switch {
	case strings.HasSuffix(key, "_authToken"):
		return "auth token"
	case strings.HasSuffix(key, "_auth"):
		return "basic auth"
	case strings.HasSuffix(key, "_password"):
		return "password"
	default:
		return ""
	}
}
