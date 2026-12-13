// Package pypi checks ~/.pypirc for upload passwords and API tokens.
package pypi

import (
	"fmt"
	"strings"

	"github.com/illumination-k/keyward/internal/check"
	"github.com/illumination-k/keyward/internal/ini"
)

const tool = "pypi"

// Checker inspects ~/.pypirc.
type Checker struct{}

// New returns the pypi checker.
func New() Checker { return Checker{} }

// Name implements check.Checker.
func (Checker) Name() string { return tool }

// Check implements check.Checker.
func (Checker) Check(env check.Env) ([]check.Finding, error) {
	path := env.Path(".pypirc")
	data, ok, err := check.ReadFile(path)
	if err != nil || !ok {
		return nil, err
	}
	var repos []string
	for _, s := range ini.Parse(data, "password") {
		if s.Secrets["password"].Present() {
			repos = append(repos, s.Name)
		}
	}
	if len(repos) == 0 {
		return nil, nil
	}
	findings := []check.Finding{{
		Tool:        tool,
		ID:          "pypi.plaintext-token",
		Severity:    check.High,
		Path:        path,
		Detail:      fmt.Sprintf("upload token or password in plaintext for [%s]", strings.Join(repos, "], [")),
		Remediation: "revoke the token on the index, remove the password line and let twine read it from keyring; publish from CI with trusted publishing",
	}}
	if f := check.PermissionFinding(tool, path); f != nil {
		findings = append(findings, *f)
	}
	return findings, nil
}
