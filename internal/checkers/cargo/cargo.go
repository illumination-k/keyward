// Package cargo checks whether cargo keeps registry tokens in
// credentials.toml rather than an OS credential provider.
package cargo

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/illumination-k/keyward/internal/check"
	"github.com/illumination-k/keyward/internal/ini"
)

const tool = "cargo"

// Checker inspects $CARGO_HOME (default ~/.cargo).
type Checker struct{}

// New returns the cargo checker.
func New() Checker { return Checker{} }

// Name implements check.Checker.
func (Checker) Name() string { return tool }

// Check implements check.Checker.
func (Checker) Check(env check.Env) ([]check.Finding, error) {
	dir := env.DirFromEnv("CARGO_HOME", ".cargo")
	var findings []check.Finding
	// "credentials" is the pre-1.39 name, still read when the .toml is absent.
	for _, name := range []string{"credentials.toml", "credentials"} {
		path := filepath.Join(dir, name)
		data, ok, err := check.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		var regs []string
		for _, s := range ini.Parse(data, "token", "secret-key") {
			if s.Secrets["token"].Present() || s.Secrets["secret-key"].Present() {
				regs = append(regs, registryName(s.Name))
			}
		}
		if len(regs) == 0 {
			continue
		}
		findings = append(findings, check.Finding{
			Tool:        tool,
			ID:          "cargo.plaintext-token",
			Severity:    check.High,
			Path:        path,
			Detail:      fmt.Sprintf("registry token in plaintext for %s", strings.Join(regs, ", ")),
			Remediation: fmt.Sprintf("set [registry] global-credential-providers = [%q] in %s, then cargo logout and cargo login", provider(env.GOOS), filepath.Join(dir, "config.toml")),
		})
		if f := check.PermissionFinding(tool, path); f != nil {
			findings = append(findings, *f)
		}
	}
	return findings, nil
}

func registryName(section string) string {
	if r, ok := strings.CutPrefix(section, "registries."); ok {
		return strings.Trim(r, `"`)
	}
	return "crates.io"
}

func provider(goos string) string {
	switch goos {
	case "darwin":
		return "cargo:macos-keychain"
	case "windows":
		return "cargo:wincred"
	default:
		return "cargo:libsecret"
	}
}
