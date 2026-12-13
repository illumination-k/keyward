// Package docker checks whether docker login left registry credentials in
// config.json instead of a credential helper.
package docker

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/illumination-k/keyward/internal/check"
	"github.com/illumination-k/keyward/internal/secret"
)

const tool = "docker"

// Checker inspects $DOCKER_CONFIG/config.json (default ~/.docker).
type Checker struct{}

// New returns the docker checker.
func New() Checker { return Checker{} }

// Name implements check.Checker.
func (Checker) Name() string { return tool }

type config struct {
	Auths map[string]struct {
		Auth          secret.Value `json:"auth"`
		Password      secret.Value `json:"password"`
		IdentityToken secret.Value `json:"identitytoken"`
	} `json:"auths"`
	CredsStore string `json:"credsStore"`
}

// Check implements check.Checker.
func (Checker) Check(env check.Env) ([]check.Finding, error) {
	path := filepath.Join(env.DirFromEnv("DOCKER_CONFIG", ".docker"), "config.json")
	var c config
	ok, err := check.ReadJSON(path, &c)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if !ok {
		return nil, nil
	}
	var registries []string
	for name, a := range c.Auths {
		if a.Auth.Present() || a.Password.Present() || a.IdentityToken.Present() {
			registries = append(registries, name)
		}
	}
	if len(registries) == 0 {
		return nil, nil
	}
	slices.Sort(registries)
	fix := "docker logout each registry, set credsStore to a keychain helper, then docker login again"
	if c.CredsStore == "" {
		fix = fmt.Sprintf(`set "credsStore": %q, then docker logout and docker login each registry`, helper(env.GOOS))
	}
	findings := []check.Finding{{
		Tool:        tool,
		ID:          "docker.plaintext-auth",
		Severity:    check.High,
		Path:        path,
		Detail:      fmt.Sprintf("registry credentials in plaintext (base64) for %s", strings.Join(registries, ", ")),
		Remediation: fix,
	}}
	if f := check.PermissionFinding(tool, path); f != nil {
		findings = append(findings, *f)
	}
	return findings, nil
}

func helper(goos string) string {
	switch goos {
	case "darwin":
		return "osxkeychain"
	case "windows":
		return "wincred"
	default:
		return "secretservice"
	}
}
