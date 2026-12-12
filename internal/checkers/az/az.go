// Package az checks the Azure CLI's MSAL token cache, its service principal
// store and whether it encrypts them.
package az

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/illumination-k/keyward/internal/check"
	"github.com/illumination-k/keyward/internal/ini"
	"github.com/illumination-k/keyward/internal/secret"
)

const tool = "az"

// Checker inspects $AZURE_CONFIG_DIR (default ~/.azure).
type Checker struct{}

// New returns the az checker.
func New() Checker { return Checker{} }

// Name implements check.Checker.
func (Checker) Name() string { return tool }

// Check implements check.Checker. Besides $AZURE_CONFIG_DIR it always
// inspects ~/.azure: a per-project config dir does not clean up the default
// one, and a plain az run elsewhere still writes there.
func (Checker) Check(env check.Env) ([]check.Finding, error) {
	dirs := []string{env.Path(".azure")}
	if d := env.Getenv("AZURE_CONFIG_DIR"); d != "" && filepath.Clean(d) != dirs[0] {
		dirs = append([]string{d}, dirs...)
	}
	var findings []check.Finding
	for _, dir := range dirs {
		got, err := inspectDir(env, dir)
		if err != nil {
			return nil, err
		}
		findings = append(findings, got...)
	}
	return findings, nil
}

func inspectDir(env check.Env, dir string) ([]check.Finding, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, nil
	}
	var findings []check.Finding

	cachePath := filepath.Join(dir, "msal_token_cache.json")
	var cache struct {
		RefreshToken map[string]secret.Value `json:"RefreshToken"`
		AccessToken  map[string]accessToken  `json:"AccessToken"`
	}
	if ok, err := check.ReadJSON(cachePath, &cache); err != nil {
		return nil, err
	} else if ok {
		switch {
		case len(cache.RefreshToken) > 0:
			findings = append(findings, check.Finding{
				Tool:        tool,
				ID:          "az.plaintext-token-cache",
				Severity:    check.High,
				Path:        cachePath,
				Detail:      fmt.Sprintf("%d refresh token(s) in a plaintext MSAL cache", len(cache.RefreshToken)),
				Remediation: "az config set core.encrypt_token_cache=true, then delete this file and az login again",
				Action:      check.Delete(cachePath, true),
			})
		case liveAccessTokens(cache.AccessToken, env.Now()) > 0:
			findings = append(findings, check.Finding{
				Tool:        tool,
				ID:          "az.plaintext-access-token",
				Severity:    check.Low,
				Path:        cachePath,
				Detail:      "unexpired access tokens in a plaintext MSAL cache",
				Remediation: "delete this file",
				Action:      check.Delete(cachePath, true),
			})
		}
		if f := check.PermissionFinding(tool, cachePath); f != nil {
			findings = append(findings, *f)
		}
	}

	spPath := filepath.Join(dir, "service_principal_entries.json")
	var entries []struct {
		ClientSecret secret.Value `json:"client_secret"`
	}
	if ok, err := check.ReadJSON(spPath, &entries); err != nil {
		return nil, err
	} else if ok {
		n := 0
		for _, e := range entries {
			if e.ClientSecret.Present() {
				n++
			}
		}
		if n > 0 {
			findings = append(findings, check.Finding{
				Tool:        tool,
				ID:          "az.plaintext-sp-secret",
				Severity:    check.High,
				Path:        spPath,
				Detail:      fmt.Sprintf("%d service principal client secret(s) in plaintext", n),
				Remediation: "az logout --username <appId>, and rotate the secret if this machine may be compromised",
			})
		}
	}

	// Only Windows and macOS have the OS store the cache can be encrypted
	// into; elsewhere the setting does nothing.
	if env.GOOS == "darwin" || env.GOOS == "windows" {
		encrypt := env.GOOS == "windows" // the CLI's default per platform
		if data, ok, _ := check.ReadFile(filepath.Join(dir, "config")); ok {
			if v, set := ini.Get(ini.Parse(data), "core", "encrypt_token_cache"); set {
				encrypt, _ = strconv.ParseBool(v)
			}
		}
		if !encrypt {
			findings = append(findings, check.Finding{
				Tool:        tool,
				ID:          "az.token-cache-encryption-disabled",
				Severity:    check.Medium,
				Path:        filepath.Join(dir, "config"),
				Detail:      "core.encrypt_token_cache is off, so the next az login writes tokens in plaintext",
				Remediation: "az config set core.encrypt_token_cache=true",
			})
		}
	}
	return findings, nil
}

// accessToken keeps only the expiry of an MSAL access token entry.
type accessToken struct {
	ExpiresOn string `json:"expires_on"`
}

func liveAccessTokens(tokens map[string]accessToken, now time.Time) int {
	n := 0
	for _, t := range tokens {
		sec, err := strconv.ParseInt(t.ExpiresOn, 10, 64)
		if err != nil || time.Unix(sec, 0).After(now) {
			n++
		}
	}
	return n
}
