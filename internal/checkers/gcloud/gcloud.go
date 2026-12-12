// Package gcloud checks Application Default Credentials and the per-account
// credentials the Google Cloud CLI keeps in its config directory.
package gcloud

import (
	"path/filepath"

	"github.com/illumination-k/keyward/internal/check"
	"github.com/illumination-k/keyward/internal/secret"
)

const tool = "gcloud"

// Checker inspects $CLOUDSDK_CONFIG (default ~/.config/gcloud) and
// $GOOGLE_APPLICATION_CREDENTIALS.
type Checker struct{}

// New returns the gcloud checker.
func New() Checker { return Checker{} }

// Name implements check.Checker.
func (Checker) Name() string { return tool }

// Check implements check.Checker.
func (Checker) Check(env check.Env) ([]check.Finding, error) {
	dir := env.DirFromEnv("CLOUDSDK_CONFIG", ".config", "gcloud")
	paths := []string{filepath.Join(dir, "application_default_credentials.json")}
	if p := env.Getenv("GOOGLE_APPLICATION_CREDENTIALS"); p != "" && p != paths[0] {
		paths = append(paths, p)
	}
	legacy, _ := filepath.Glob(filepath.Join(dir, "legacy_credentials", "*", "adc.json"))
	paths = append(paths, legacy...)

	var findings []check.Finding
	for _, path := range paths {
		f, err := inspect(path)
		if err != nil {
			return nil, err
		}
		findings = append(findings, f...)
	}
	return findings, nil
}

// credentialFile is the shape shared by ADC and service account key files.
type credentialFile struct {
	Type         string       `json:"type"`
	RefreshToken secret.Value `json:"refresh_token"`
	PrivateKey   secret.Value `json:"private_key"`
}

func inspect(path string) ([]check.Finding, error) {
	var c credentialFile
	ok, err := check.ReadJSON(path, &c)
	if err != nil || !ok {
		return nil, err
	}
	var findings []check.Finding
	switch {
	case c.Type == "service_account" && c.PrivateKey.Present():
		findings = append(findings, check.Finding{
			Tool:        tool,
			ID:          "gcloud.service-account-key",
			Severity:    check.High,
			Path:        path,
			Detail:      "service account private key (does not expire unless deleted in IAM)",
			Remediation: "delete the key in IAM and use service account impersonation instead",
		})
	case c.RefreshToken.Present():
		f := check.Finding{
			Tool:        tool,
			ID:          "gcloud.plaintext-refresh-token",
			Severity:    check.High,
			Path:        path,
			Detail:      "user refresh token in plaintext; valid until revoked",
			Remediation: "gcloud auth application-default revoke (or gcloud auth revoke for an account) when done",
		}
		switch {
		case filepath.Base(filepath.Dir(filepath.Dir(path))) == "legacy_credentials":
			account := filepath.Base(filepath.Dir(path))
			f.Remediation = "gcloud auth revoke " + account
			f.Action = check.Command("gcloud", "auth", "revoke", account, "--quiet")
		case filepath.Base(path) == "application_default_credentials.json":
			f.Action = check.Command("gcloud", "auth", "application-default", "revoke", "--quiet")
		}
		findings = append(findings, f)
	}
	if len(findings) > 0 {
		if f := check.PermissionFinding(tool, path); f != nil {
			findings = append(findings, *f)
		}
	}
	return findings, nil
}
