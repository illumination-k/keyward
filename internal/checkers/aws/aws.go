// Package aws checks the AWS CLI's shared credentials file and its SSO and
// assume-role caches.
package aws

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/illumination-k/keyward/internal/check"
	"github.com/illumination-k/keyward/internal/ini"
	"github.com/illumination-k/keyward/internal/secret"
)

const tool = "aws"

// Checker inspects ~/.aws.
type Checker struct{}

// New returns the aws checker.
func New() Checker { return Checker{} }

// Name implements check.Checker.
func (Checker) Name() string { return tool }

// Check implements check.Checker.
func (Checker) Check(env check.Env) ([]check.Finding, error) {
	var findings []check.Finding
	// Keys work in the config file too, so both files are inspected.
	for _, f := range []struct{ envVar, name string }{
		{"AWS_SHARED_CREDENTIALS_FILE", "credentials"},
		{"AWS_CONFIG_FILE", "config"},
	} {
		path := env.Getenv(f.envVar)
		if path == "" {
			path = env.Path(".aws", f.name)
		}
		fs, err := sharedFile(env, path)
		if err != nil {
			return nil, err
		}
		findings = append(findings, fs...)
	}
	findings = append(findings, ssoCache(env)...)
	findings = append(findings, loginCache(env)...)
	for _, d := range []string{"cli", "boto"} {
		findings = append(findings, roleCache(env, env.Path(".aws", d, "cache"))...)
	}
	return findings, nil
}

// sharedFile inspects one of the shared INI files, credentials or config.
func sharedFile(env check.Env, path string) ([]check.Finding, error) {
	data, ok, err := check.ReadFile(path)
	if err != nil || !ok {
		return nil, err
	}
	var findings []check.Finding
	now := env.Now()
	for _, s := range ini.Parse(data, "aws_access_key_id", "aws_secret_access_key", "aws_session_token", "aws_security_token") {
		if !s.Secrets["aws_access_key_id"].Present() {
			continue
		}
		if !s.Secrets["aws_session_token"].Present() && !s.Secrets["aws_security_token"].Present() {
			findings = append(findings, check.Finding{
				Tool:        tool,
				ID:          "aws.static-access-key",
				Severity:    check.High,
				Path:        path,
				Detail:      fmt.Sprintf("profile [%s] holds a long-lived access key in plaintext", s.Name),
				Remediation: "deactivate the key in IAM and switch the profile to SSO (aws configure sso) or aws-vault",
			})
			continue
		}
		exp, known := expiry(s.Values, "x_security_token_expires", "aws_expiration", "expiration")
		switch {
		case known && !exp.After(now):
			findings = append(findings, check.Finding{
				Tool:        tool,
				ID:          "aws.expired-temporary-credentials",
				Severity:    check.Low,
				Path:        path,
				Detail:      fmt.Sprintf("profile [%s] holds temporary credentials that have expired", s.Name),
				Expires:     &exp,
				Remediation: "remove the profile's keys from the file",
			})
		default:
			f := check.Finding{
				Tool:        tool,
				ID:          "aws.temporary-credentials",
				Severity:    check.Medium,
				Path:        path,
				Detail:      fmt.Sprintf("profile [%s] holds temporary credentials in plaintext", s.Name),
				Remediation: "remove them once done, or let aws-vault keep them in the keychain",
			}
			if known {
				f.Expires = &exp
			}
			findings = append(findings, f)
		}
	}
	if len(findings) > 0 {
		if f := check.PermissionFinding(tool, path); f != nil {
			findings = append(findings, *f)
		}
	}
	return findings, nil
}

func expiry(values map[string]string, keys ...string) (time.Time, bool) {
	for _, k := range keys {
		if v := values[k]; v != "" {
			if t, ok := check.ParseTime(v); ok {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

// ssoToken is a file under ~/.aws/sso/cache: either an SSO session token or
// the OIDC client registration that refreshes it.
type ssoToken struct {
	AccessToken           secret.Value `json:"accessToken"`
	RefreshToken          secret.Value `json:"refreshToken"`
	ClientSecret          secret.Value `json:"clientSecret"`
	ExpiresAt             string       `json:"expiresAt"`
	RegistrationExpiresAt string       `json:"registrationExpiresAt"`
}

func ssoCache(env check.Env) []check.Finding {
	dir := env.Path(".aws", "sso", "cache")
	paths, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	now := env.Now()
	var findings []check.Finding
	for _, path := range paths {
		var t ssoToken
		if ok, err := check.ReadJSON(path, &t); !ok || err != nil {
			continue
		}
		switch {
		case t.RefreshToken.Present():
			// A refresh token keeps minting access tokens until the client
			// registration it belongs to expires.
			exp, known := check.ParseTime(t.RegistrationExpiresAt)
			if known && !exp.After(now) {
				findings = append(findings, stale(path, "SSO session whose client registration has expired", exp))
				continue
			}
			f := check.Finding{
				Tool:        tool,
				ID:          "aws.sso-refresh-token",
				Severity:    check.Medium,
				Path:        path,
				Detail:      "SSO refresh token in plaintext; it can mint new session credentials",
				Remediation: "aws sso logout when done",
				Action:      check.Command("aws", "sso", "logout"),
			}
			if known {
				f.Expires = &exp
			}
			findings = append(findings, f)
		case t.AccessToken.Present() || t.ClientSecret.Present():
			if exp, known := check.ParseTime(t.ExpiresAt); known && !exp.After(now) {
				findings = append(findings, stale(path, "expired SSO token or client registration", exp))
			}
		}
	}
	return findings
}

// loginToken is a file under ~/.aws/login/cache, written by `aws login`
// (CLI 2.32+). It holds 15-minute session credentials plus a refresh token
// and the DPoP private key the token is bound to, so the file alone is
// enough to keep minting credentials for the rest of the console session.
type loginToken struct {
	AccessToken struct {
		AccessKeyID secret.Value `json:"accessKeyId"`
		ExpiresAt   string       `json:"expiresAt"`
	} `json:"accessToken"`
	RefreshToken secret.Value `json:"refreshToken"`
	DPoPKey      secret.Value `json:"dpopKey"`
}

// loginSessionMax is the longest an `aws login` session lasts: the refresh
// token cannot outlive it.
const loginSessionMax = 12 * time.Hour

func loginCache(env check.Env) []check.Finding {
	dir := env.DirFromEnv("AWS_LOGIN_CACHE_DIRECTORY", ".aws", "login", "cache")
	paths, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	now := env.Now()
	var findings []check.Finding
	for _, path := range paths {
		var t loginToken
		if ok, err := check.ReadJSON(path, &t); !ok || err != nil || !t.AccessToken.AccessKeyID.Present() {
			continue
		}
		exp, known := check.ParseTime(t.AccessToken.ExpiresAt)
		if !t.RefreshToken.Present() {
			if known && !exp.After(now) {
				findings = append(findings, stale(path, "expired aws login credentials", exp))
			}
			continue
		}
		// The access token is renewed every 15 minutes while the session is
		// in use, so an access token older than the longest session means
		// the refresh token is dead too.
		if known && !exp.Add(loginSessionMax).After(now) {
			findings = append(findings, stale(path, "aws login session past its 12-hour limit", exp))
			continue
		}
		detail := "aws login refresh token in plaintext; it mints new credentials for up to 12 hours"
		if t.DPoPKey.Present() {
			detail += " (its DPoP key is in the same file)"
		}
		findings = append(findings, check.Finding{
			Tool:        tool,
			ID:          "aws.login-refresh-token",
			Severity:    check.Medium,
			Path:        path,
			Detail:      detail,
			Remediation: "aws logout --all when done; it only deletes the cache, so a copied file stays valid until the session ends",
			Action:      check.Command("aws", "logout", "--all"),
		})
	}
	return findings
}

type roleCredentials struct {
	Credentials struct {
		AccessKeyID     secret.Value `json:"AccessKeyId"`
		SecretAccessKey secret.Value `json:"SecretAccessKey"`
		SessionToken    secret.Value `json:"SessionToken"`
		Expiration      string       `json:"Expiration"`
	} `json:"Credentials"`
}

func roleCache(env check.Env, dir string) []check.Finding {
	if _, err := os.Stat(dir); err != nil {
		return nil
	}
	paths, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	now := env.Now()
	var findings []check.Finding
	for _, path := range paths {
		var c roleCredentials
		if ok, err := check.ReadJSON(path, &c); !ok || err != nil || !c.Credentials.AccessKeyID.Present() {
			continue
		}
		exp, known := check.ParseTime(c.Credentials.Expiration)
		if known && !exp.After(now) {
			findings = append(findings, stale(path, "expired assume-role credentials", exp))
			continue
		}
		f := check.Finding{
			Tool:        tool,
			ID:          "aws.cached-role-credentials",
			Severity:    check.Low,
			Path:        path,
			Detail:      "assume-role credentials cached in plaintext until they expire",
			Remediation: "delete the file when done",
			Action:      check.Delete(path, true),
		}
		if known {
			f.Expires = &exp
		}
		findings = append(findings, f)
	}
	return findings
}

func stale(path, what string, exp time.Time) check.Finding {
	return check.Finding{
		Tool:        tool,
		ID:          "aws.stale-cache",
		Severity:    check.Info,
		Path:        path,
		Detail:      what + "; no longer usable",
		Expires:     &exp,
		Remediation: "delete the file",
		Action:      check.Delete(path, false),
	}
}
