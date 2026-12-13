// Package kube checks kubeconfig files for credentials stored in them.
package kube

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/illumination-k/keyward/internal/check"
	"github.com/illumination-k/keyward/internal/secret"
)

const tool = "kubectl"

// Checker inspects $KUBECONFIG (default ~/.kube/config).
type Checker struct{}

// New returns the kubectl checker.
func New() Checker { return Checker{} }

// Name implements check.Checker.
func (Checker) Name() string { return tool }

type kubeconfig struct {
	Clusters []struct {
		Name    string `yaml:"name"`
		Cluster struct {
			Server                string `yaml:"server"`
			InsecureSkipTLSVerify bool   `yaml:"insecure-skip-tls-verify"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Contexts []struct {
		Context struct {
			Cluster string `yaml:"cluster"`
			User    string `yaml:"user"`
		} `yaml:"context"`
	} `yaml:"contexts"`
	Users []struct {
		Name string `yaml:"name"`
		User struct {
			Token         secret.Value `yaml:"token"`
			TokenFile     string       `yaml:"tokenFile"`
			ClientKeyData secret.Value `yaml:"client-key-data"`
			ClientKey     string       `yaml:"client-key"`
			Password      secret.Value `yaml:"password"`
			Exec          *struct {
				Command string   `yaml:"command"`
				Args    []string `yaml:"args"`
			} `yaml:"exec"`
			AuthProvider *struct {
				Name   string `yaml:"name"`
				Config struct {
					RefreshToken secret.Value `yaml:"refresh-token"`
				} `yaml:"config"`
			} `yaml:"auth-provider"`
		} `yaml:"user"`
	} `yaml:"users"`
}

// Check implements check.Checker.
func (Checker) Check(env check.Env) ([]check.Finding, error) {
	var paths []string
	if v := env.Getenv("KUBECONFIG"); v != "" {
		for _, p := range filepath.SplitList(v) {
			if p != "" {
				paths = append(paths, p)
			}
		}
	} else {
		paths = []string{env.Path(".kube", "config")}
	}

	var findings []check.Finding
	var plugins []string
	cacheDirs := []string{env.Path(".kube", "cache", "oidc-login")}
	for _, path := range paths {
		data, ok, err := check.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		var kc kubeconfig
		if err := yaml.Unmarshal(data, &kc); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		findings = append(findings, inspect(path, &kc)...)
		for _, u := range kc.Users {
			if e := u.User.Exec; e != nil && e.Command != "" {
				plugins = append(plugins, e.Command)
				if d := tokenCacheDir(e.Args); d != "" {
					cacheDirs = append(cacheDirs, expand(env, d))
				}
			}
		}
	}
	for _, dir := range slices.Compact(slices.Sorted(slices.Values(cacheDirs))) {
		findings = append(findings, kubeloginCache(dir)...)
	}
	if len(plugins) > 0 {
		f, err := pluginPolicy(env, plugins)
		if err != nil {
			return nil, err
		}
		if f != nil {
			findings = append(findings, *f)
		}
	}
	return findings, nil
}

// tokenCacheDir returns kubelogin's --token-cache-dir argument, if any.
func tokenCacheDir(args []string) string {
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, "--token-cache-dir="); ok {
			return v
		}
		if a == "--token-cache-dir" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func expand(env check.Env, p string) string {
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(env.Home, p[2:])
	}
	return p
}

// kubeloginCache reports the token files kubelogin (kubectl oidc-login)
// writes when it is not told to use the OS keyring. Each holds an ID token
// and the OIDC refresh token.
func kubeloginCache(dir string) []check.Finding {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var findings []check.Finding
	for _, e := range entries {
		if !e.Type().IsRegular() || strings.HasSuffix(e.Name(), ".lock") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if info, err := e.Info(); err != nil || info.Size() == 0 {
			continue
		}
		findings = append(findings, check.Finding{
			Tool:        tool,
			ID:          "kube.kubelogin-file-cache",
			Severity:    check.Medium,
			Path:        path,
			Detail:      "kubelogin token cache on disk: ID token and OIDC refresh token in plaintext",
			Remediation: "add --token-cache-storage=keyring to the exec args, then kubectl oidc-login clean",
			Action:      check.Delete(path, true),
		})
	}
	return findings
}

type kuberc struct {
	CredentialPluginPolicy string `yaml:"credentialPluginPolicy"`
}

// pluginPolicy reports when kubeconfigs run exec credential plugins but
// kubectl (1.35+) is not told which ones it may run. Without a policy, a
// kubeconfig you are handed can run any command as you.
func pluginPolicy(env check.Env, plugins []string) (*check.Finding, error) {
	path := env.Getenv("KUBERC")
	if path == "" {
		path = env.Path(".kube", "kuberc")
	}
	policy := ""
	if path == "off" {
		path = "KUBERC=off"
	} else {
		data, ok, err := check.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if ok {
			var rc kuberc
			if err := yaml.Unmarshal(data, &rc); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			policy = rc.CredentialPluginPolicy
		}
	}
	if policy == "Allowlist" || policy == "DenyAll" {
		return nil, nil
	}
	names := make([]string, 0, len(plugins))
	for _, p := range plugins {
		names = append(names, filepath.Base(p))
	}
	slices.Sort(names)
	return &check.Finding{
		Tool:        tool,
		ID:          "kube.exec-plugin-policy-unset",
		Severity:    check.Low,
		Path:        path,
		Detail:      fmt.Sprintf("kubeconfig runs exec plugins (%s) but kuberc sets no credentialPluginPolicy, so any kubeconfig may run any command", strings.Join(slices.Compact(names), ", ")),
		Remediation: "kubectl 1.35+: set credentialPluginPolicy: Allowlist and list these commands under credentialPluginAllowlist in kuberc",
	}, nil
}

func inspect(path string, kc *kubeconfig) []check.Finding {
	servers := map[string]string{}
	for _, c := range kc.Clusters {
		servers[c.Name] = c.Cluster.Server
	}
	// A user is "local only" when every context using it points at a
	// loopback API server, e.g. Docker Desktop, kind or minikube.
	localOnly := map[string]bool{}
	for _, c := range kc.Contexts {
		u := c.Context.User
		local := isLoopback(servers[c.Context.Cluster])
		if prev, seen := localOnly[u]; seen {
			localOnly[u] = prev && local
		} else {
			localOnly[u] = local
		}
	}

	var findings []check.Finding
	for _, c := range kc.Clusters {
		if !c.Cluster.InsecureSkipTLSVerify {
			continue
		}
		f := check.Finding{
			Tool:        tool,
			ID:          "kube.insecure-skip-tls-verify",
			Severity:    check.Medium,
			Path:        path,
			Detail:      fmt.Sprintf("cluster %q: TLS verification is off, so anyone on the path can impersonate the API server and capture your credentials", c.Name),
			Remediation: "set certificate-authority-data to the cluster's CA and remove insecure-skip-tls-verify",
		}
		if isLoopback(c.Cluster.Server) {
			f.Severity = check.Info
			f.Detail = fmt.Sprintf("cluster %q: TLS verification is off (loopback server)", c.Name)
			f.Remediation = ""
		}
		findings = append(findings, f)
	}
	for _, u := range kc.Users {
		var kinds []string
		if u.User.Token.Present() {
			kinds = append(kinds, "bearer token")
		}
		if u.User.TokenFile != "" {
			kinds = append(kinds, "bearer token file")
		}
		if u.User.ClientKeyData.Present() || u.User.ClientKey != "" {
			kinds = append(kinds, "client certificate key")
		}
		if u.User.Password.Present() {
			kinds = append(kinds, "password")
		}
		if len(kinds) > 0 {
			f := check.Finding{
				Tool:        tool,
				ID:          "kube.static-credential",
				Severity:    check.High,
				Path:        path,
				Detail:      fmt.Sprintf("user %q: %s stored in kubeconfig", u.Name, strings.Join(kinds, ", ")),
				Remediation: "switch the user to an exec credential plugin (OIDC, cloud CLI) with short-lived tokens",
			}
			if localOnly[u.Name] {
				f.ID = "kube.static-credential-local"
				f.Severity = check.Info
				f.Detail += " (only used for a local cluster)"
				f.Remediation = ""
			}
			findings = append(findings, f)
		}
		if ap := u.User.AuthProvider; ap != nil && ap.Config.RefreshToken.Present() {
			findings = append(findings, check.Finding{
				Tool:        tool,
				ID:          "kube.oidc-refresh-token",
				Severity:    check.High,
				Path:        path,
				Detail:      fmt.Sprintf("user %q: %s auth-provider caches an OIDC refresh token in kubeconfig", u.Name, ap.Name),
				Remediation: "move to the kubelogin exec plugin, which keeps tokens out of kubeconfig",
			})
		}
	}
	if len(findings) > 0 {
		if f := check.PermissionFinding(tool, path); f != nil {
			findings = append(findings, *f)
		}
	}
	return findings
}

func isLoopback(server string) bool {
	u, err := url.Parse(server)
	if err != nil || u.Hostname() == "" {
		return false
	}
	switch h := u.Hostname(); h {
	case "localhost", "kubernetes.docker.internal":
		return true
	default:
		ip := net.ParseIP(h)
		return ip != nil && ip.IsLoopback()
	}
}
