// Package git checks whether git keeps HTTPS credentials in plaintext:
// the "store" credential helper and the files it writes.
package git

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/illumination-k/keyward/internal/check"
)

const tool = "git"

// Checker inspects the global git config and the credential store files.
type Checker struct{}

// New returns the git checker.
func New() Checker { return Checker{} }

// Name implements check.Checker.
func (Checker) Name() string { return tool }

// Check implements check.Checker.
func (Checker) Check(env check.Env) ([]check.Finding, error) {
	xdg := env.Getenv("XDG_CONFIG_HOME")
	if xdg == "" {
		xdg = env.Path(".config")
	}
	configs := []string{env.Path(".gitconfig"), filepath.Join(xdg, "git", "config")}
	if g := env.Getenv("GIT_CONFIG_GLOBAL"); g != "" {
		configs = []string{g}
	}
	// The files the store helper reads and writes by default.
	stores := map[string]bool{
		env.Path(".git-credentials"):             true,
		filepath.Join(xdg, "git", "credentials"): true,
	}
	var findings []check.Finding
	for _, path := range configs {
		data, ok, err := check.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		for _, h := range storeHelpers(data) {
			findings = append(findings, check.Finding{
				Tool:        tool,
				ID:          "git.credential-helper-store",
				Severity:    check.Medium,
				Path:        fmt.Sprintf("%s:%d", path, h.line),
				Detail:      "credential.helper store writes every HTTPS password and token to disk in plaintext",
				Remediation: helperFix(env.GOOS),
			})
			if h.file != "" {
				stores[expand(env, h.file)] = true
			}
		}
	}
	for path := range stores {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			continue
		}
		findings = append(findings, check.Finding{
			Tool:        tool,
			ID:          "git.plaintext-credentials",
			Severity:    check.High,
			Path:        path,
			Detail:      "git credential store: HTTPS usernames and tokens in plaintext",
			Remediation: "revoke the tokens it holds, then delete the file and switch to a keychain-backed helper",
			Action:      check.Delete(path, true),
		})
		if f := check.PermissionFinding(tool, path); f != nil {
			findings = append(findings, *f)
		}
	}
	return findings, nil
}

func helperFix(goos string) string {
	switch goos {
	case "darwin":
		return "git config --global credential.helper osxkeychain (or gh auth setup-git)"
	case "windows":
		return "git config --global credential.helper manager"
	default:
		return "use git-credential-libsecret or gh auth setup-git instead of store"
	}
}

type helper struct {
	line int
	file string // --file argument, if any
}

// storeHelpers returns the credential.helper lines that select "store", in
// [credential] and [credential "<url>"] sections alike.
func storeHelpers(data []byte) []helper {
	var out []helper
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			end := strings.IndexByte(line, ']')
			if end < 0 {
				continue
			}
			name, _, _ := strings.Cut(strings.TrimSpace(line[1:end]), " ")
			section = strings.ToLower(name)
			line = strings.TrimSpace(line[end+1:]) // git allows "[credential] helper = store"
			if line == "" {
				continue
			}
		}
		if section != "credential" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "helper") {
			continue
		}
		fields := strings.Fields(strings.Trim(strings.TrimSpace(value), `"`))
		if len(fields) == 0 || fields[0] != "store" {
			continue
		}
		h := helper{line: n}
		for i, f := range fields[1:] {
			if v, ok := strings.CutPrefix(f, "--file="); ok {
				h.file = v
			} else if f == "--file" && i+2 < len(fields) {
				h.file = fields[i+2]
			}
		}
		out = append(out, h)
	}
	return out
}

func expand(env check.Env, p string) string {
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(env.Home, p[2:])
	}
	return p
}
