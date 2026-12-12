// Package ssh checks the private keys under ~/.ssh.
package ssh

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/illumination-k/keyward/internal/check"
)

const tool = "ssh"

// defaultIdentities are the keys ssh tries without an IdentityFile line.
var defaultIdentities = []string{"id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk", "id_xmss", "id_dsa"}

// Checker inspects ~/.ssh.
type Checker struct{}

// New returns the ssh checker.
func New() Checker { return Checker{} }

// Name implements check.Checker.
func (Checker) Name() string { return tool }

// Check implements check.Checker.
func (Checker) Check(env check.Env) ([]check.Finding, error) {
	dir := env.Path(".ssh")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	referenced := referencedKeys(env, dir)
	var findings []check.Finding
	for _, e := range entries {
		if !e.Type().IsRegular() || skipName(e.Name()) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		data, ok, err := check.ReadFile(path)
		if err != nil || !ok {
			continue
		}
		key, isKey := classify(data)
		if !isKey {
			continue
		}
		switch {
		case key.hardware:
			// The file is a handle; the secret stays on the security key.
		case !key.encrypted:
			findings = append(findings, check.Finding{
				Tool:        tool,
				ID:          "ssh.unencrypted-key",
				Severity:    check.High,
				Path:        path,
				Detail:      fmt.Sprintf("%s private key without a passphrase; anyone who copies the file can use it", key.kind),
				Remediation: "ssh-keygen -p -f " + path + "  (or delete it if unused)",
			})
		}
		if !referenced[path] {
			findings = append(findings, check.Finding{
				Tool:        tool,
				ID:          "ssh.unreferenced-key",
				Severity:    check.Low,
				Path:        path,
				Detail:      "no IdentityFile in ssh_config and not a default identity name; possibly unused",
				Remediation: "delete it if nothing uses it",
			})
		}
		if f := check.PermissionFinding(tool, path); f != nil {
			findings = append(findings, *f)
		}
	}
	return findings, nil
}

func skipName(name string) bool {
	if strings.HasSuffix(name, ".pub") || strings.HasPrefix(name, ".") {
		return true
	}
	for _, p := range []string{"known_hosts", "authorized_keys", "config", "environment", "rc"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

type keyInfo struct {
	kind      string
	encrypted bool
	hardware  bool
}

// classify recognizes OpenSSH, PEM and PuTTY private keys and whether they
// are protected by a passphrase, without decrypting or parsing key material.
func classify(data []byte) (keyInfo, bool) {
	if bytes.HasPrefix(data, []byte("PuTTY-User-Key-File-")) {
		enc := !bytes.Contains(data, []byte("\nEncryption: none"))
		return keyInfo{kind: "PuTTY", encrypted: enc}, true
	}
	block, _ := pem.Decode(data)
	if block == nil || !strings.HasSuffix(block.Type, "PRIVATE KEY") {
		return keyInfo{}, false
	}
	switch block.Type {
	case "OPENSSH PRIVATE KEY":
		cipher, keyType, err := parseOpenSSH(block.Bytes)
		if err != nil {
			return keyInfo{kind: "OpenSSH", encrypted: true}, true // unreadable: do not cry wolf
		}
		return keyInfo{
			kind:      keyType,
			encrypted: cipher != "none",
			hardware:  strings.HasPrefix(keyType, "sk-"),
		}, true
	case "ENCRYPTED PRIVATE KEY":
		return keyInfo{kind: "PKCS#8", encrypted: true}, true
	case "PRIVATE KEY":
		return keyInfo{kind: "PKCS#8", encrypted: false}, true
	default:
		enc := strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED")
		return keyInfo{kind: strings.TrimSuffix(block.Type, " PRIVATE KEY"), encrypted: enc}, true
	}
}

const opensshMagic = "openssh-key-v1\x00"

// parseOpenSSH reads the cipher name and the public key type from the
// unencrypted header of an openssh-key-v1 blob.
func parseOpenSSH(b []byte) (cipher, keyType string, err error) {
	if !bytes.HasPrefix(b, []byte(opensshMagic)) {
		return "", "", errors.New("not an openssh-key-v1 blob")
	}
	r := reader{b: b[len(opensshMagic):]}
	cipher = string(r.str()) // ciphername
	r.str()                  // kdfname
	r.str()                  // kdfoptions
	if r.u32() < 1 {         // number of keys
		r.err = errors.New("no keys")
	}
	pub := reader{b: r.str()}
	keyType = string(pub.str())
	if r.err != nil || pub.err != nil {
		return "", "", errors.Join(r.err, pub.err)
	}
	return cipher, keyType, nil
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) u32() uint32 {
	if r.err != nil || len(r.b) < 4 {
		r.err = errors.New("truncated")
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *reader) str() []byte {
	n := r.u32()
	if r.err != nil || uint64(len(r.b)) < uint64(n) {
		r.err = errors.New("truncated")
		return nil
	}
	s := r.b[:n]
	r.b = r.b[n:]
	return s
}

// referencedKeys returns the absolute paths of the keys ssh_config names,
// plus the default identities ssh tries on its own.
func referencedKeys(env check.Env, sshDir string) map[string]bool {
	refs := map[string]bool{}
	for _, name := range defaultIdentities {
		refs[filepath.Join(sshDir, name)] = true
	}
	seen := map[string]bool{}
	var walk func(path string, depth int)
	walk = func(path string, depth int) {
		if depth > 8 || seen[path] {
			return
		}
		seen[path] = true
		data, ok, err := check.ReadFile(path)
		if err != nil || !ok {
			return
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			key, args := splitDirective(sc.Text())
			switch key {
			case "identityfile":
				for _, a := range args {
					refs[expand(env, sshDir, a)] = true
				}
			case "include":
				for _, a := range args {
					matches, _ := filepath.Glob(expand(env, sshDir, a))
					sort.Strings(matches)
					for _, m := range matches {
						walk(m, depth+1)
					}
				}
			}
		}
	}
	walk(filepath.Join(sshDir, "config"), 0)
	return refs
}

func splitDirective(line string) (string, []string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", nil
	}
	key, rest, found := strings.Cut(line, "=")
	if !found || strings.ContainsAny(key, " \t") {
		fields := strings.Fields(line)
		key, rest = fields[0], strings.Join(fields[1:], " ")
	}
	var args []string
	for _, a := range strings.Fields(rest) {
		args = append(args, strings.Trim(a, `"`))
	}
	return strings.ToLower(strings.TrimSpace(key)), args
}

// expand resolves ~ and %d, and treats relative paths as relative to ~/.ssh,
// as ssh does for Include and IdentityFile alike.
func expand(env check.Env, sshDir, p string) string {
	p = strings.ReplaceAll(p, "%d", env.Home)
	switch {
	case p == "~":
		return env.Home
	case strings.HasPrefix(p, "~/"):
		return filepath.Join(env.Home, p[2:])
	case filepath.IsAbs(p):
		return filepath.Clean(p)
	default:
		return filepath.Join(sshDir, p)
	}
}
