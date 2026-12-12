package ssh

import (
	"encoding/binary"
	"encoding/pem"
	"slices"
	"testing"

	"github.com/illumination-k/keyward/internal/checktest"
)

func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b))) //nolint:gosec // test fixtures are tiny
	return append(out, b...)
}

// opensshKey builds an openssh-key-v1 PEM whose header carries cipher and
// keyType; the private section is filler, which classify never reads.
func opensshKey(cipher, keyType string) string {
	b := []byte(opensshMagic)
	b = append(b, sshString([]byte(cipher))...)
	b = append(b, sshString([]byte("none"))...)
	b = append(b, sshString(nil)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, sshString(sshString([]byte(keyType)))...)
	b = append(b, sshString([]byte("private section"))...)
	return string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b}))
}

func TestCheck(t *testing.T) {
	env := checktest.Env(t, "linux", nil)
	checktest.Write(t, env, ".ssh/id_ed25519", opensshKey("none", "ssh-ed25519"))
	checktest.Write(t, env, ".ssh/work", opensshKey("aes256-ctr", "ssh-ed25519"))
	checktest.Write(t, env, ".ssh/included", opensshKey("aes256-ctr", "ssh-rsa"))
	checktest.Write(t, env, ".ssh/old", opensshKey("aes256-ctr", "ssh-rsa"))
	checktest.Write(t, env, ".ssh/yubikey", opensshKey("none", "sk-ssh-ed25519@openssh.com"))
	checktest.WriteMode(t, env, ".ssh/legacy.pem", "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n", 0o644)
	checktest.Write(t, env, ".ssh/id_ed25519.pub", "ssh-ed25519 AAAA")
	checktest.Write(t, env, ".ssh/known_hosts", "example.com ssh-ed25519 AAAA")
	checktest.Write(t, env, ".ssh/config", "Host work\n  IdentityFile ~/.ssh/work\nHost yk\n  IdentityFile=yubikey\nHost legacy\n  IdentityFile \"%d/.ssh/legacy.pem\"\nInclude conf.d/*\n")
	checktest.Write(t, env, ".ssh/conf.d/extra", "Host x\n  IdentityFile ~/.ssh/included\n")

	checktest.Equal(t, checktest.IDs(t, New(), env), []string{
		"ssh.unencrypted-key .ssh/id_ed25519",
		"ssh.unencrypted-key .ssh/legacy.pem",
		"file.permissive-mode .ssh/legacy.pem",
		"ssh.unreferenced-key .ssh/old",
	})
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name      string
		data      string
		isKey     bool
		encrypted bool
	}{
		{"pkcs8", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", true, false},
		{"pkcs8 encrypted", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n", true, true},
		{"pem encrypted", "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n", true, true},
		{"putty plain", "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n", true, false},
		{"putty encrypted", "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\n", true, true},
		{"public key", "ssh-ed25519 AAAA user@host\n", false, false},
		{"certificate", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k, isKey := classify([]byte(tc.data))
			if isKey != tc.isKey || k.encrypted != tc.encrypted {
				t.Errorf("classify = (%+v, %v), want isKey=%v encrypted=%v", k, isKey, tc.isKey, tc.encrypted)
			}
		})
	}
}

func TestConfigChecks(t *testing.T) {
	env := checktest.Env(t, "linux", nil)
	checktest.Write(t, env, ".ssh/config", `ForwardAgent yes
Host bastion
  ForwardAgent yes
  StrictHostKeyChecking accept-new
Host lab-*
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
Match host ci exec "true"
  ForwardAgent yes
Host *
  StrictHostKeyChecking=off
  ForwardAgent no
Include extra
`)
	checktest.Write(t, env, ".ssh/extra", "Host *\n  UserKnownHostsFile /dev/null\n")

	findings, err := New().Check(env)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range findings {
		got = append(got, f.ID+" "+f.Severity.String()+" "+f.Path[len(env.Home)+1:])
	}
	slices.Sort(got)
	checktest.Equal(t, got, []string{
		"ssh.forward-agent medium .ssh/config:1",
		"ssh.forward-agent low .ssh/config:3",
		"ssh.host-key-checking-disabled low .ssh/config:6",
		"ssh.known-hosts-discarded low .ssh/config:7",
		"ssh.forward-agent low .ssh/config:9",
		"ssh.host-key-checking-disabled medium .ssh/config:11",
		// An Include inside "Host *" keeps that scope.
		"ssh.known-hosts-discarded medium .ssh/extra:2",
	})
}
