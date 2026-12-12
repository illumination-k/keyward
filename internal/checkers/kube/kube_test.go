package kube

import (
	"slices"
	"strings"
	"testing"

	"github.com/illumination-k/keyward/internal/checktest"
)

const config = `
apiVersion: v1
kind: Config
clusters:
- name: local
  cluster: {server: "https://127.0.0.1:6443"}
- name: desktop
  cluster: {server: "https://kubernetes.docker.internal:6443"}
- name: prod
  cluster: {server: "https://k8s.example.com"}
contexts:
- name: local
  context: {cluster: local, user: local-admin}
- name: desktop
  context: {cluster: desktop, user: desktop}
- name: shared-local
  context: {cluster: local, user: shared}
- name: shared-prod
  context: {cluster: prod, user: shared}
- name: prod-oidc
  context: {cluster: prod, user: oidc}
- name: prod-exec
  context: {cluster: prod, user: exec}
users:
- name: local-admin
  user: {client-certificate-data: AAAA, client-key-data: AAAA}
- name: desktop
  user: {token: t}
- name: shared
  user: {token: t}
- name: oidc
  user:
    auth-provider:
      name: oidc
      config: {id-token: x, refresh-token: r}
- name: exec
  user:
    exec: {command: kubelogin, apiVersion: client.authentication.k8s.io/v1}
`

func TestCheck(t *testing.T) {
	env := checktest.Env(t, "linux", nil)
	checktest.Write(t, env, ".kube/config", config)
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{
		"kube.static-credential-local .kube/config", // local-admin
		"kube.static-credential-local .kube/config", // desktop
		"kube.static-credential .kube/config",       // shared: also used for prod
		"kube.oidc-refresh-token .kube/config",
	})
}

func TestKubeconfigList(t *testing.T) {
	env := checktest.Env(t, "linux", map[string]string{"KUBECONFIG": "$HOME/a::$HOME/missing"})
	checktest.WriteMode(t, env, "a", "users:\n- name: u\n  user: {password: p}\n", 0o644)
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{
		"kube.static-credential a",
		"file.permissive-mode a",
	})
}

func TestInsecureSkipTLSVerify(t *testing.T) {
	env := checktest.Env(t, "linux", nil)
	checktest.Write(t, env, ".kube/config", `
clusters:
- name: dev
  cluster: {server: "https://dev.example.com", insecure-skip-tls-verify: true}
- name: kind
  cluster: {server: "https://127.0.0.1:6443", insecure-skip-tls-verify: true}
- name: prod
  cluster: {server: "https://prod.example.com", certificate-authority-data: AAAA}
`)
	findings, err := New().Check(env)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range findings {
		name, _, _ := strings.Cut(f.Detail, ":")
		got = append(got, f.Severity.String()+" "+name)
	}
	slices.Sort(got)
	checktest.Equal(t, got, []string{`medium cluster "dev"`, `info cluster "kind"`})
}
