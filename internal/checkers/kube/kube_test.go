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
		"kube.exec-plugin-policy-unset .kube/kuberc",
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

const execConfig = `
users:
- name: a
  user:
    exec:
      command: kubectl
      args: [oidc-login, get-token, --oidc-issuer-url=https://dex.example.com, --token-cache-dir=~/tc]
- name: b
  user:
    exec: {command: /usr/local/bin/gke-gcloud-auth-plugin}
`

func TestExecPluginPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, kuberc string
		envKuberc    string
		want         []string
	}{
		{name: "no kuberc", want: []string{"kube.exec-plugin-policy-unset .kube/kuberc"}},
		{name: "allow all", kuberc: "apiVersion: kubectl.config.k8s.io/v1beta1\nkind: Preference\ncredentialPluginPolicy: AllowAll\n", want: []string{"kube.exec-plugin-policy-unset .kube/kuberc"}},
		{name: "allowlist", kuberc: "credentialPluginPolicy: Allowlist\ncredentialPluginAllowlist:\n- command: kubectl\n", want: []string{}},
		{name: "kuberc off", envKuberc: "off", want: []string{"kube.exec-plugin-policy-unset KUBERC=off"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vars := map[string]string{}
			if tc.envKuberc != "" {
				vars["KUBERC"] = tc.envKuberc
			}
			env := checktest.Env(t, "linux", vars)
			checktest.Write(t, env, ".kube/config", execConfig)
			if tc.kuberc != "" {
				checktest.Write(t, env, ".kube/kuberc", tc.kuberc)
			}
			checktest.Equal(t, checktest.IDs(t, New(), env), tc.want)
		})
	}
}

func TestKubeloginCache(t *testing.T) {
	env := checktest.Env(t, "linux", nil)
	checktest.Write(t, env, ".kube/config", execConfig)
	checktest.Write(t, env, ".kube/kuberc", "credentialPluginPolicy: DenyAll\n")
	checktest.Write(t, env, ".kube/cache/oidc-login/abc", `{"id_token":"x","refresh_token":"r"}`)
	checktest.Write(t, env, ".kube/cache/oidc-login/abc.lock", "")
	checktest.Write(t, env, "tc/def", `{"id_token":"x"}`)
	checktest.Write(t, env, ".kube/cache/discovery/x.json", "{}")
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{
		"kube.kubelogin-file-cache .kube/cache/oidc-login/abc",
		"kube.kubelogin-file-cache tc/def",
	})
}
