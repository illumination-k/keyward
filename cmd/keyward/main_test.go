package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const canary = "CANARY-do-not-print-7f3a"

// fakeHome points every tool at a temporary home seeded with credentials
// whose values are all the canary.
func fakeHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, k := range []string{"AWS_SHARED_CREDENTIALS_FILE", "AZURE_CONFIG_DIR", "CLOUDSDK_CONFIG", "GOOGLE_APPLICATION_CREDENTIALS", "KUBECONFIG", "GH_CONFIG_DIR", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "AWS_CONFIG_FILE"} {
		t.Setenv(k, "")
	}
	files := map[string]string{
		".aws/credentials":                                    "[default]\naws_access_key_id = " + canary + "\naws_secret_access_key = " + canary + "\n",
		".azure/msal_token_cache.json":                        `{"RefreshToken":{"k":{"secret":"` + canary + `"}}}`,
		".config/gcloud/application_default_credentials.json": `{"type":"authorized_user","refresh_token":"` + canary + `"}`,
		".kube/config":                                        "users:\n- name: u\n  user: {token: " + canary + "}\n",
		".config/gh/hosts.yml":                                "github.com:\n  oauth_token: " + canary + "\n",
	}
	for rel, content := range files {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// runApp runs keyward with the given stdin and records commands instead of
// running them.
func runApp(t *testing.T, stdin string, interactive bool, args ...string) (code int, out, errOut string, ran [][]string) {
	t.Helper()
	var o, e bytes.Buffer
	a := &app{
		stdin:       strings.NewReader(stdin),
		stdout:      &o,
		stderr:      &e,
		interactive: interactive,
		runCommand: func(_ context.Context, argv []string) error {
			ran = append(ran, argv)
			return nil
		},
	}
	code = a.run(t.Context(), args)
	return code, o.String(), e.String(), ran
}

func TestScanNeverPrintsValues(t *testing.T) {
	fakeHome(t)
	for _, args := range [][]string{{"scan"}, {"scan", "--json"}, {"scan", "--min-severity", "info"}} {
		code, out, errOut, _ := runApp(t, "", false, args...)
		if code != exitFindings {
			t.Errorf("%v: exit %d, want %d; stderr: %s", args, code, exitFindings, errOut)
		}
		if strings.Contains(out+errOut, canary) {
			t.Errorf("%v: output contains a credential value:\n%s", args, out)
		}
	}
}

func TestScanJSON(t *testing.T) {
	fakeHome(t)
	code, out, errOut, _ := runApp(t, "", false, "scan", "--json", "--tools", "gh,aws", "--fail-on", "none")
	if code != exitOK {
		t.Fatalf("exit %d; stderr: %s", code, errOut)
	}
	var got []struct {
		Tool     string `json:"tool"`
		ID       string `json:"id"`
		Severity string `json:"severity"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(got) != 2 || got[0].Severity != "high" {
		t.Errorf("got %+v, want two high findings for aws and gh", got)
	}
	for _, f := range got {
		if f.Tool != "aws" && f.Tool != "gh" {
			t.Errorf("--tools gh,aws reported %s", f.Tool)
		}
	}
}

func TestEmptyHome(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, k := range []string{"AWS_SHARED_CREDENTIALS_FILE", "AZURE_CONFIG_DIR", "CLOUDSDK_CONFIG", "GOOGLE_APPLICATION_CREDENTIALS", "KUBECONFIG", "GH_CONFIG_DIR", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "AWS_CONFIG_FILE"} {
		t.Setenv(k, "")
	}
	code, out, errOut, _ := runApp(t, "", false, "scan")
	if code != exitOK {
		t.Fatalf("exit %d; stderr: %s", code, errOut)
	}
	if !strings.Contains(out, "No findings.") {
		t.Errorf("output: %s", out)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"nope"}, {"scan", "--tools", "svn"}, {"scan", "--fail-on", "urgent"}, {"clean", "--tools", "svn"}} {
		if code, _, _, _ := runApp(t, "", false, args...); code != exitError {
			t.Errorf("%v: exit %d, want %d", args, code, exitError)
		}
	}
}
