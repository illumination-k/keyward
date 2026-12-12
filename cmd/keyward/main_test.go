package main

import (
	"bytes"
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
	for _, k := range []string{"AWS_SHARED_CREDENTIALS_FILE", "AZURE_CONFIG_DIR", "CLOUDSDK_CONFIG", "GOOGLE_APPLICATION_CREDENTIALS", "KUBECONFIG", "GH_CONFIG_DIR", "XDG_CONFIG_HOME"} {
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

func TestScanNeverPrintsValues(t *testing.T) {
	fakeHome(t)
	for _, args := range [][]string{{"scan"}, {"scan", "--json"}, {"scan", "--min-severity", "info"}} {
		var out, errOut bytes.Buffer
		code := run(args, &out, &errOut)
		if code != exitFindings {
			t.Errorf("%v: exit %d, want %d; stderr: %s", args, code, exitFindings, errOut.String())
		}
		if strings.Contains(out.String()+errOut.String(), canary) {
			t.Errorf("%v: output contains a credential value:\n%s", args, out.String())
		}
	}
}

func TestScanJSON(t *testing.T) {
	fakeHome(t)
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", "--json", "--tools", "gh,aws", "--fail-on", "none"}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d; stderr: %s", code, errOut.String())
	}
	var got []struct {
		Tool     string `json:"tool"`
		ID       string `json:"id"`
		Severity string `json:"severity"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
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
	for _, k := range []string{"AWS_SHARED_CREDENTIALS_FILE", "AZURE_CONFIG_DIR", "CLOUDSDK_CONFIG", "GOOGLE_APPLICATION_CREDENTIALS", "KUBECONFIG", "GH_CONFIG_DIR", "XDG_CONFIG_HOME"} {
		t.Setenv(k, "")
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"scan"}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d; stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "No findings.") {
		t.Errorf("output: %s", out.String())
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"nope"}, {"scan", "--tools", "svn"}, {"scan", "--fail-on", "urgent"}} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != exitError {
			t.Errorf("%v: exit %d, want %d", args, code, exitError)
		}
	}
}
