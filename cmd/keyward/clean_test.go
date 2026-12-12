package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// cleanHome seeds a home with one expired AWS SSO cache file and one live
// gcloud ADC refresh token, and returns the expired file's path.
func cleanHome(t *testing.T) (home, stale string) {
	t.Helper()
	fakeHome(t)
	home = os.Getenv("HOME")
	stale = filepath.Join(home, ".aws", "sso", "cache", "old.json")
	if err := os.MkdirAll(filepath.Dir(stale), 0o700); err != nil { //nolint:gosec // a path under the test's own temp home
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte( //nolint:gosec // a path under the test's own temp home
		`{"clientSecret":"`+canary+`","expiresAt":"2020-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, stale
}

func azCache(home string) string {
	return filepath.Join(home, ".azure", "msal_token_cache.json")
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestCleanDryRunChangesNothing(t *testing.T) {
	_, stale := cleanHome(t)
	code, out, errOut, ran := runApp(t, "", false, "clean", "--logout")
	if code != exitOK {
		t.Fatalf("exit %d; stderr: %s", code, errOut)
	}
	for _, want := range []string{"run gcloud auth application-default revoke --quiet", "delete ~/.aws/sso/cache/old.json", "delete ~/.azure/msal_token_cache.json", "Dry run"} {
		if !strings.Contains(out, want) {
			t.Errorf("plan lacks %q:\n%s", want, out)
		}
	}
	if !exists(stale) || len(ran) > 0 {
		t.Errorf("dry run acted: file exists=%v, ran=%q", exists(stale), ran)
	}
	if strings.Contains(out+errOut, canary) {
		t.Errorf("output contains a credential value:\n%s", out)
	}
}

func TestCleanDefaultsToExpiredOnly(t *testing.T) {
	home, stale := cleanHome(t)
	code, out, errOut, ran := runApp(t, "", false, "clean", "--apply", "--yes")
	if code != exitOK {
		t.Fatalf("exit %d; stderr: %s\n%s", code, errOut, out)
	}
	if exists(stale) {
		t.Error("expired cache was not deleted")
	}
	if len(ran) > 0 || !exists(azCache(home)) {
		t.Errorf("live credentials touched without --logout: ran=%q", ran)
	}
	if !strings.Contains(out, "add --logout") {
		t.Errorf("output does not point at --logout:\n%s", out)
	}
}

func TestCleanApplyNeedsTerminalOrYes(t *testing.T) {
	_, stale := cleanHome(t)
	if code, _, _, _ := runApp(t, "y\n", false, "clean", "--apply"); code != exitError {
		t.Errorf("exit %d, want %d", code, exitError)
	}
	if !exists(stale) {
		t.Error("acted without confirmation")
	}
}

func TestCleanConfirmsEachStep(t *testing.T) {
	home, stale := cleanHome(t)
	// Commands first, then deletions most severe first: 1 gcloud revoke
	// (yes), 2 delete the az cache (yes), 3 delete the expired AWS cache (no).
	code, out, errOut, ran := runApp(t, "y\ny\nn\n", true, "clean", "--logout", "--apply")
	if code != exitOK {
		t.Fatalf("exit %d; stderr: %s\n%s", code, errOut, out)
	}
	if want := [][]string{{"gcloud", "auth", "application-default", "revoke", "--quiet"}}; !slices.EqualFunc(ran, want, slices.Equal) {
		t.Errorf("ran %q, want %q", ran, want)
	}
	if !exists(stale) {
		t.Error("step answered no was carried out")
	}
	if exists(azCache(home)) {
		t.Error("step answered yes was not carried out")
	}
	if !strings.Contains(out, "2 done, 1 skipped, 0 failed") {
		t.Errorf("summary:\n%s", out)
	}
}

func TestCleanStopsWhenStdinEnds(t *testing.T) {
	_, stale := cleanHome(t)
	code, _, _, ran := runApp(t, "", true, "clean", "--logout", "--apply")
	if code != exitError || len(ran) > 0 || !exists(stale) {
		t.Errorf("exit %d, ran %q, stale exists %v", code, ran, exists(stale))
	}
}
