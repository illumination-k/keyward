package clean

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/illumination-k/keyward/internal/check"
)

func TestPlan(t *testing.T) {
	findings := []check.Finding{
		{ID: "a.stale", Action: check.Delete("/x/stale.json", false)},
		{ID: "a.live", Action: check.Delete("/x/live.json", true)},
		{ID: "a.sso1", Action: check.Command("aws", "sso", "logout")},
		{ID: "a.sso2", Action: check.Command("aws", "sso", "logout")},
		{ID: "ssh.manual"},
	}

	got := describe(Plan(findings, false))
	if want := []string{"delete /x/stale.json"}; !slices.Equal(got, want) {
		t.Errorf("without logout: %q, want %q", got, want)
	}

	steps := Plan(findings, true)
	got = describe(steps)
	want := []string{"run aws sso logout", "delete /x/stale.json", "delete /x/live.json"}
	if !slices.Equal(got, want) {
		t.Errorf("with logout: %q, want %q", got, want)
	}
	if n := len(steps[0].Findings); n != 2 {
		t.Errorf("aws sso logout resolves %d findings, want 2", n)
	}
}

func describe(steps []Step) []string {
	out := make([]string, 0, len(steps))
	for _, s := range steps {
		out = append(out, Describe(s))
	}
	return out
}

func TestExecuteDelete(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "cache.json")
	target := filepath.Join(dir, "precious")
	link := filepath.Join(dir, "link.json")
	for _, p := range []string{file, target} {
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	noRun := func(context.Context, []string) error { t.Fatal("runner called"); return nil }

	if err := Execute(t.Context(), Step{Action: *check.Delete(file, false)}, noRun); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Errorf("file still there: %v", err)
	}
	if err := Execute(t.Context(), Step{Action: *check.Delete(file, false)}, noRun); err != nil {
		t.Errorf("deleting a missing file should succeed: %v", err)
	}

	if err := Execute(t.Context(), Step{Action: *check.Delete(link, false)}, noRun); err == nil {
		t.Error("deleting a symlink should be refused")
	}
	if _, err := os.Stat(target); err != nil {
		t.Errorf("symlink target was touched: %v", err)
	}
	if err := Execute(t.Context(), Step{Action: *check.Delete(dir, false)}, noRun); err == nil {
		t.Error("deleting a directory should be refused")
	}
}

func TestExecuteCommand(t *testing.T) {
	var ran []string
	run := func(_ context.Context, argv []string) error { ran = argv; return nil }
	if err := Execute(t.Context(), Step{Action: *check.Command("gcloud", "auth", "revoke", "me@example.com", "--quiet")}, run); err != nil {
		t.Fatal(err)
	}
	if want := []string{"gcloud", "auth", "revoke", "me@example.com", "--quiet"}; !slices.Equal(ran, want) {
		t.Errorf("ran %q, want %q", ran, want)
	}
}
