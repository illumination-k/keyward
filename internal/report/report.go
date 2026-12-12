// Package report renders findings for people (a table) and for programs (JSON).
package report

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/illumination-k/keyward/internal/check"
)

// Sort orders findings most severe first, then by tool and path.
func Sort(findings []check.Finding) {
	slices.SortStableFunc(findings, func(a, b check.Finding) int {
		return cmp.Or(
			cmp.Compare(b.Severity, a.Severity),
			cmp.Compare(a.Tool, b.Tool),
			cmp.Compare(a.Path, b.Path),
			cmp.Compare(a.ID, b.ID),
		)
	})
}

// JSON writes findings as a JSON array (an empty one when there are none).
func JSON(w io.Writer, findings []check.Finding) error {
	if err := json.MarshalWrite(w, findings, jsontext.WithIndent("  ")); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

// Text writes findings as an aligned table followed by remediation hints.
func Text(w io.Writer, findings []check.Finding, home string, now time.Time) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, "No findings.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tTOOL\tID\tPATH\tEXPIRES")
	for _, f := range findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", strings.ToUpper(f.Severity.String()), f.Tool, f.ID, tilde(f.Path, home), expires(f.Expires, now))
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	fmt.Fprintln(w)
	for i, f := range findings {
		fmt.Fprintf(w, "%d. [%s] %s\n   %s\n", i+1, f.ID, tilde(f.Path, home), f.Detail)
		if f.Remediation != "" {
			fmt.Fprintf(w, "   fix: %s\n", tilde(f.Remediation, home))
		}
	}

	counts := map[check.Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	_, err := fmt.Fprintf(w, "\n%d finding(s): %d high, %d medium, %d low, %d info\n",
		len(findings), counts[check.High], counts[check.Medium], counts[check.Low], counts[check.Info])
	return err
}

func tilde(s, home string) string {
	if home == "" {
		return s
	}
	return strings.ReplaceAll(s, home+string(filepath.Separator), "~"+string(filepath.Separator))
}

func expires(t *time.Time, now time.Time) string {
	if t == nil {
		return "-"
	}
	d := t.Sub(now)
	switch {
	case d <= 0:
		return "expired " + t.Local().Format("2006-01-02")
	case d < 48*time.Hour:
		return fmt.Sprintf("in %dh", int(d.Hours()))
	default:
		return fmt.Sprintf("in %dd", int(d.Hours()/24))
	}
}
