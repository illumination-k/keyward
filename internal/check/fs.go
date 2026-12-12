package check

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"
)

// maxFileSize bounds what a checker reads: credential files are small, and a
// multi-megabyte file under ~/.aws is not one of them.
const maxFileSize = 4 << 20

// ReadFile reads a credential file. A missing file is not an error: it
// returns ok=false, as the tool is simply not in use.
func ReadFile(path string) (data []byte, ok bool, err error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, false, nil
	}
	if info.Size() > maxFileSize {
		return nil, false, fmt.Errorf("%s: larger than %d bytes, skipped", path, maxFileSize)
	}
	data, err = os.ReadFile(path) //nolint:gosec // reading credential files at known locations is the point
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// ReadJSON decodes a JSON credential file into v; see ReadFile for ok.
func ReadJSON(path string, v any) (ok bool, err error) {
	data, ok, err := ReadFile(path)
	if !ok || err != nil {
		return ok, err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return true, nil
}

// PermissionFinding reports a credential file that users other than the
// owner can read or write. It returns nil when the mode is private or the
// file does not exist.
func PermissionFinding(tool, path string) *Finding {
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}
	if info.Mode().Perm()&0o077 == 0 {
		return nil
	}
	return &Finding{
		Tool:        tool,
		ID:          "file.permissive-mode",
		Severity:    Medium,
		Path:        path,
		Detail:      fmt.Sprintf("credential file mode is %04o; other users on this machine can read it", info.Mode().Perm()),
		Remediation: "chmod 600 " + path,
	}
}

// ParseTime parses the timestamp formats CLIs write into their caches.
func ParseTime(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05Z0700", "2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05UTC"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
