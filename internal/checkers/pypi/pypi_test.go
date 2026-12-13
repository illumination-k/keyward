package pypi

import (
	"testing"

	"github.com/illumination-k/keyward/internal/checktest"
)

func TestCheck(t *testing.T) {
	env := checktest.Env(t, "linux", nil)
	checktest.WriteMode(t, env, ".pypirc", "[distutils]\nindex-servers = pypi testpypi\n\n[pypi]\nusername = __token__\npassword = pypi-secret\n\n[testpypi]\nusername = __token__\n", 0o644)
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{
		"pypi.plaintext-token .pypirc",
		"file.permissive-mode .pypirc",
	})
}
