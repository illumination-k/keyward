package cargo

import (
	"testing"

	"github.com/illumination-k/keyward/internal/checktest"
)

func TestCheck(t *testing.T) {
	env := checktest.Env(t, "darwin", nil)
	checktest.Write(t, env, ".cargo/credentials.toml", "[registry]\ntoken = \"cio_secret\"\n\n[registries.corp]\ntoken = \"t\"\n")
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{"cargo.plaintext-token .cargo/credentials.toml"})
}

func TestEmptyIsQuiet(t *testing.T) {
	env := checktest.Env(t, "linux", map[string]string{"CARGO_HOME": "$HOME/ch"})
	checktest.Write(t, env, "ch/credentials.toml", "")
	checktest.Write(t, env, ".cargo/credentials.toml", "[registry]\ntoken = \"t\"\n") // not CARGO_HOME
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{})
}
