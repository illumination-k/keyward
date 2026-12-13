package npm

import (
	"testing"

	"github.com/illumination-k/keyward/internal/checktest"
)

func TestCheck(t *testing.T) {
	env := checktest.Env(t, "linux", nil)
	checktest.WriteMode(t, env, ".npmrc", `registry=https://registry.npmjs.org/
//registry.npmjs.org/:_authToken=npm_secret
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
; //old.example.com/:_password=x
//corp.example.com/:_auth="dTpw"
`, 0o644)
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{
		"npm.plaintext-token .npmrc:2",
		"npm.plaintext-token .npmrc:5",
		"file.permissive-mode .npmrc",
	})
}

func TestEnvReferenceIsQuiet(t *testing.T) {
	env := checktest.Env(t, "linux", map[string]string{"NPM_CONFIG_USERCONFIG": "$HOME/rc"})
	checktest.Write(t, env, "rc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n")
	checktest.Write(t, env, ".npmrc", "//registry.npmjs.org/:_authToken=x\n") // not the user config
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{})
}
