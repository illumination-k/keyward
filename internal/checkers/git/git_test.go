package git

import (
	"testing"

	"github.com/illumination-k/keyward/internal/checktest"
)

func TestCheck(t *testing.T) {
	env := checktest.Env(t, "darwin", nil)
	checktest.Write(t, env, ".gitconfig", `[user]
	name = me
[credential]
	helper = osxkeychain
[credential "https://git.example.com"]
	helper = store --file ~/.config/corp-creds
[credential "https://other.example.com"]
	helper = "store"
`)
	checktest.Write(t, env, ".config/corp-creds", "https://me:t@git.example.com\n")
	checktest.WriteMode(t, env, ".git-credentials", "https://me:t@other.example.com\n", 0o644)
	checktest.Write(t, env, ".config/git/credentials", "") // empty: nothing stored

	checktest.Equal(t, checktest.IDs(t, New(), env), []string{
		"git.credential-helper-store .gitconfig:6",
		"git.credential-helper-store .gitconfig:8",
		"git.plaintext-credentials .config/corp-creds",
		"git.plaintext-credentials .git-credentials",
		"file.permissive-mode .git-credentials",
	})
}

func TestKeychainHelperIsQuiet(t *testing.T) {
	env := checktest.Env(t, "darwin", map[string]string{"XDG_CONFIG_HOME": "$HOME/xdg"})
	checktest.Write(t, env, "xdg/git/config", "[credential]\n\thelper = !gh auth git-credential\n")
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{})
}

func TestGitConfigGlobal(t *testing.T) {
	env := checktest.Env(t, "linux", map[string]string{"GIT_CONFIG_GLOBAL": "$HOME/alt"})
	checktest.Write(t, env, "alt", "[credential] helper = store\n")
	checktest.Write(t, env, ".gitconfig", "[credential]\n\thelper = store\n") // ignored when GIT_CONFIG_GLOBAL is set
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{"git.credential-helper-store alt:1"})
}
