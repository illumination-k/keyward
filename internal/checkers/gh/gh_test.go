package gh

import (
	"testing"

	"github.com/illumination-k/keyward/internal/checktest"
)

func TestCheck(t *testing.T) {
	cases := []struct {
		name  string
		vars  map[string]string
		rel   string
		hosts string
		want  []string
	}{
		{
			name:  "keychain",
			rel:   ".config/gh/hosts.yml",
			hosts: "github.com:\n  user: me\n  git_protocol: ssh\n  users:\n    me: {}\n",
			want:  []string{},
		},
		{
			name:  "plaintext, old and new layout",
			rel:   ".config/gh/hosts.yml",
			hosts: "github.com:\n  oauth_token: gho_x\n  user: me\n  users:\n    me:\n      oauth_token: gho_x\nghe.example.com:\n  users:\n    me:\n      oauth_token: gho_y\n",
			want: []string{
				"gh.plaintext-token .config/gh/hosts.yml",
				"gh.plaintext-token .config/gh/hosts.yml",
			},
		},
		{
			name:  "XDG_CONFIG_HOME",
			vars:  map[string]string{"XDG_CONFIG_HOME": "$HOME/xdg"},
			rel:   "xdg/gh/hosts.yml",
			hosts: "github.com:\n  oauth_token: gho_x\n",
			want:  []string{"gh.plaintext-token xdg/gh/hosts.yml"},
		},
		{
			name:  "GH_CONFIG_DIR wins",
			vars:  map[string]string{"GH_CONFIG_DIR": "$HOME/ghc", "XDG_CONFIG_HOME": "$HOME/xdg"},
			rel:   "ghc/hosts.yml",
			hosts: "github.com:\n  oauth_token: gho_x\n",
			want:  []string{"gh.plaintext-token ghc/hosts.yml"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := checktest.Env(t, "linux", tc.vars)
			checktest.Write(t, env, tc.rel, tc.hosts)
			checktest.Equal(t, checktest.IDs(t, New(), env), tc.want)
		})
	}
}
