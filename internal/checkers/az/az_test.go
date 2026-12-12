package az

import (
	"testing"

	"github.com/illumination-k/keyward/internal/checktest"
)

func TestCheck(t *testing.T) {
	cases := []struct {
		name  string
		goos  string
		files map[string]string
		want  []string
	}{
		{
			name: "plaintext cache, encryption off on macOS",
			goos: "darwin",
			files: map[string]string{
				".azure/msal_token_cache.json":          `{"RefreshToken":{"k":{"secret":"r"}},"AccessToken":{}}`,
				".azure/service_principal_entries.json": `[{"client_id":"a","client_secret":"s"},{"client_id":"b","client_certificate":"/p"}]`,
			},
			want: []string{
				"az.plaintext-token-cache .azure/msal_token_cache.json",
				"az.plaintext-sp-secret .azure/service_principal_entries.json",
				"az.token-cache-encryption-disabled .azure/config",
			},
		},
		{
			name: "encrypted on macOS, stale access tokens only",
			goos: "darwin",
			files: map[string]string{
				".azure/config":                "[core]\nencrypt_token_cache = true\n",
				".azure/msal_token_cache.json": `{"AccessToken":{"k":{"expires_on":"1700000000"}}}`,
			},
			want: []string{},
		},
		{
			name: "live access token, Linux has nothing to encrypt into",
			goos: "linux",
			files: map[string]string{
				".azure/msal_token_cache.json": `{"AccessToken":{"k":{"expires_on":"1900000000"}}}`,
			},
			want: []string{"az.plaintext-access-token .azure/msal_token_cache.json"},
		},
		{
			name:  "Windows encrypts by default",
			goos:  "windows",
			files: map[string]string{".azure/azureProfile.json": `{}`},
			want:  []string{},
		},
		{
			name:  "not installed",
			goos:  "darwin",
			files: nil,
			want:  []string{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := checktest.Env(t, tc.goos, nil)
			for rel, content := range tc.files {
				checktest.Write(t, env, rel, content)
			}
			checktest.Equal(t, checktest.IDs(t, New(), env), tc.want)
		})
	}
}

func TestConfigDirFromEnv(t *testing.T) {
	env := checktest.Env(t, "linux", map[string]string{"AZURE_CONFIG_DIR": "$HOME/repo/.azure"})
	checktest.Write(t, env, "repo/.azure/msal_token_cache.json", `{"RefreshToken":{"k":{}}}`)
	checktest.Write(t, env, ".azure/msal_token_cache.json", `{"RefreshToken":{"k":{}}}`)
	checktest.Write(t, env, ".azure/config", "[core]\nencrypt_token_cache = true\n")
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{
		"az.plaintext-token-cache repo/.azure/msal_token_cache.json",
		// The default dir is inspected too: it is what az uses elsewhere.
		"az.plaintext-token-cache .azure/msal_token_cache.json",
	})
}

func TestEncryptionCheckedPerDir(t *testing.T) {
	env := checktest.Env(t, "darwin", map[string]string{"AZURE_CONFIG_DIR": "$HOME/repo/.azure"})
	checktest.Write(t, env, "repo/.azure/config", "[core]\nencrypt_token_cache = true\n")
	checktest.Write(t, env, ".azure/config", "[cloud]\nname = AzureCloud\n")
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{"az.token-cache-encryption-disabled .azure/config"})
}
