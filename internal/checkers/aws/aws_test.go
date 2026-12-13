package aws

import (
	"testing"

	"github.com/illumination-k/keyward/internal/checktest"
)

func TestCheck(t *testing.T) {
	env := checktest.Env(t, "linux", nil)
	checktest.Write(t, env, ".aws/credentials", `
[default]
aws_access_key_id = AKIAEXAMPLE
aws_secret_access_key = secret

[saml-old]
aws_access_key_id = ASIAEXAMPLE
aws_secret_access_key = secret
aws_session_token = token
x_security_token_expires = 2025-07-05T06:22:38+09:00

[saml-live]
aws_access_key_id = ASIAEXAMPLE
aws_secret_access_key = secret
aws_session_token = token
x_security_token_expires = 2026-06-01T06:00:00Z

[no-keys]
region = ap-northeast-1
`)
	checktest.Write(t, env, ".aws/sso/cache/live.json", `{"accessToken":"a","refreshToken":"r","expiresAt":"2026-05-31T00:00:00Z","registrationExpiresAt":"2026-08-01T00:00:00Z"}`)
	checktest.Write(t, env, ".aws/sso/cache/dead.json", `{"accessToken":"a","refreshToken":"r","expiresAt":"2025-01-01T00:00:00Z","registrationExpiresAt":"2025-04-01T00:00:00Z"}`)
	checktest.Write(t, env, ".aws/sso/cache/client.json", `{"clientId":"c","clientSecret":"s","expiresAt":"2025-04-01T00:00:00Z"}`)
	checktest.Write(t, env, ".aws/sso/cache/client-live.json", `{"clientId":"c","clientSecret":"s","expiresAt":"2026-08-01T00:00:00Z"}`)
	checktest.Write(t, env, ".aws/cli/cache/old.json", `{"Credentials":{"AccessKeyId":"ASIA","Expiration":"2025-06-15T17:48:04Z"}}`)
	checktest.Write(t, env, ".aws/cli/cache/live.json", `{"Credentials":{"AccessKeyId":"ASIA","Expiration":"2026-06-01T01:00:00+00:00"}}`)

	checktest.Equal(t, checktest.IDs(t, New(), env), []string{
		"aws.static-access-key .aws/credentials",
		"aws.expired-temporary-credentials .aws/credentials",
		"aws.temporary-credentials .aws/credentials",
		"aws.sso-refresh-token .aws/sso/cache/live.json",
		"aws.stale-cache .aws/sso/cache/dead.json",
		"aws.stale-cache .aws/sso/cache/client.json",
		"aws.stale-cache .aws/cli/cache/old.json",
		"aws.cached-role-credentials .aws/cli/cache/live.json",
	})
}

func TestCredentialsFileFromEnv(t *testing.T) {
	env := checktest.Env(t, "linux", map[string]string{"AWS_SHARED_CREDENTIALS_FILE": "$HOME/elsewhere"})
	checktest.Write(t, env, "elsewhere", "[default]\naws_access_key_id = AKIA\n")
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{"aws.static-access-key elsewhere"})
}

func TestNothingInstalled(t *testing.T) {
	env := checktest.Env(t, "linux", nil)
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{})
}

func TestKeysInConfigFile(t *testing.T) {
	env := checktest.Env(t, "linux", nil)
	checktest.WriteMode(t, env, ".aws/config", "[profile sso]\nsso_session = corp\n\n[profile legacy]\nregion = us-east-1\naws_access_key_id = AKIA\naws_secret_access_key = s\n", 0o644)
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{
		"aws.static-access-key .aws/config",
		"file.permissive-mode .aws/config",
	})
}

func TestConfigWithoutKeysIsQuiet(t *testing.T) {
	env := checktest.Env(t, "linux", map[string]string{"AWS_CONFIG_FILE": "$HOME/cfg"})
	checktest.WriteMode(t, env, "cfg", "[default]\nregion = us-east-1\n", 0o644)
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{})
}

func TestLoginCache(t *testing.T) {
	env := checktest.Env(t, "darwin", nil)
	// Fixed now is 2026-06-01T00:00:00Z.
	checktest.Write(t, env, ".aws/login/cache/live.json", `{"accessToken":{"accessKeyId":"ASIA","secretAccessKey":"s","sessionToken":"t","expiresAt":"2026-05-31T20:00:00Z"},"refreshToken":"r","dpopKey":"-----BEGIN EC PRIVATE KEY-----","clientId":"c"}`)
	checktest.Write(t, env, ".aws/login/cache/dead.json", `{"accessToken":{"accessKeyId":"ASIA","expiresAt":"2026-05-31T11:00:00Z"},"refreshToken":"r","dpopKey":"k"}`)
	checktest.Write(t, env, ".aws/login/cache/other.json", `{"startUrl":"x"}`)
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{
		"aws.login-refresh-token .aws/login/cache/live.json",
		"aws.stale-cache .aws/login/cache/dead.json",
	})
}

func TestLoginCacheDirFromEnv(t *testing.T) {
	env := checktest.Env(t, "linux", map[string]string{"AWS_LOGIN_CACHE_DIRECTORY": "$HOME/lc"})
	checktest.Write(t, env, "lc/a.json", `{"accessToken":{"accessKeyId":"ASIA","expiresAt":"2026-06-01T00:10:00Z"},"refreshToken":"r"}`)
	checktest.Write(t, env, ".aws/login/cache/ignored.json", `{"accessToken":{"accessKeyId":"ASIA","expiresAt":"2026-06-01T00:10:00Z"},"refreshToken":"r"}`)
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{"aws.login-refresh-token lc/a.json"})
}
