package gcloud

import (
	"testing"

	"github.com/illumination-k/keyward/internal/checktest"
)

func TestCheck(t *testing.T) {
	env := checktest.Env(t, "linux", map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "$HOME/keys/sa.json"})
	checktest.WriteMode(t, env, ".config/gcloud/application_default_credentials.json", `{"type":"authorized_user","client_id":"c","refresh_token":"r"}`, 0o644)
	checktest.Write(t, env, ".config/gcloud/legacy_credentials/me@example.com/adc.json", `{"type":"authorized_user","refresh_token":"r"}`)
	checktest.Write(t, env, ".config/gcloud/legacy_credentials/wif/adc.json", `{"type":"external_account"}`)
	checktest.Write(t, env, "keys/sa.json", `{"type":"service_account","private_key_id":"k","private_key":"-----BEGIN PRIVATE KEY-----"}`)

	checktest.Equal(t, checktest.IDs(t, New(), env), []string{
		"gcloud.plaintext-refresh-token .config/gcloud/application_default_credentials.json",
		"file.permissive-mode .config/gcloud/application_default_credentials.json",
		"gcloud.plaintext-refresh-token .config/gcloud/legacy_credentials/me@example.com/adc.json",
		"gcloud.service-account-key keys/sa.json",
	})
}

func TestConfigDirFromEnv(t *testing.T) {
	env := checktest.Env(t, "linux", map[string]string{"CLOUDSDK_CONFIG": "$HOME/gc"})
	checktest.Write(t, env, "gc/application_default_credentials.json", `{"type":"authorized_user","refresh_token":"r"}`)
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{"gcloud.plaintext-refresh-token gc/application_default_credentials.json"})
}
