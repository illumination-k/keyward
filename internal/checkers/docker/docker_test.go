package docker

import (
	"testing"

	"github.com/illumination-k/keyward/internal/checktest"
)

func TestPlaintextAuth(t *testing.T) {
	env := checktest.Env(t, "darwin", nil)
	checktest.WriteMode(t, env, ".docker/config.json", `{"auths":{"ghcr.io":{"auth":"dTpw"},"quay.io":{},"x.azurecr.io":{"identitytoken":"t"}}}`, 0o644)
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{
		"docker.plaintext-auth .docker/config.json",
		"file.permissive-mode .docker/config.json",
	})
}

func TestHelperIsQuiet(t *testing.T) {
	env := checktest.Env(t, "darwin", map[string]string{"DOCKER_CONFIG": "$HOME/d"})
	checktest.Write(t, env, "d/config.json", `{"auths":{"ghcr.io":{},"https://index.docker.io/v1/":{}},"credsStore":"osxkeychain","credHelpers":{"gcr.io":"gcloud"}}`)
	checktest.Write(t, env, ".docker/config.json", `{"auths":{"ghcr.io":{"auth":"dTpw"}}}`) // ignored: DOCKER_CONFIG wins
	checktest.Equal(t, checktest.IDs(t, New(), env), []string{})
}
