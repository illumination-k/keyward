# keyward

Audit and clean up the credentials that developer CLIs leave on your machine.

Infostealers rarely break into anything: they copy the files that `gh`, `git`,
`aws`, `kubectl`, `ssh`, `az` and `gcloud` keep in your home directory, and use the
long-lived tokens inside. keyward finds those files and tells you which ones
are still dangerous, along with the settings that put them there in
plaintext or expose them in transit. It reports where a credential is, what kind it is and
when it expires — never its value.

## Install

Download an archive from [Releases](https://github.com/illumination-k/keyward/releases)
and check that this repository's release workflow built it:

```sh
gh attestation verify keyward_*_darwin_arm64.tar.gz --repo illumination-k/keyward
```

or build it yourself:

```sh
go install github.com/illumination-k/keyward/cmd/keyward@latest
```

## Usage

```sh

keyward scan                      # table, findings of severity low and above
keyward scan --min-severity info  # also list expired leftovers
keyward scan --json               # for scripts
keyward scan --tools ssh,aws      # only some tools (ssh,aws,az,gcloud,kubectl,gh,git,docker,npm,cargo,pypi)
```

`scan` exits 1 when a finding is at least as severe as `--fail-on`
(default `high`; `none` disables it), and 2 on errors.

### Cleaning up

```sh
keyward clean                     # dry run: print what would be removed
keyward clean --apply             # remove expired leftovers, asking before each step
keyward clean --logout --apply    # also revoke / remove credentials that still work
```

`clean` never changes anything without `--apply`, and asks before every step
unless `--yes` is given (without a terminal, `--apply` requires `--yes`).

- By default it only deletes credentials that can no longer be used:
  expired AWS SSO and assume-role caches.
- `--logout` adds steps that sign you out, using each CLI's own revoke where
  there is one: `gcloud auth application-default revoke`,
  `gcloud auth revoke <account>`, `aws sso logout`, and deleting live AWS role
  caches and plaintext az token caches.
- Fixes that need a person — adding an SSH passphrase, editing kubeconfig,
  switching gh to the keychain — stay manual; `scan` explains them.

Deletion never follows symlinks and only removes regular files.

## Checks

| Tool    | ID | Severity |
| ------- | -- | -------- |
| ssh     | `ssh.unencrypted-key`: private key without a passphrase (security-key `sk-` keys are exempt) | high |
| ssh     | `ssh.unreferenced-key`: no `IdentityFile` (including `Include`d files) and not a default identity | low |
| ssh     | `ssh.forward-agent`: `ForwardAgent` enabled (medium for every host, low for specific hosts) | medium / low |
| ssh     | `ssh.host-key-checking-disabled`, `ssh.known-hosts-discarded`: `StrictHostKeyChecking no`, `UserKnownHostsFile /dev/null` | medium / low |
| aws     | `aws.static-access-key`: long-lived access key in `~/.aws/credentials` or `~/.aws/config` | high |
| aws     | `aws.temporary-credentials`: unexpired session credentials in `~/.aws/credentials` | medium |
| aws     | `aws.sso-refresh-token`: SSO refresh token whose client registration is still valid | medium |
| aws     | `aws.login-refresh-token`: `aws login` (CLI 2.32+) refresh token and DPoP key in `~/.aws/login/cache` | medium |
| aws     | `aws.cached-role-credentials`: unexpired assume-role credentials in `~/.aws/{cli,boto}/cache` | low |
| aws     | `aws.expired-temporary-credentials`, `aws.stale-cache`: expired leftovers | low / info |
| az      | `az.plaintext-token-cache`: refresh tokens in `msal_token_cache.json` | high |
| az      | `az.plaintext-sp-secret`: service principal secrets in `service_principal_entries.json` | high |
| az      | `az.token-cache-encryption-disabled`: `core.encrypt_token_cache` off (macOS, Windows) | medium |
| az      | `az.plaintext-access-token`: unexpired access tokens only | low |
| gcloud  | `gcloud.plaintext-refresh-token`: ADC or `legacy_credentials` refresh token | high |
| gcloud  | `gcloud.service-account-key`: service account key file (incl. `GOOGLE_APPLICATION_CREDENTIALS`) | high |
| kubectl | `kube.static-credential`: token, client key or password in kubeconfig | high |
| kubectl | `kube.oidc-refresh-token`: `auth-provider: oidc` caching a refresh token | high |
| kubectl | `kube.static-credential-local`: the same, used only for a loopback cluster | info |
| kubectl | `kube.insecure-skip-tls-verify`: TLS verification off for a cluster (info for loopback) | medium |
| kubectl | `kube.kubelogin-file-cache`: kubelogin token cache on disk instead of the keyring | medium |
| kubectl | `kube.exec-plugin-policy-unset`: exec plugins in use but no `credentialPluginPolicy` in kuberc (kubectl 1.35+) | low |
| gh      | `gh.plaintext-token`: token in `hosts.yml` instead of the keychain | high |
| git     | `git.plaintext-credentials`: a non-empty `~/.git-credentials` (or the store helper's `--file`) | high |
| git     | `git.credential-helper-store`: `credential.helper store` in the global git config | medium |
| docker  | `docker.plaintext-auth`: registry `auth` / `identitytoken` in `config.json` instead of a credential helper | high |
| npm     | `npm.plaintext-token`: `_authToken`, `_auth` or `_password` in the user `.npmrc` (`${VAR}` references are fine) | high |
| cargo   | `cargo.plaintext-token`: token in `credentials.toml` instead of a keychain credential provider | high |
| pypi    | `pypi.plaintext-token`: `password` in `~/.pypirc` | high |
| all     | `file.permissive-mode`: a credential file readable by other users | medium |

keyward honours `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`,
`AWS_LOGIN_CACHE_DIRECTORY`, `AZURE_CONFIG_DIR` (and still inspects
`~/.azure`), `CLOUDSDK_CONFIG`, `GOOGLE_APPLICATION_CREDENTIALS`,
`KUBECONFIG`, `KUBERC`, `GH_CONFIG_DIR`, `GIT_CONFIG_GLOBAL`,
`XDG_CONFIG_HOME`, `DOCKER_CONFIG`, `NPM_CONFIG_USERCONFIG` and `CARGO_HOME`.

## Development

```sh
mise install
mise run ci
mise run release:snapshot   # build the release archives into dist/ locally
```

### Releasing

```sh
mise run release v0.1.0
```

This tags `main` and pushes the tag. `.github/workflows/release.yml` then
builds the archives with GoReleaser in a job that holds only a read token,
and a second job attests their build provenance and publishes the GitHub
release with generated notes.

## License

MIT
