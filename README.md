# keyward

Audit and clean up the credentials that developer CLIs leave on your machine.

Infostealers rarely break into anything: they copy the files that `gh`, `aws`,
`kubectl`, `ssh`, `az` and `gcloud` keep in your home directory, and use the
long-lived tokens inside. keyward finds those files, tells you which ones are
still dangerous, and helps you get rid of the ones you do not need.

> Status: early development. Nothing is implemented yet.

## Planned checks

| Tool    | What keyward looks at |
| ------- | --------------------- |
| ssh     | private keys without a passphrase, keys no `ssh_config` refers to |
| aws     | static access keys, stale SSO / CLI caches |
| az      | plaintext MSAL token cache, `core.encrypt_token_cache` |
| gcloud  | Application Default Credentials refresh tokens, stale token caches |
| kubectl | static tokens and client keys in kubeconfig |
| gh      | tokens stored in `hosts.yml` instead of the OS keychain |

## Development

```sh
mise install
mise run ci
```

## License

MIT
