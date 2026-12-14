---
name: credential-best-practices
description: Research the current credential-storage behaviour and security guidance of the CLIs keyward covers (and new ones worth covering), then turn what changed into keyward checks. Use when asked to refresh, review or deepen keyward's best practices, to check what is new for a tool (aws, az, gcloud, kubectl, gh, git, ssh, docker, npm, cargo, pypi, ...), or after a supply-chain incident that harvests developer credentials.
---

# Credential best-practice review

Goal: keep keyward's checks in step with how each CLI stores credentials
*today* and with what attackers currently harvest. The output is a PR that
adds or adjusts checks, with sources, plus a short report to the user.

The repo rules in `AGENTS.md` apply throughout. Above all: **never print a
credential value** — not in research, not on the local machine, not in tests,
PR text or chat.

## 1. Take stock

- List the checkers: `ls internal/checkers/` and the checks table in
  `README.md`. Note each tool's IDs, files and env vars.
- Note today's date. Anything "latest" must be dated; treat results without a
  date as possibly stale.
- Record the locally installed versions (they decide which features matter):
  `aws --version`, `az version`, `gcloud version`, `kubectl version --client`,
  `gh --version`, `ssh -V`, `docker --version`, `git --version`, and so on.

## 2. Research, per tool

Run the searches for all tools in one batch. For each tool, look for:

| Look for | Where |
| --- | --- |
| New credential stores, caches or login flows (e.g. `aws login` → `~/.aws/login/cache`) | Official docs, CLI release notes / changelog |
| Changed defaults (keychain vs plaintext, encryption flags, token lifetimes) | Release notes, GitHub issues of the CLI |
| New hardening settings (e.g. kuberc `credentialPluginPolicy`, `ssh-add -h`) | Docs, release announcements, project blogs |
| Advisories affecting the client (e.g. OpenSSH agent fixes) | Release notes, oss-security, vendor advisories |
| What infostealers and worms currently collect (paths, commands such as `gh auth token`) | Write-ups from Socket, Wiz, Datadog, JFrog, Akamai, MITRE ATT&CK |
| Vendor best-practice pages (e.g. Google's "protecting developer credentials") | Official security docs |

Also look for credential files from tools keyward does not cover yet, ranked
by how often current attacks harvest them.

Read primary sources over summaries. When sources disagree (field names,
defaults, dates), say so and settle it from the source code or the real file.

## 3. Confirm file formats from source, not from docs

Docs rarely give field names. Before writing a parser:

- Fetch the CLI's source at the **installed version's tag** into the
  scratchpad (e.g. `curl -sL https://github.com/aws/aws-cli/archive/refs/tags/<ver>.tar.gz | tar xz`)
  and grep for the cache directory, env var override, JSON keys and expiry
  fields. Also read what its logout command really does (delete locally vs
  revoke server-side); the remediation text depends on it.
- If the file exists on this machine, inspect **structure only**: key names,
  types, sizes, permissions. For example
  `python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print({k: type(v).__name__ for k, v in d.items()})' FILE`.
  Never `cat` a credential file, and never print a value, even a partial one.

## 4. Decide what becomes a check

For each finding, choose one of:

- **New finding ID**: a credential at rest in plaintext, a setting that
  causes one, or a setting that exposes credentials in transit.
- **Remediation change**: guidance that got better (e.g. a keyring flag,
  `ProxyJump`, an `aws logout` caveat).
- **README / report only**: things a local file cannot show, such as org
  policies, server-side session limits, or features that need device
  enrollment.

Severity, matching the existing checks:

- **high**: a long-lived credential usable on its own, in plaintext.
- **medium**: a refresh token or session bounded to hours or days, or a
  setting that leaks credentials.
- **low**: hardening that is missing, or a scoped or host-specific risk.
- **info**: expired, loopback-only or stale leftovers.

Give a finding an `Action` only when deleting or running the command is
safe and complete. Set `Logout: true` when the action signs the user out.

## 5. Implement

- Decode every credential field into `secret.Value`. The guard test
  (`internal/checkers/guard_test.go`) fails on credential-named raw strings.
  Allowlist a field there only if it holds a path or a setting.
- Honour the tool's env var overrides (`env.DirFromEnv`, `env.Getenv`), and
  list them in the README.
- Add a test using `checktest` for each new ID, covering the stale or
  harmless cases that must stay quiet and the env override.
- Register new checkers in `cmd/keyward/main.go` and in the `--tools` help
  text in `cmd/keyward/scan.go`.
- Update the README checks table and env var list.
- Run `mise run ci` until it passes.

## 6. Toolchain pass

- Run `mise latest <tool>` for each entry in `.mise.toml`. Dependabot does
  not update this file.
- Look up action versions with
  `gh api repos/<owner>/<repo>/releases/latest --jq '.tag_name+" "+.published_at'`.
- Prefer versions that have been out for **at least two weeks**, and pin
  them with `pinact run`.
- Check for changes to GitHub Actions security (checkout defaults,
  `pull_request_target`, new permissions) and keep `zizmor` and `ghalint`
  clean.

## 7. Deliver

- Run `./bin/keyward scan` (after `mise run build`) on this machine and
  report the new findings by ID, path and severity only.
- Open a PR. The body lists each change and links its primary sources.
  End it with the attribution line the session requires.
- Report back to the user:
  - what changed upstream
  - what became a check
  - what was deliberately left out, and why
  - findings on this machine that need manual action
  - a source list
