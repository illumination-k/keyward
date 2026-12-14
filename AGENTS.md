# AGENTS.md

keyward is a Go CLI that audits and cleans up credentials left by developer CLIs
(gh, git, aws, kubectl, ssh, az, gcloud, docker, npm, cargo, pypi) on the local
machine.

- Use `mise run ...` tasks; `mise run ci` is what CI runs.
- Never print, log or commit credential values. Report locations, types and
  expiry only. Decode credential fields into `secret.Value`, which keeps only
  whether they were present; a guard test rejects credential-named `string`
  fields under `internal/checkers`.
- Anything that deletes or revokes a credential must be opt-in and confirmed.
- To refresh checks against current upstream behaviour and attacks, follow
  `.claude/skills/credential-best-practices/SKILL.md`.
- Releases: `mise run release vX.Y.Z` tags main; `.github/workflows/release.yml`
  builds (read-only job), attests and publishes. Don't publish releases by hand.
