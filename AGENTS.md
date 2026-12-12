# AGENTS.md

keyward is a Go CLI that audits and cleans up credentials left by developer CLIs
(gh, aws, kubectl, ssh, az, gcloud) on the local machine.

- Use `mise run ...` tasks; `mise run ci` is what CI runs.
- Never print, log or commit credential values. Report locations, types and
  expiry only.
- Anything that deletes or revokes a credential must be opt-in and confirmed.
