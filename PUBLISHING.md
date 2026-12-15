# Publishing

This repository is prepared for npm Trusted Publishing (OIDC), but npm requires the package to exist before a trusted publisher can be configured.

1. First publish `dsh-advisory-feed@0.1.0` manually with a valid npm token or the npmjs.com web UI.
2. Open https://www.npmjs.com/package/dsh-advisory-feed/access → Trusted Publishing → GitHub Actions.
3. Repository: `PerryLink/dsh-advisory-feed`; Workflow: `release.yml`; Environment: empty; Permission: publish.
4. Push a `v*` tag; `release.yml` runs tests and publishes with provenance.

Status (2026-12-15): GitHub published; npm not published yet (the current NPM_TOKEN fails auth).

Refresh (2026-12-15): `.github/workflows/refresh.yml` runs the public-source refresh on a
schedule/manual trigger with read-only `contents: read` and `discussions: read` permissions and uploads the refreshed snapshot and
change report as an artifact. It does not commit, push, open a PR or publish to npm; a
maintainer promotes a reviewed snapshot in a normal commit/PR. See README §4.1.
