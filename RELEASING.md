# Releasing

This repository uses GitHub Actions + GoReleaser for automated releases.

## Release Trigger

Releases run when a tag matching `v*` is pushed, for example:

```bash
git tag v0.1.0
git push origin v0.1.0
```

The CI workflow requires unit tests, integration tests, race detection, vulnerability
checks, and platform builds before releasing. GoReleaser v2.18.2 is pinned in the
workflows. It then runs:

```bash
goreleaser release --clean --skip=chocolatey
```

Each Darwin binary is signed, its signature verified, and its notarization status
checked for `Accepted` in a build hook before GoReleaser can publish any artifacts.
The hook requires `APPLE_CODESIGN_IDENTITY`, `APPLE_NOTARY_KEY_PATH`,
`APPLE_NOTARY_KEY_ID`, and `APPLE_NOTARY_ISSUER_ID`. Local signed snapshots require
these settings too.

Chocolatey is published by a dedicated workflow on GitHub Release publication.

## One-Time Setup

### 1) GitHub repository secrets

Set these in:
`freakinhippie/vault-aws-cli-credentials-go` -> `Settings` -> `Secrets and variables` -> `Actions`.

- `HOMEBREW_TAP_SSH_KEY`
  - SSH private key (PEM/OpenSSH format) for a key allowed to push to `freakinhippie/homebrew-tap`.
  - Used by GoReleaser Homebrew cask publishing.

- `CHOCOLATEY_API_KEY`
  - Chocolatey API key from your Chocolatey account.
  - Used by `.github/workflows/chocolatey-publish.yml`.

### 2) Create Homebrew tap repository

Create:

- `https://github.com/freakinhippie/homebrew-tap`

Requirements:

- Repo exists before the first release.
- The public key pair for `HOMEBREW_TAP_SSH_KEY` has write access to this repo.

### 3) Chocolatey publisher setup

Create and verify a Chocolatey account and API key, and ensure package name ownership for `vaultcreds`.

Chocolatey publication is automated by the `Chocolatey Publish` workflow:

- Trigger: GitHub Release `published` event.
- Runner: `windows-latest`.
- Source artifact: `vaultcreds_<tag>_windows_x86_64.zip` from the GitHub release.
- Integrity source: `checksums.txt` from the same GitHub release.
- Manual retry option: workflow dispatch with a `tag` input.

### 4) Chocolatey icon asset (not currently wired)

Neither `.goreleaser.yaml` nor the `Chocolatey Publish` workflow embeds a
package icon today. Icon assets under `.github/assets/` are unused. To add an
icon, first wire `chocolateys.icon` in `.goreleaser.yaml` (or `iconUrl` in the
workflow's generated nuspec) and ensure the referenced URL is reachable; do
not assume an icon is published until that wiring exists.

## Recommended Release Steps

1. Ensure `main` is green.
2. Create and push a semver tag (`vX.Y.Z`).
3. Wait for CI `release` job completion.
4. Verify GitHub release artifacts and Homebrew tap update.
5. Verify Chocolatey package publish workflow completion.

## Notes

- The workflow intentionally publishes from a macOS runner: the Byteness
  Keychain backend requires `CGO_ENABLED=1` and Apple's SDK. Disabling caching
  at runtime does not remove this compile-time dependency. Linux and Windows
  binaries continue to cross-compile with `CGO_ENABLED=0`.
- Apple code signing and notarization also use macOS tooling independently of
  the CGO requirement.
- Chocolatey publication runs as a separate Windows workflow after release publication.

The manual signing workflow accepts only commits reachable from `main` before
setting up build tools or accessing signing secrets. After changes to Apple
signing, run that workflow against an audited `main` commit to validate the real
Keychain and Apple notary service. Local shell tests verify that failures block
publication but cannot replace a native signing run.
