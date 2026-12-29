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
these settings too. For a local signed snapshot without distribution settings,
run `goreleaser release --snapshot --clean --skip=homebrew --skip=chocolatey`.

CI calls the Chocolatey workflow after a stable GitHub release succeeds. An
operator-published release or manual workflow dispatch can also start it.

## One-Time Setup

### 1) GitHub environments

Configure these under `Settings → Environments`. Protect `main` with review
and configure a tag ruleset so only trusted release maintainers can create or
change release tags.

| Environment             | Allowed workflow refs                               | Secrets                                                             |
| ----------------------- | --------------------------------------------------- | ------------------------------------------------------------------- |
| `apple-signing-test`    | `main` branch                                       | Apple certificate, certificate password, and notarization API key   |
| `release`               | `v*` tags                                           | Apple signing and notarization secrets, plus `HOMEBREW_TAP_SSH_KEY` |
| `chocolatey-production` | `main` branch and `v*` tags, public repository only | `CHOCOLATEY_API_KEY`                                                |

The Apple secret names are `APPLE_DEVELOPER_ID_CERT_P12_B64`,
`APPLE_DEVELOPER_ID_CERT_PASSWORD`, and `APPLE_NOTARY_API_KEY_P8_B64`.
Set repository variables `APPLE_TEAM_ID`, `APPLE_CODESIGN_IDENTITY`,
`APPLE_NOTARY_KEY_ID`, and `APPLE_NOTARY_ISSUER_ID`. Move existing secret values
to their environments and remove the repository-level copies after migration.
Private repositories require GitHub Pro, Team, or Enterprise for environment
secrets and deployment branch rules. [GitHub environment requirements](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)

### 2) Configure the Homebrew tap

Set repository variables `HOMEBREW_TAP_OWNER` and `HOMEBREW_TAP_NAME`. The
public release uses `freakinhippie` and `homebrew-tap`. Add a write-enabled
deploy key to the destination tap and store its private key as
`HOMEBREW_TAP_SSH_KEY` in the source repository's `release` environment.

### 3) Chocolatey publisher setup

Create and verify a Chocolatey account and API key, and ensure package name ownership for `vaultcreds`.

Set repository variable `CHOCOLATEY_PUBLISH_ENABLED=true` in the public
repository to enable the push. The package job runs independently of the flag
and the production key. The workflow:

- Downloads `vaultcreds_<version>_windows_x86_64.zip` and `checksums.txt` from
  the published GitHub release and verifies the ZIP before packaging it.
- Installs a local test variant on the Windows runner and checks the binary
  version. The uploaded `chocolatey-package` artifact keeps the release URL.
- Pushes to Chocolatey in a dedicated job only when the repository is public
  and publishing is enabled. To retry a published tag, dispatch the workflow
  from `main` with the `tag` input.

### 4) Chocolatey icon asset (not currently wired)

Neither `.goreleaser.yaml` nor the `Chocolatey Publish` workflow embeds a
package icon today. Icon assets under `.github/assets/` are unused. To add an
icon, first wire `chocolateys.icon` in `.goreleaser.yaml` (or `iconUrl` in the
workflow's generated nuspec) and ensure the referenced URL is reachable; do
not assume an icon is published until that wiring exists.

## Private release rehearsal

1. In the private source repository, configure the `apple-signing-test` and
   `release` environments with separate Apple credentials. Set the Homebrew
   variables to a dedicated private tap and give the release environment a
   deploy key scoped to that tap. Leave the Chocolatey flag and production key
   unset.
2. Open a PR to the private repository's `main` to exercise CI. After review
   and merge, dispatch `Signing/Notarization Test` from that repository's
   `main` to exercise the native signing and notarization hook.
3. Push a fresh `vX.Y.Z` tag on the reviewed commit to the private repository.
   Check the GitHub release in that repository, the cask commit in the
   private tap, and the Windows package artifact and install check. The
   Chocolatey publish job should show as skipped.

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
- Chocolatey packaging and publication use separate Windows jobs after release publication.

The manual signing workflow accepts only commits reachable from `main` before
setting up build tools or accessing signing secrets. After changes to Apple
signing, run that workflow against an audited `main` commit to validate the real
Keychain and Apple notary service. Local shell tests verify that failures block
publication but cannot replace a native signing run.
