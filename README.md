# Vault AWS CLI/SDK Credentials Helper

The Vault AWS CLI/SDK Credential Helper (`vaultcreds`) implements the AWS CLI/SDK external credentials helper interface as outlined here: https://docs.aws.amazon.com/cli/v1/userguide/cli-configure-sourcing-external.html

`vaultcreds` retrieves short-lived AWS credentials from Vault / OpenBao and writes them to stdout in credential-process JSON format.

## Installation

From source:

```bash
go install github.com/freakinhippie/vault-aws-cli-credentials-go/cmd/vaultcreds@latest
```

From Homebrew:

```bash
brew tap freakinhippie/homebrew-tap
brew install vaultcreds
```

From Chocolatey:

```powershell
choco install vaultcreds
```

Chocolatey packages are published by a dedicated Windows GitHub Actions job after a stable public release.

From release artifacts: download the package for your OS/architecture and place `vaultcreds` on your `PATH`.

## Configuration

Configuration precedence is:

1. CLI flags
2. Environment variables
3. Config file (`--config` or `VAULTCREDS_CONFIG`)
4. Defaults

| Flag                   | Environment                     | Description                                       |
| :--------------------- | :------------------------------ | :------------------------------------------------ |
| `-c`, `--config`       | `VAULTCREDS_CONFIG`             | Configuration file path                           |
| `-V`, `--vault-addr`   | `VAULT_ADDR`                    | Vault server URL                                  |
| `-C`, `--vault-cacert` | `VAULT_CACERT`                  | Vault CA certificate file                         |
| `--vault-capath`       | `VAULT_CAPATH`                  | Vault CA certificates directory                   |
| `-m`, `--mount`        | `VAULTCREDS_MOUNT`              | AWS secrets backend mount (default `aws`)         |
| `-r`, `--role`         | `VAULTCREDS_ROLE`               | Vault role                                        |
| `-t`, `--ttl`          | `VAULTCREDS_TTL`                | Requested credential TTL (default `1h`)           |
| `-T`, `--type`         | `VAULTCREDS_CREDENTIAL_TYPE`    | Credential type: `sts` or `creds` (default `sts`) |
| `--scope-down-policy`  | `VAULTCREDS_SCOPE_DOWN_POLICY`  | Path to an IAM policy JSON file                   |
| `--scope-duration`     | `VAULTCREDS_SCOPE_DURATION`     | Scoped session duration from 1 second to 36 hours |
| `--scope-description`  | `VAULTCREDS_SCOPE_DESCRIPTION`  | Description recorded in AWS CloudTrail            |
| `--sts-region`         | `VAULTCREDS_STS_REGION`         | Regional STS signing region                       |
| `--sts-endpoint`       | `VAULTCREDS_STS_ENDPOINT`       | Optional trusted STS endpoint override            |
| `--cache`              | `VAULTCREDS_CACHE_CREDENTIALS`  | Enable secure credential caching                  |
| `--cache-keyctl-scope` | `VAULTCREDS_CACHE_KEYCTL_SCOPE` | Linux kernel keyring scope (default `session`)    |
| `--validate-config`    | N/A                             | Validate config and exit                          |
| `--version`            | N/A                             | Show version and exit                             |

Additional Vault variables honored:

- `VAULT_TOKEN`
- `VAULT_TOKEN_HELPER`
- `VAULT_NAMESPACE`
- `VAULT_SKIP_VERIFY`
- `VAULT_TLS_SERVER_NAME` (TLS hostname/SNI override)
- `VAULT_CLIENT_CERT` and `VAULT_CLIENT_KEY` (PEM client certificate and key; set together)
- `VAULT_CLIENT_TIMEOUT` (seconds or Go duration such as `90s`; default 60s)
- `VAULT_CONFIG_PATH` (overrides the `~/.vault` CLI config used to discover `token_helper`)
- `VAULT_DISABLE_REDIRECTS` (default `false`)
- `VAULTCREDS_VAULT_REDIRECT_ORIGINS` (comma-separated trusted HTTPS origins for Vault HA)

Custom CA settings replace system trust roots; `VAULT_CACERT` takes precedence
over `VAULT_CAPATH`, matching the Vault CLI. Vault URLs must be absolute HTTP(S)
URLs without embedded credentials, query strings, or fragments.

The client follows one Vault redirect for status 301, 302, or 307 to the same
scheme, host, and port. For Vault HA deployments that redirect to another
origin, set `VAULTCREDS_VAULT_REDIRECT_ORIGINS` to exact HTTPS origins such as
`https://vault-a.example.com:8200,https://vault-b.example.com:8200`. The
destination uses TLS certificate verification for its own hostname. Each
allowed redirect preserves the Vault token and namespace. Set
`VAULT_DISABLE_REDIRECTS=true` to refuse all redirects. With
`VAULT_SKIP_VERIFY=true`, redirects are limited to the original origin.

TTL accepts integer seconds, Go durations such as `1h30m`, and day/week extensions
such as `1d12h` or `1w`. Extensions are converted to Go durations before sending
them to Vault. Zero (`0` or `0s`) retains Vault's default-TTL behavior; an empty
TTL omits the query parameter. Negative and overflowing durations are rejected.

Configuration files use top-level `key = value` entries. Unknown and duplicate
keys are errors; UTF-8 BOMs and inline comments preceded by whitespace are
supported. Help, version, and cache maintenance work independently of credential
configuration files and Vault environment settings.

Token resolution matches Vault CLI behavior order:

1. `VAULT_TOKEN`
2. Token helper (`VAULT_TOKEN_HELPER`, `~/.vault` or `VAULT_CONFIG_PATH` `token_helper`)
3. `~/.vault-token` (only when no token helper is configured; this mirrors the
   vault CLI, where the file *is* the default internal helper, so a broken
   external helper is reported as an error instead of being masked by a stale
   token file)

## Scoped STS credentials

Supply a scope-down policy file, a scoped session duration, or both. The
corresponding config file keys are `scope_down_policy`, `scope_duration`,
`scope_description`, `sts_region`, and `sts_endpoint`. Policy files are resolved
relative to the working directory unless the path is absolute or begins with
`~/`. The file must contain a JSON IAM policy of at most 2,048 characters.
`--validate-config` checks these inputs locally.

Use a Vault AWS secrets role that issues `assumed_role` or `federation_token`
credentials. Either Vault endpoint works with a role that returns temporary
credentials. Grant `sts:GetScopedCredentials` on `*` in the parent session's
effective permissions, including any session policy configured on the Vault role.
For a fixed permissions filter on these Vault roles, configure
`policy_document` or `policy_arns` directly on the role.

The optional policy limits the parent's effective permissions. A duration-only
request preserves them. Duration accepts whole seconds or a Go duration such as
`15m` and must fit within the parent session's remaining lifetime. Omit duration
to inherit the parent's expiration. Keep descriptions non-sensitive because AWS
records them in CloudTrail. [AWS STS API reference](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html)

Region selection uses `--sts-region`, `VAULTCREDS_STS_REGION`, `sts_region`,
`AWS_REGION`, then `AWS_DEFAULT_REGION`. Set it explicitly in a
`credential_process` invocation when the profile only defines its own
`region`. Use trusted endpoints for overrides, such as a regional STS
PrivateLink endpoint with a verified HTTPS certificate. Plain HTTP is supported
only for loopback IPs used by local tests.

For agents, have a trusted process choose the policy and supply only the scoped
credentials. Give the parent role the minimum permissions needed, and omit
`sts:AssumeRole` from task policies unless required. Role assumption creates a
session with its own permissions. [AWS permissions and service limitations](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html)

## Credential Caching

Caching is disabled by default. Cache entries are isolated by the current Vault
token and exact request context. Token resolution runs even for cache hits;
logging out or switching tokens cannot reuse another login's cached credentials.
Caching does not revalidate a token with Vault on every hit.

With scoping enabled, the cache stores the scoped session and keys it by the effective scope, including policy contents. Editing the policy causes a cache miss. Each cache hit reuses an existing issuance and emits no new STS event.

See [the security audit](SECURITY_AUDIT.md) for findings, fixes, and validation limits.

When enabled (`--cache` or `VAULTCREDS_CACHE_CREDENTIALS=true`), `vaultcreds` uses secure OS storage when available:

- Linux: Secret Service, then kernel keyctl, then an initialized `pass` store
- macOS: Keychain
- Windows: Credential Manager (WinCred)

If caching is requested but a secure backend is unavailable or errors, `vaultcreds` prints a warning and continues in non-caching mode. `vaultcreds` does not write plaintext credentials to disk.

## Cache Management Commands

Use these commands to inspect or clean existing cache entries:

```bash
vaultcreds --cache-list
vaultcreds --cache-purge "<cache-key>[,<cache-key>...]"
vaultcreds --cache-purge-expired
vaultcreds --cache-purge-all
vaultcreds --cache-keyring-recovery-help
```

Notes:

- Cache maintenance commands are mutually exclusive (run one at a time).
- `--cache-keyring-recovery-help` prints OS-specific instructions for recovering/resetting the underlying keyring.
- `vaultcreds` cannot directly reset OS keyring passwords; this must be done with OS keyring tooling.

## Caching Setup Summary

For full OS-specific setup and headless/server guidance, see [`README_CACHING.md`](README_CACHING.md).

- Linux: prefers a user D-Bus session and Secret Service provider; headless sessions can use kernel keyctl or an initialized `pass` store.
- macOS: uses Keychain in the invoking user context.
- Windows: uses Credential Manager (WinCred) in the user logon context.
- If secure backend access is unavailable, `vaultcreds` falls back to non-caching mode and logs a warning.

## AWS CLI example

`credential_process` should use the full path to `vaultcreds`; do not rely on `PATH` lookup.

```ini
[profile vault-dev]
credential_process = /usr/local/bin/vaultcreds --vault-addr=https://vault.example.com:8200 --role=dev-role
region = us-east-1
```

```ini
[profile vault-agent]
credential_process = /usr/local/bin/vaultcreds --vault-addr=https://vault.example.com:8200 --role=agent-base --sts-region=us-east-1 --scope-down-policy=/etc/vaultcreds/agent-scope.json --scope-duration=15m --scope-description=agent-task
region = us-east-1
```

## Status

Implemented:

- Config loading and validation
- Vault token resolution (env, helper, token file)
- Vault AWS credential retrieval (`sts` and `creds`)
- Optional permission and lifetime scoping through AWS STS
- Credential-process JSON output
- Optional secure caching (Linux/macOS/Windows)
- Command-path tests for cache hit/miss, token errors, Vault errors, and successful output
- Integration/E2E test harness for `vault -dev` (build tag `integration`)

Planned:

- Additional release automation polish

## Testing

Run unit tests:

```bash
go test ./...
```

Run integration/E2E tests (requires local `vault` binary):

```bash
go test -tags=integration ./internal/e2e -v
```

## Make Targets

```bash
make help
make build
make test
make test-integration
make fmt
make vet
make tidy
```

## Releasing

See [`RELEASING.md`](RELEASING.md) for one-time setup (GitHub secrets, Homebrew tap, Chocolatey account/API key) and the tag-based release workflow.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
