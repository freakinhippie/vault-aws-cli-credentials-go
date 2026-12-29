package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/freakinhippie/vault-aws-cli-credentials-go/internal/awscred"
	"github.com/freakinhippie/vault-aws-cli-credentials-go/internal/cache"
	"github.com/freakinhippie/vault-aws-cli-credentials-go/internal/sts"
	"github.com/freakinhippie/vault-aws-cli-credentials-go/internal/vault"
)

type scopedIssuerFunc func(context.Context, sts.SourceCredentials, sts.ScopeRequest) (sts.ScopedCredentials, error)

func (f scopedIssuerFunc) GetScopedCredentials(ctx context.Context, source sts.SourceCredentials, scope sts.ScopeRequest) (sts.ScopedCredentials, error) {
	return f(ctx, source, scope)
}

func TestRunScopesFinalCredentialsAndCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scope.json")
	const firstPolicy = `{"Statement":[{"Action":"s3:GetObject"}]}`
	const secondPolicy = `{"Statement":[{"Action":"s3:ListBucket"}]}`
	writePolicy := func(contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writePolicy(firstPolicy)

	store := &fakeCacheStore{}
	token := &fakeTokenResolver{token: "vault-login"}
	parent := sts.SourceCredentials{AccessKeyID: "PARENT", SecretAccessKey: "parent-secret", SessionToken: "parent-token"}
	child := sts.ScopedCredentials{
		AccessKeyID: "CHILD", SecretAccessKey: "child-secret", SessionToken: "child-token",
		Expiration: time.Now().UTC().Truncate(time.Second).Add(15 * time.Minute),
	}
	policy := firstPolicy
	var vaultCalls, stsCalls int
	deps := runDeps{
		newTokenResolver: func() tokenResolver { return token },
		newCacheStore:    func(context.Context, string) (credentialCache, error) { return store, nil },
		newVaultClient: func(vault.ClientConfig) (vaultClient, error) {
			vaultCalls++
			return fakeVaultClient{creds: vault.AWSCredentials{
				AccessKeyID: parent.AccessKeyID, SecretAccessKey: parent.SecretAccessKey, SessionToken: parent.SessionToken,
			}}, nil
		},
		newSTSClient: func() scopedCredentialClient {
			return scopedIssuerFunc(func(ctx context.Context, got sts.SourceCredentials, request sts.ScopeRequest) (sts.ScopedCredentials, error) {
				stsCalls++
				if got != parent || request.Policy != policy || request.Region != "us-east-1" || request.DurationSeconds != 900 {
					t.Fatalf("unexpected STS request: %+v, %+v", got, request)
				}
				if _, ok := ctx.Deadline(); !ok {
					t.Error("expected STS request to share the credential process deadline")
				}
				return child, nil
			})
		},
	}
	env := baseEnv()
	args := []string{"--cache", "--sts-region=us-east-1", "--scope-down-policy=" + path, "--scope-duration=15m"}
	runScoped := func() awscred.ProcessOutput {
		t.Helper()
		var stdout, stderr strings.Builder
		if rc := runWithDeps(args, env, &stdout, &stderr, deps); rc != 0 || stderr.Len() != 0 {
			t.Fatalf("scoped run exited %d: %s", rc, stderr.String())
		}
		var output awscred.ProcessOutput
		if err := json.Unmarshal([]byte(stdout.String()), &output); err != nil {
			t.Fatal(err)
		}
		if output.Version != 1 || output.AccessKeyID != child.AccessKeyID || output.SecretAccessKey != child.SecretAccessKey ||
			output.SessionToken != child.SessionToken || output.Expiration == nil {
			t.Fatalf("unexpected scoped output: %+v", output)
		}
		return output
	}
	output := runScoped()
	wantExpiry := child.Expiration.Add(-30 * time.Second).Format(time.RFC3339)
	if *output.Expiration != wantExpiry || !store.saveInvoked || store.saved.AccessKeyID != child.AccessKeyID ||
		store.saved.SecretAccessKey != child.SecretAccessKey || store.saved.SessionToken != child.SessionToken ||
		store.saved.Expiration == nil || *store.saved.Expiration != wantExpiry {
		t.Fatalf("cache and output must contain the same scoped credentials: %+v", store.saved)
	}
	firstKey := store.savedKey
	if firstKey == cache.BuildTokenKey("https://vault.example", "", "aws", "dev-role", "sts", "1h", token.token) {
		t.Fatal("scoped and unscoped cache keys must differ")
	}

	policy = secondPolicy
	writePolicy(secondPolicy)
	runScoped()
	if store.savedKey == firstKey || store.loadedKey != store.savedKey || vaultCalls != 2 || stsCalls != 2 {
		t.Fatal("editing the policy must trigger issuance under a new cache key")
	}

	store.loaded = store.saved
	store.loadedHit = true
	store.saveInvoked = false
	runScoped()
	if store.loadedKey != store.savedKey || store.saveInvoked || vaultCalls != 2 || stsCalls != 2 {
		t.Fatal("scoped cache hit should reuse the child credentials without contacting Vault or STS")
	}
}

func TestCrossOriginVaultCredentialsBypassCacheWrites(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{name: "unscoped", want: "PARENT"},
		{name: "scoped", args: []string{"--scope-duration=15m", "--sts-region=us-east-1"}, want: "CHILD"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expiry := time.Now().Add(time.Hour)
			formattedExpiry := expiry.Format(time.RFC3339)
			store := &fakeCacheStore{}
			deps := runDeps{
				newTokenResolver: func() tokenResolver { return &fakeTokenResolver{token: "vault-login"} },
				newCacheStore:    func(context.Context, string) (credentialCache, error) { return store, nil },
				newVaultClient: func(vault.ClientConfig) (vaultClient, error) {
					return fakeVaultClient{creds: vault.AWSCredentials{
						AccessKeyID: "PARENT", SecretAccessKey: "parent-secret", SessionToken: "parent-token",
						Expiration: &formattedExpiry, CrossOriginRedirect: true,
					}}, nil
				},
				newSTSClient: func() scopedCredentialClient {
					return scopedIssuerFunc(func(context.Context, sts.SourceCredentials, sts.ScopeRequest) (sts.ScopedCredentials, error) {
						return sts.ScopedCredentials{
							AccessKeyID: "CHILD", SecretAccessKey: "child-secret", SessionToken: "child-token", Expiration: expiry,
						}, nil
					})
				},
			}
			var stdout, stderr strings.Builder
			args := append([]string{"--cache"}, tc.args...)
			if rc := runWithDeps(args, baseEnv(), &stdout, &stderr, deps); rc != 0 || store.saveInvoked {
				t.Fatalf("exit=%d cache write=%v stderr=%q", rc, store.saveInvoked, stderr.String())
			}
			var output awscred.ProcessOutput
			if err := json.Unmarshal([]byte(stdout.String()), &output); err != nil || output.AccessKeyID != tc.want {
				t.Fatalf("expected %s credentials on stdout, error=%v", tc.want, err)
			}
		})
	}
}

func TestRunScopeFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name, parentToken, want string
		response                sts.ScopedCredentials
		requestErr              error
	}{
		{name: "IAM user", want: "scoping requires temporary AWS credentials"},
		{name: "STS error", parentToken: "parent-token", want: "STS request error", requestErr: errors.New("STS rejected request")},
		{name: "missing token", parentToken: "parent-token", want: "incomplete or expired", response: sts.ScopedCredentials{
			AccessKeyID: "CHILD", SecretAccessKey: "child-secret", Expiration: time.Now().Add(time.Hour),
		}},
		{name: "expired", parentToken: "parent-token", want: "incomplete or expired", response: sts.ScopedCredentials{
			AccessKeyID: "CHILD", SecretAccessKey: "child-secret", SessionToken: "child-token", Expiration: time.Now().Add(-time.Hour),
		}},
		{name: "missing expiration", parentToken: "parent-token", want: "incomplete or expired", response: sts.ScopedCredentials{
			AccessKeyID: "CHILD", SecretAccessKey: "child-secret", SessionToken: "child-token",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeCacheStore{}
			deps := runDeps{
				newTokenResolver: func() tokenResolver { return &fakeTokenResolver{token: "vault-login"} },
				newCacheStore:    func(context.Context, string) (credentialCache, error) { return store, nil },
				newVaultClient: func(vault.ClientConfig) (vaultClient, error) {
					return fakeVaultClient{creds: vault.AWSCredentials{
						AccessKeyID: "PARENT", SecretAccessKey: "parent-secret", SessionToken: tc.parentToken,
					}}, nil
				},
				newSTSClient: func() scopedCredentialClient {
					if tc.parentToken == "" {
						t.Fatal("unexpected STS client for a long-term parent key")
					}
					return scopedIssuerFunc(func(context.Context, sts.SourceCredentials, sts.ScopeRequest) (sts.ScopedCredentials, error) {
						return tc.response, tc.requestErr
					})
				},
			}
			var stdout, stderr strings.Builder
			args := []string{"--cache", "--sts-region=us-east-1", "--scope-duration=1s"}
			rc := runWithDeps(args, baseEnv(), &stdout, &stderr, deps)
			if rc != 1 || stdout.Len() != 0 || store.saveInvoked || !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("got rc=%d stdout=%q stderr=%q saved=%t", rc, stdout.String(), stderr.String(), store.saveInvoked)
			}
		})
	}
}
