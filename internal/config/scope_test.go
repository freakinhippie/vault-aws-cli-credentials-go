package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadScopePrecedence(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	const policy = "{\n  \"Statement\": []\n}\n"
	if err := os.WriteFile(policyPath, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.toml")
	config := "vault_addr=https://vault.example\nrole=parent\nscope_down_policy=unreadable.json\n" +
		"scope_duration=60\nscope_description=file description\nsts_region=us-east-1\nsts_endpoint=https://file.example\n"
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	env := []string{
		"VAULTCREDS_CONFIG=" + configPath,
		"VAULTCREDS_SCOPE_DOWN_POLICY=" + policyPath,
		"VAULTCREDS_SCOPE_DURATION=2m",
		"VAULTCREDS_SCOPE_DESCRIPTION=env description",
		"VAULTCREDS_STS_REGION=us-west-1",
		"VAULTCREDS_STS_ENDPOINT=https://env.example",
		"AWS_REGION=us-east-2",
		"AWS_DEFAULT_REGION=us-west-2",
	}
	cfg, err := Load([]string{"--scope-duration=15m", "--sts-endpoint=https://flag.example", "--validate-config"}, env)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ValidateOnly || cfg.Scope.Policy != policy || cfg.Scope.DurationSeconds != 900 ||
		cfg.Scope.Description != "env description" || cfg.Scope.Region != "us-west-1" || cfg.Scope.Endpoint != "https://flag.example" {
		t.Fatalf("unexpected config: %+v", cfg.Scope)
	}
	cfg, err = Load([]string{"--scope-down-policy=" + policyPath}, []string{"VAULTCREDS_CONFIG=" + configPath, "AWS_REGION=us-east-2"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Scope.Policy != policy || cfg.Scope.Region != "us-east-1" || cfg.Scope.DurationSeconds != 60 ||
		cfg.Scope.Description != "file description" || cfg.Scope.Endpoint != "https://file.example" {
		t.Fatalf("unexpected config: %+v", cfg.Scope)
	}
}

func TestLoadScopeRegionFallback(t *testing.T) {
	for _, tc := range []struct {
		name, flag, region, fallback, want string
	}{
		{name: "flag", flag: "--sts-region=us-west-2", region: "us-east-1", fallback: "us-east-2", want: "us-west-2"},
		{name: "region", region: "us-east-1", fallback: "us-east-2", want: "us-east-1"},
		{name: "default region", fallback: "eusc-de-east-1", want: "eusc-de-east-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--scope-duration=36h"}
			if tc.flag != "" {
				args = append(args, tc.flag)
			}
			cfg, err := Load(args, []string{
				"VAULT_ADDR=https://vault.example", "VAULTCREDS_ROLE=parent", "AWS_REGION=" + tc.region, "AWS_DEFAULT_REGION=" + tc.fallback,
			})
			if err != nil || cfg.Scope.Region != tc.want || cfg.Scope.DurationSeconds != 129600 {
				t.Fatalf("unexpected scope: %+v, %v", cfg.Scope, err)
			}
		})
	}
}

func TestLoadScopeValidation(t *testing.T) {
	dir := t.TempDir()
	policyPath := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return "--scope-down-policy=" + path
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{name: "missing region", args: []string{"--scope-duration=1s"}, want: "signing region"},
		{name: "global region", args: []string{"--scope-duration=1s", "--sts-region=aws-global"}, want: "signing region"},
		{name: "global endpoint", args: []string{"--scope-duration=1s", "--sts-endpoint=https://STS.AMAZONAWS.COM."}, want: "regional STS endpoint"},
		{name: "endpoint userinfo", args: []string{"--scope-duration=1s", "--sts-endpoint=https://secret@sts.example"}, want: "without userinfo"},
		{name: "endpoint query", args: []string{"--scope-duration=1s", "--sts-endpoint=https://sts.example?query=secret"}, want: "without userinfo"},
		{name: "endpoint HTTP", args: []string{"--scope-duration=1s", "--sts-endpoint=http://sts.example"}, want: "requires HTTPS"},
		{name: "description without scope", args: []string{"--scope-description=task"}, want: "requires a scope"},
		{name: "short description", args: []string{"--scope-duration=1s", "--scope-description=x"}, want: "2 to 256"},
		{name: "long description", args: []string{"--scope-duration=1s", "--scope-description=" + strings.Repeat("x", 257)}, want: "2 to 256"},
		{name: "description control character", args: []string{"--scope-duration=1s", "--scope-description=x\x1by"}, want: "characters allowed"},
		{name: "empty duration flag", args: []string{"--scope-duration="}, want: "requires a duration"},
		{name: "zero duration", args: []string{"--scope-duration=0s"}, want: "whole seconds"},
		{name: "fractional duration", args: []string{"--scope-duration=1.5s"}, want: "whole seconds"},
		{name: "large duration", args: []string{"--scope-duration=36h1s"}, want: "whole seconds"},
		{name: "empty policy flag", args: []string{"--scope-down-policy="}, want: "requires a non-empty"},
		{name: "missing policy file", args: []string{"--scope-down-policy=" + filepath.Join(dir, "missing")}, want: "access scope policy"},
		{name: "policy directory", args: []string{"--scope-down-policy=" + dir}, want: "regular file"},
		{name: "empty policy", args: []string{policyPath("empty", "")}, want: "1 to 2048"},
		{name: "oversized policy", args: []string{policyPath("large", "{}"+strings.Repeat(" ", 2047))}, want: "1 to 2048"},
		{name: "invalid Unicode", args: []string{policyPath("unicode", `{"name":"☃"}`)}, want: "characters allowed"},
		{name: "invalid JSON", args: []string{policyPath("invalid", "{oops}")}, want: "valid JSON object"},
		{name: "scalar JSON", args: []string{policyPath("scalar", "null")}, want: "valid JSON object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--sts-region=us-east-1"}
			if tc.name == "missing region" {
				args = nil
			}
			_, err := Load(append(args, tc.args...), []string{"VAULT_ADDR=https://vault.example", "VAULTCREDS_ROLE=parent"})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
}

func TestScopeSettingsInOtherModes(t *testing.T) {
	for _, mode := range []string{"--version", "--cache-list"} {
		cfg, err := Load([]string{mode, "--scope-duration=invalid", "--scope-down-policy=missing"}, nil)
		if err != nil || cfg.Scope.Enabled() {
			t.Fatalf("%s excluded credential settings: %+v, %v", mode, cfg.Scope, err)
		}
	}
	env := []string{"VAULT_ADDR=https://vault.example", "VAULTCREDS_ROLE=parent"}
	cfg, err := Load([]string{"--sts-region=us-east-1", "--sts-endpoint=https://sts.example"}, env)
	if err != nil || cfg.Scope.Enabled() {
		t.Fatalf("region and endpoint alone enabled scoping: %+v, %v", cfg.Scope, err)
	}
	_, err = Load([]string{"--validate-config", "--scope-duration=invalid", "--sts-region=us-east-1"}, env)
	if err == nil {
		t.Fatal("validate config should check configured scope")
	}
}
