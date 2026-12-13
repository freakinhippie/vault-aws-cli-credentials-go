package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/freakinhippie/vault-aws-cli-credentials-go/internal/sts"
)

const maxScopePolicyChars = 2048

var (
	scopePolicyChars      = regexp.MustCompile(`^[\t\n\r\x{20}-\x{FF}]+$`)
	scopeDescriptionChars = regexp.MustCompile(`^[\t\n\r\x{20}-\x{7E}\x{A1}-\x{FF}]{2,256}$`)
)

func loadScope(policyPath, duration string, scope sts.ScopeRequest) (sts.ScopeRequest, error) {
	if policyPath == "" && duration == "" {
		if scope.Description != "" {
			return sts.ScopeRequest{}, errors.New("scope description requires a scope policy or duration")
		}
		return sts.ScopeRequest{}, nil
	}

	if err := sts.ValidateTarget(scope.Region, scope.Endpoint); err != nil {
		return sts.ScopeRequest{}, err
	}
	if scope.Description != "" && !scopeDescriptionChars.MatchString(scope.Description) {
		return sts.ScopeRequest{}, errors.New("scope description must contain 2 to 256 characters allowed by AWS STS")
	}
	if duration != "" {
		d, err := parseClientTimeout(strings.TrimSpace(duration))
		if err != nil || d < time.Second || d > 36*time.Hour || d%time.Second != 0 {
			return sts.ScopeRequest{}, errors.New("scope duration must be 1 to 129600 whole seconds")
		}
		scope.DurationSeconds = int32(d / time.Second)
	}
	if policyPath != "" {
		policy, err := readScopePolicy(policyPath)
		if err != nil {
			return sts.ScopeRequest{}, err
		}
		scope.Policy = policy
	}
	return scope, nil
}

func readScopePolicy(path string) (string, error) {
	path, err := expandHome(path)
	if err != nil {
		return "", errors.New("could not expand scope policy file path")
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", errors.New("could not access scope policy file")
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("scope policy must be a regular file")
	}
	// #nosec G304 -- The user selects the scope policy file through configuration.
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("could not open scope policy file")
	}
	defer f.Close()

	// The allowed character set takes at most two UTF-8 bytes per character.
	data, err := io.ReadAll(io.LimitReader(f, 2*maxScopePolicyChars+1))
	if err != nil {
		return "", errors.New("could not read scope policy file")
	}
	if !utf8.Valid(data) || utf8.RuneCount(data) > maxScopePolicyChars || !scopePolicyChars.Match(data) {
		return "", errors.New("scope policy must contain 1 to 2048 characters allowed by AWS STS")
	}
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) || !json.Valid(data) {
		return "", errors.New("scope policy must be a valid JSON object")
	}
	return string(data), nil
}
