package vault

import (
	"errors"
	"net/url"
	"strings"
)

// ValidateAddress rejects URL components that can change the intended API path
// or disclose embedded credentials in HTTP diagnostics. HTTP remains supported
// for local Vault agents and development servers, matching the Vault CLI.
func ValidateAddress(addr string) error {
	u, err := url.Parse(addr)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return errors.New("vault address must be an absolute HTTP(S) URL without userinfo, query, or fragment")
	}
	return nil
}

// ValidateCredentialPath keeps requests within the selected AWS mount/endpoint.
// Escaping alone is insufficient because HTTP proxies may decode path separators.
func ValidateCredentialPath(mount, role, credentialType string) error {
	if strings.ContainsAny(mount+role, "\\\x00\r\n") || strings.Contains(role, "/") || role == "" || role == "." || role == ".." {
		return errors.New("invalid vault credential role or mount path")
	}
	for _, segment := range strings.Split(mount, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return errors.New("vault mount must contain non-empty path segments without traversal")
		}
	}
	if credentialType != "sts" && credentialType != "creds" {
		return errors.New("vault credential type must be sts or creds")
	}
	return nil
}
