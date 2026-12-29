package vault

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type redirectOrigin struct {
	scheme string
	host   string
	port   uint64
}

// RedirectOrigins contains the operator's explicitly trusted HTTPS origins.
type RedirectOrigins map[redirectOrigin]struct{}

func ParseRedirectOrigins(value string) (RedirectOrigins, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	origins := make(RedirectOrigins)
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		u, err := url.Parse(entry)
		if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" ||
			(u.EscapedPath() != "" && u.EscapedPath() != "/") || u.RawQuery != "" ||
			u.ForceQuery || strings.Contains(entry, "#") {
			return nil, errors.New("VAULTCREDS_VAULT_REDIRECT_ORIGINS requires comma-separated HTTPS origins without paths, userinfo, queries, or fragments")
		}
		origin, ok := originOf(u)
		if !ok {
			return nil, errors.New("VAULTCREDS_VAULT_REDIRECT_ORIGINS contains an invalid host or port")
		}
		origins[origin] = struct{}{}
	}
	return origins, nil
}

func originOf(u *url.URL) (redirectOrigin, bool) {
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.String()
	} else {
		host = strings.ToLower(host)
	}
	origin := redirectOrigin{scheme: u.Scheme, host: host, port: 80}
	if origin.host == "" || strings.HasSuffix(u.Host, ":") {
		return redirectOrigin{}, false
	}
	if u.Scheme == "https" {
		origin.port = 443
	}
	if p := u.Port(); p != "" {
		port, err := strconv.ParseUint(p, 10, 16)
		if err != nil || port == 0 {
			return redirectOrigin{}, false
		}
		origin.port = port
	}
	return origin, true
}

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
