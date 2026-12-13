//go:build !linux && !darwin

package cache

import "github.com/byteness/keyring"

func prepareKeyringAccess() error { return nil }

func openNonInteractiveKeyring(cfg keyring.Config) (keyring.Keyring, error) {
	return keyring.Open(cfg)
}
