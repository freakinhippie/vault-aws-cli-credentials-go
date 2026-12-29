//go:build darwin

package cache

/*
#cgo LDFLAGS: -framework Security
#include <Security/Security.h>
*/
import "C"

import (
	"errors"

	"github.com/byteness/keyring"
)

// This process-global setting applies only to the disposable cache worker.
// A locked keychain or an ACL requiring consent must fail without opening UI.
func prepareKeyringAccess() error {
	if C.SecKeychainSetUserInteractionAllowed(C.Boolean(0)) != C.errSecSuccess {
		return errors.New("disable Keychain interaction failed")
	}
	return nil
}

func openNonInteractiveKeyring(cfg keyring.Config) (keyring.Keyring, error) {
	return keyring.Open(cfg)
}
