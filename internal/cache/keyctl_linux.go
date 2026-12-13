//go:build linux

package cache

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/byteness/keyring"
	"golang.org/x/sys/unix"
)

// Possessor permissions would allow a different UID inheriting a session
// keyring (for example through su) to read the cache. Grant access only to the
// owning UID, both on the named ring and on newly created credential keys.
const keyctlOwnerPermissions = uint32(0x003f0000)

func openOwnerKeyctl(cfg keyring.Config) (keyring.Keyring, error) {
	parent, err := keyring.GetKeyringIDForScope(cfg.KeyCtlScope)
	if err != nil {
		return nil, err
	}
	id, err := unix.KeyctlSearch(int(parent), "keyring", cfg.ServiceName, 0)
	if errors.Is(err, unix.ENOKEY) {
		// Stage in this worker's private process keyring. Creating secrets in
		// an inherited session ring would expose them to other possessors until
		// permissions were tightened.
		staging, err := unix.KeyctlGetKeyringID(unix.KEY_SPEC_PROCESS_KEYRING, true)
		if err != nil {
			return nil, err
		}
		id, err = unix.AddKey("keyring", cfg.ServiceName, nil, staging)
		if err != nil {
			return nil, err
		}
		if err := unix.KeyctlSetperm(id, keyctlOwnerPermissions); err != nil {
			_, _ = unix.KeyctlInt(unix.KEYCTL_UNLINK, id, staging, 0, 0)
			return nil, err
		}
		if _, err := unix.KeyctlInt(unix.KEYCTL_LINK, id, int(parent), 0, 0); err != nil {
			_, _ = unix.KeyctlInt(unix.KEYCTL_UNLINK, id, staging, 0, 0)
			return nil, err
		}
		if _, err := unix.KeyctlInt(unix.KEYCTL_UNLINK, id, staging, 0, 0); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	// Refuse a ring inherited from another UID. The kernel still enforces
	// ownership when permissions are changed, even if metadata races.
	description, err := unix.KeyctlString(unix.KEYCTL_DESCRIBE, id)
	if err != nil {
		return nil, err
	}
	fields := strings.SplitN(description, ";", 5)
	if len(fields) != 5 || fields[1] != strconv.Itoa(os.Getuid()) {
		return nil, errors.New("credential keyring belongs to another user")
	}
	if err := unix.KeyctlSetperm(id, keyctlOwnerPermissions); err != nil {
		return nil, fmt.Errorf("restrict credential keyring permissions: %w", err)
	}
	ring, err := keyring.Open(cfg)
	if err != nil {
		return nil, err
	}
	return &ownerKeyctlRing{Keyring: ring, id: id}, nil
}

type ownerKeyctlRing struct {
	keyring.Keyring
	id int
}

func (r *ownerKeyctlRing) Set(item keyring.Item) error {
	staging, err := unix.KeyctlGetKeyringID(unix.KEY_SPEC_PROCESS_KEYRING, true)
	if err != nil {
		return err
	}
	id, err := unix.AddKey("user", item.Key, item.Data, staging)
	if err != nil {
		return err
	}
	defer func() { _, _ = unix.KeyctlInt(unix.KEYCTL_UNLINK, id, staging, 0, 0) }()
	if err := unix.KeyctlSetperm(id, keyctlOwnerPermissions); err != nil {
		return err
	}
	_, err = unix.KeyctlInt(unix.KEYCTL_LINK, id, r.id, 0, 0)
	return err
}
