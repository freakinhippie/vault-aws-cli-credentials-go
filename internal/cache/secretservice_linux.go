//go:build linux

package cache

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/byteness/keyring"
	"github.com/godbus/dbus/v5"
)

const secretServiceName = "org.freedesktop.secrets"
const secretCollectionPath = dbus.ObjectPath("/org/freedesktop/secrets/collection/vaultcreds")

// secretObject is the subset needed for unattended Secret Service access.
// No code in this adapter invokes Unlock or Prompt.
type secretObject interface {
	Call(string, dbus.Flags, ...interface{}) *dbus.Call
	GetProperty(string) (dbus.Variant, error)
}

type secretServiceRing struct {
	object     func(dbus.ObjectPath) secretObject
	session    dbus.ObjectPath
	collection dbus.ObjectPath
}

type dbusSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

func openSecretService() (keyring.Keyring, error) {
	conn, err := dbus.SessionBus()
	if err != nil {
		return nil, err
	}
	ring := &secretServiceRing{object: func(path dbus.ObjectPath) secretObject {
		return conn.Object(secretServiceName, path)
	}}
	return ring, ring.open()
}

func (r *secretServiceRing) open() error {
	service := r.object("/org/freedesktop/secrets")
	collections, err := service.GetProperty("org.freedesktop.Secret.Service.Collections")
	if err != nil {
		return err
	}
	var paths []dbus.ObjectPath
	if err := collections.Store(&paths); err != nil {
		return err
	}
	for _, path := range paths {
		if path == secretCollectionPath {
			r.collection = path
			break
		}
	}
	// Providers may choose their own object path for the dedicated collection.
	if r.collection == "" {
		for _, path := range paths {
			label, err := r.object(path).GetProperty("org.freedesktop.Secret.Collection.Label")
			if err != nil {
				return err
			}
			if label.Value() == serviceName {
				r.collection = path
				break
			}
		}
	}
	if r.collection == "" {
		var path, prompt dbus.ObjectPath
		properties := map[string]dbus.Variant{"org.freedesktop.Secret.Collection.Label": dbus.MakeVariant(serviceName)}
		if err := service.Call("org.freedesktop.Secret.Service.CreateCollection", 0, properties, "").Store(&path, &prompt); err != nil {
			return err
		}
		if prompt != "/" || path == "/" || !path.IsValid() {
			return errors.New("Secret Service collection requires interactive setup")
		}
		r.collection = path
	}
	if err := r.unlocked(r.collection, "Collection"); err != nil {
		return err
	}
	var output dbus.Variant
	return service.Call("org.freedesktop.Secret.Service.OpenSession", 0, "plain", dbus.MakeVariant("")).Store(&output, &r.session)
}

func (r *secretServiceRing) unlocked(path dbus.ObjectPath, kind string) error {
	value, err := r.object(path).GetProperty("org.freedesktop.Secret." + kind + ".Locked")
	if err != nil {
		return err
	}
	var locked bool
	if err := value.Store(&locked); err != nil {
		return err
	}
	if locked {
		return errors.New("Secret Service cache is locked; interactive unlocking is disabled")
	}
	return nil
}

func (r *secretServiceRing) search(key string) ([]dbus.ObjectPath, error) {
	if err := r.unlocked(r.collection, "Collection"); err != nil {
		return nil, err
	}
	var paths []dbus.ObjectPath
	err := r.object(r.collection).Call("org.freedesktop.Secret.Collection.SearchItems", 0, map[string]string{"profile": key}).Store(&paths)
	return paths, err
}

func (r *secretServiceRing) Get(key string) (keyring.Item, error) {
	paths, err := r.search(key)
	if err != nil {
		return keyring.Item{}, err
	}
	if len(paths) == 0 {
		return keyring.Item{}, keyring.ErrKeyNotFound
	}
	if err := r.unlocked(paths[0], "Item"); err != nil {
		return keyring.Item{}, err
	}
	var secret dbusSecret
	if err := r.object(paths[0]).Call("org.freedesktop.Secret.Item.GetSecret", 0, r.session).Store(&secret); err != nil {
		return keyring.Item{}, err
	}
	var item keyring.Item
	if err := json.Unmarshal(secret.Value, &item); err != nil {
		return keyring.Item{}, errors.New("invalid Secret Service cache item")
	}
	return item, nil
}

func (r *secretServiceRing) Set(item keyring.Item) error {
	if err := r.unlocked(r.collection, "Collection"); err != nil {
		return err
	}
	// Keep the existing keyring library's on-disk format and attributes.
	// #nosec G117 -- Serialized credentials go only to the OS Secret Service.
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	properties := map[string]dbus.Variant{
		"org.freedesktop.Secret.Item.Label":      dbus.MakeVariant(item.Key),
		"org.freedesktop.Secret.Item.Attributes": dbus.MakeVariant(map[string]string{"profile": item.Key}),
	}
	secret := dbusSecret{Session: r.session, Parameters: []byte{}, Value: data, ContentType: "application/json"}
	var path, prompt dbus.ObjectPath
	if err := r.object(r.collection).Call("org.freedesktop.Secret.Collection.CreateItem", 0, properties, secret, true).Store(&path, &prompt); err != nil {
		return err
	}
	if prompt != "/" {
		return errors.New("Secret Service cache write requires interaction")
	}
	return nil
}

func (r *secretServiceRing) Remove(key string) error {
	paths, err := r.search(key)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		return keyring.ErrKeyNotFound
	}
	for _, path := range paths {
		var prompt dbus.ObjectPath
		if err := r.object(path).Call("org.freedesktop.Secret.Item.Delete", 0).Store(&prompt); err != nil {
			return err
		}
		if prompt != "/" {
			return errors.New("Secret Service cache deletion requires interaction")
		}
	}
	return nil
}

func (r *secretServiceRing) Keys() ([]string, error) {
	if err := r.unlocked(r.collection, "Collection"); err != nil {
		return nil, err
	}
	items, err := r.object(r.collection).GetProperty("org.freedesktop.Secret.Collection.Items")
	if err != nil {
		return nil, err
	}
	var paths []dbus.ObjectPath
	if err := items.Store(&paths); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(paths))
	for _, path := range paths {
		value, err := r.object(path).GetProperty("org.freedesktop.Secret.Item.Attributes")
		if err != nil {
			return nil, err
		}
		var attributes map[string]string
		if err := value.Store(&attributes); err != nil {
			return nil, err
		}
		if key := attributes["profile"]; key != "" {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

func (*secretServiceRing) GetMetadata(string) (keyring.Metadata, error) {
	return keyring.Metadata{}, keyring.ErrMetadataNotSupported
}

func prepareKeyringAccess() error { return nil }

func openNonInteractiveKeyring(cfg keyring.Config) (keyring.Keyring, error) {
	if len(cfg.AllowedBackends) == 1 && cfg.AllowedBackends[0] == keyring.KeyCtlBackend {
		return openOwnerKeyctl(cfg)
	}
	if len(cfg.AllowedBackends) == 1 && cfg.AllowedBackends[0] == keyring.SecretServiceBackend {
		ring, err := openSecretService()
		if err != nil {
			return nil, fmt.Errorf("open unattended Secret Service cache: %w", err)
		}
		return ring, nil
	}
	return keyring.Open(cfg)
}
