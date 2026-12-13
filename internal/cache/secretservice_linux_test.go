//go:build linux

package cache

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/byteness/keyring"
	"github.com/godbus/dbus/v5"
)

type fakeSecretObject struct {
	call     func(string, ...interface{}) *dbus.Call
	property func(string) (dbus.Variant, error)
}

func (o fakeSecretObject) Call(method string, _ dbus.Flags, args ...interface{}) *dbus.Call {
	return o.call(method, args...)
}
func (o fakeSecretObject) GetProperty(name string) (dbus.Variant, error) { return o.property(name) }

// The fake explicitly rejects every method that could display a prompt. It
// also checks the legacy format so existing encrypted entries remain purgeable.
func TestSecretServiceUnattendedOperations(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"normal", "created collection", "alternate collection", "locked collection", "locked item", "create collection prompt", "create item prompt", "delete prompt", "corrupt", "missing", "bus failure"} {
		t.Run(mode, func(t *testing.T) {
			itemPath := dbus.ObjectPath("/item/one")
			stored := keyring.Item{Key: "key", Data: []byte("test-secret")}
			data, _ := json.Marshal(stored)
			ring := &secretServiceRing{}
			ring.object = func(path dbus.ObjectPath) secretObject {
				return fakeSecretObject{
					property: func(name string) (dbus.Variant, error) {
						if mode == "bus failure" {
							return dbus.Variant{}, errors.New("bus unavailable")
						}
						switch name {
						case "org.freedesktop.Secret.Service.Collections":
							if mode == "create collection prompt" || mode == "created collection" {
								return dbus.MakeVariant([]dbus.ObjectPath{}), nil
							}
							if mode == "alternate collection" {
								return dbus.MakeVariant([]dbus.ObjectPath{"/collection/alternate"}), nil
							}
							return dbus.MakeVariant([]dbus.ObjectPath{secretCollectionPath}), nil
						case "org.freedesktop.Secret.Collection.Label":
							return dbus.MakeVariant(serviceName), nil
						case "org.freedesktop.Secret.Collection.Locked":
							return dbus.MakeVariant(mode == "locked collection"), nil
						case "org.freedesktop.Secret.Item.Locked":
							return dbus.MakeVariant(mode == "locked item"), nil
						case "org.freedesktop.Secret.Collection.Items":
							return dbus.MakeVariant([]dbus.ObjectPath{itemPath}), nil
						case "org.freedesktop.Secret.Item.Attributes":
							return dbus.MakeVariant(map[string]string{"profile": "key"}), nil
						default:
							t.Fatalf("unexpected property %s", name)
							return dbus.Variant{}, nil
						}
					},
					call: func(method string, args ...interface{}) *dbus.Call {
						prompt := dbus.ObjectPath("/")
						switch method {
						case "org.freedesktop.Secret.Service.CreateCollection":
							if mode == "created collection" {
								return &dbus.Call{Body: []interface{}{dbus.ObjectPath("/collection/new"), dbus.ObjectPath("/")}}
							}
							return &dbus.Call{Body: []interface{}{dbus.ObjectPath("/"), dbus.ObjectPath("/prompt/setup")}}
						case "org.freedesktop.Secret.Service.OpenSession":
							return &dbus.Call{Body: []interface{}{dbus.MakeVariant(""), dbus.ObjectPath("/session/one")}}
						case "org.freedesktop.Secret.Collection.SearchItems":
							if mode == "missing" {
								return &dbus.Call{Body: []interface{}{[]dbus.ObjectPath{}}}
							}
							return &dbus.Call{Body: []interface{}{[]dbus.ObjectPath{itemPath}}}
						case "org.freedesktop.Secret.Item.GetSecret":
							if mode == "corrupt" {
								data = []byte("not-json")
							}
							return &dbus.Call{Body: []interface{}{dbusSecret{Session: ring.session, Value: data}}}
						case "org.freedesktop.Secret.Collection.CreateItem":
							secret := args[1].(dbusSecret)
							var item keyring.Item
							if err := json.Unmarshal(secret.Value, &item); err != nil || string(item.Data) != "test-secret" {
								t.Fatal("incompatible secret serialization")
							}
							if mode == "create item prompt" {
								prompt = "/prompt/write"
							}
							return &dbus.Call{Body: []interface{}{itemPath, prompt}}
						case "org.freedesktop.Secret.Item.Delete":
							if mode == "delete prompt" {
								prompt = "/prompt/delete"
							}
							return &dbus.Call{Body: []interface{}{prompt}}
						default:
							t.Fatalf("forbidden D-Bus method %s on %s", method, path)
							return &dbus.Call{Err: errors.New("forbidden method")}
						}
					},
				}
			}
			if err := ring.open(); err != nil {
				if mode != "locked collection" && mode != "create collection prompt" && mode != "bus failure" {
					t.Fatal(err)
				}
				return
			} else if mode == "locked collection" || mode == "create collection prompt" || mode == "bus failure" {
				t.Fatal("accepted inaccessible collection")
			}
			got, err := ring.Get("key")
			if mode == "locked item" || mode == "corrupt" || mode == "missing" {
				if err == nil || strings.Contains(err.Error(), "test-secret") {
					t.Fatal("expected safe read error")
				}
			} else if err != nil || string(got.Data) != "test-secret" {
				t.Fatalf("read: %v", err)
			}
			if err := ring.Set(stored); (err != nil) != (mode == "create item prompt") {
				t.Fatalf("write: %v", err)
			}
			keys, err := ring.Keys()
			if err != nil || len(keys) != 1 || keys[0] != "key" {
				t.Fatalf("keys=%v err=%v", keys, err)
			}
			if err := ring.Remove("key"); (err != nil) != (mode == "delete prompt" || mode == "missing") {
				t.Fatalf("remove: %v", err)
			}
		})
	}
}
