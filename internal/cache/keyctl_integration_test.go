//go:build integration && linux

package cache

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/byteness/keyring"
	"golang.org/x/sys/unix"
)

func TestKeyctlWorker(t *testing.T) {
	if len(os.Args) < 2 || os.Args[len(os.Args)-1] != "keyctl-worker" {
		return
	}
	availableBackends = func() []keyring.BackendType { return []keyring.BackendType{keyring.KeyCtlBackend} }
	os.Exit(RunWorker(os.Stdin, os.Stdout))
}

func TestKeyctlScopesSharedAcrossProcesses(t *testing.T) {
	for _, scope := range []string{"session", "user", "usersession"} {
		t.Run(scope, func(t *testing.T) {
			s, err := NewProcessStore(t.Context(), scope)
			if err != nil {
				t.Fatal(err)
			}
			s.args = []string{"-test.run=^TestKeyctlWorker$", "--", "keyctl-worker"}
			key := fmt.Sprintf("test-keyctl-%d-%d", os.Getpid(), time.Now().UnixNano())
			if _, _, err := s.Load(key); err != nil {
				if os.Getenv("VAULTCREDS_KEYCTL_REQUIRE") == "1" {
					t.Fatal(err)
				}
				t.Skipf("kernel keyring unavailable: %v", err)
			}
			expiration := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			if err := s.Save(key, CachedCredentials{AccessKeyID: "AKIA_TEST", SecretAccessKey: "TEST_SECRET", Expiration: &expiration}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				s.ctx = ctx
				if _, err := s.PurgeKeys([]string{key}); err != nil {
					t.Error(err)
				}
			})
			credentials, found, err := s.Load(key)
			if err != nil || !found || credentials.SecretAccessKey != "TEST_SECRET" {
				t.Fatalf("cross-process cache load: found=%v err=%v", found, err)
			}
			credentials.SecretAccessKey = "REFRESHED_SECRET"
			if err := s.Save(key, credentials); err != nil {
				t.Fatal(err)
			}
			credentials, found, err = s.Load(key)
			if err != nil || !found || credentials.SecretAccessKey != "REFRESHED_SECRET" {
				t.Fatalf("refreshed cache load: found=%v err=%v", found, err)
			}
			parent, err := keyring.GetKeyringIDForScope(scope)
			if err != nil {
				t.Fatal(err)
			}
			ringID, err := unix.KeyctlSearch(int(parent), "keyring", serviceName, 0)
			if err != nil {
				t.Fatal(err)
			}
			keyID, err := unix.KeyctlSearch(ringID, "user", key, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range []int{ringID, keyID} {
				description, err := unix.KeyctlString(unix.KEYCTL_DESCRIBE, id)
				if err != nil {
					t.Fatal(err)
				}
				fields := strings.SplitN(description, ";", 5)
				if len(fields) != 5 || fields[1] != strconv.Itoa(os.Getuid()) || fields[3] != "003f0000" {
					t.Fatalf("cache keyring/key does not restrict access to the owning UID: %q", description)
				}
			}
		})
	}
}
