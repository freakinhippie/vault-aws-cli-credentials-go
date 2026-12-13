package vault

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRejectUnsafeAddressesAndCredentialPaths(t *testing.T) {
	t.Parallel()
	for _, addr := range []string{"vault.example", "//vault.example", "file:///tmp/token", "https://", "https://user:PRIVATE_SECRET@vault.example", "https://vault.example/?token=PRIVATE_SECRET", "https://vault.example/#PRIVATE_SECRET", "https://vault.example/?"} {
		_, err := NewClient(ClientConfig{Addr: addr, Token: "T"})
		if err == nil || strings.Contains(err.Error(), "PRIVATE_SECRET") {
			t.Fatalf("unsafe address was accepted or leaked: %v", err)
		}
	}
	for _, fields := range [][3]string{{"aws/../sys", "role", "sts"}, {"aws//team", "role", "sts"}, {"aws", "..", "sts"}, {"aws", "../role", "sts"}, {"aws", `..\role`, "sts"}, {"aws", "role", "../token"}} {
		client := &Client{}
		if _, err := client.GetAWSCredentials(t.Context(), fields[0], fields[1], fields[2], ""); err == nil {
			t.Fatal("unsafe credential path accepted")
		}
	}
}

func TestVaultErrorMessagesCannotEchoCredentials(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		`{"errors":["PRIVATE_TOKEN PRIVATE_SECRET\u001b[31m"]}`,
		`{"data":{"secret_key":"PRIVATE_SECRET"},"lease_duration":"PRIVATE_TOKEN"}`,
	} {
		client := &Client{addr: "https://vault.example", now: time.Now, httpClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 403, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		})}}
		if _, err := client.GetAWSCredentials(t.Context(), "aws", "role", "sts", ""); err == nil || strings.Contains(err.Error(), "PRIVATE_") || strings.ContainsRune(err.Error(), '\x1b') {
			t.Fatalf("unsafe error: %v", err)
		}
	}
}

func TestCredentialLeaseMustBeUsable(t *testing.T) {
	t.Parallel()
	for _, lease := range []int64{-1, 0, 1, 1<<63 - 1} {
		start := time.Now()
		clockCalls := 0
		client := &Client{addr: "https://vault.example", now: func() time.Time {
			clockCalls++
			if clockCalls > 1 {
				return start.Add(2 * time.Second)
			}
			return start
		}, httpClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body := fmt.Sprintf(`{"lease_duration":%d,"data":{"access_key":"A","secret_key":"S","security_token":"T"}}`, lease)
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		})}}
		if _, err := client.GetAWSCredentials(t.Context(), "aws", "role", "sts", ""); err == nil {
			t.Fatalf("accepted unusable lease %d", lease)
		}
	}
}

func TestCustomCAReplacesSystemTrustAndPrecedesCAPath(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "ca.pem")
	writeTestCertificateTo(t, path)
	cfg, err := newTLSConfig(path, filepath.Join(t.TempDir(), "missing"), false)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RootCAs == nil || len(cfg.RootCAs.Subjects()) != 1 {
		t.Fatal("custom CA did not replace system roots")
	}
}

func TestCAPathRejectsDirectoryCycle(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Symlink(dir, filepath.Join(dir, "cycle")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := newTLSConfig("", dir, false); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected directory cycle rejection: %v", err)
	}
}

func TestTLSClientCertificateAndServerName(t *testing.T) {
	t.Parallel()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "audit-test-ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"vault.internal"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, caTemplate, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, kind string, der []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	caPath := write("ca.pem", "CERTIFICATE", caDER)
	certPath := write("client.pem", "CERTIFICATE", leafDER)
	keyPath := write("client.key", "PRIVATE KEY", privateDER)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("X-Vault-Token") != "T" {
			t.Error("missing authenticated TLS or Vault token")
		}
		io.WriteString(w, `{"lease_duration":3600,"data":{"access_key":"A","secret_key":"S"}}`)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	cfg := ClientConfig{Addr: server.URL, Token: "T", CACertPath: caPath, TLSServerName: "vault.internal", ClientCertPath: certPath, ClientKeyPath: keyPath}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetAWSCredentials(t.Context(), "aws", "role", "sts", ""); err != nil {
		t.Fatal(err)
	}
	cfg.TLSServerName = "wrong.internal"
	client, err = NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetAWSCredentials(t.Context(), "aws", "role", "sts", ""); err == nil {
		t.Fatal("TLS hostname mismatch accepted")
	}
	cfg.ClientKeyPath = ""
	if _, err := NewClient(cfg); err == nil {
		t.Fatal("accepted incomplete mTLS configuration")
	}
}
