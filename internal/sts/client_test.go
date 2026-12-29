package sts

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var testSource = SourceCredentials{
	AccessKeyID:     "PARENTKEY",
	SecretAccessKey: "parent-secret",
	SessionToken:    "parent-session-token",
}

func TestGetScopedCredentials(t *testing.T) {
	t.Setenv("AWS_PROFILE", "unavailable-profile")
	t.Setenv("AWS_ACCESS_KEY_ID", "WRONGKEY")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wrong-secret")
	t.Setenv("AWS_REGION", "us-west-2")
	const policy = `{"Version":"2012-10-17","Statement":[]}`
	for _, tc := range []struct {
		name         string
		policy       string
		duration     int32
		durationForm string
	}{
		{name: "policy and duration", policy: policy, duration: 900, durationForm: "900"},
		{name: "policy only", policy: policy},
		{name: "duration only", duration: 1, durationForm: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Errorf("parse signed request: %v", err)
				}
				expected := map[string]string{
					"Action":                   "GetScopedCredentials",
					"Version":                  "2011-06-15",
					"ScopedSessionDescription": "task audit",
					"Policy":                   tc.policy,
					"DurationSeconds":          tc.durationForm,
				}
				for key, want := range expected {
					if r.Form.Get(key) != want || (want == "" && r.Form.Has(key)) {
						t.Errorf("form %s = %q, want %q", key, r.Form[key], want)
					}
				}
				auth := r.Header.Get("Authorization")
				if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=PARENTKEY/") || !strings.Contains(auth, "/us-east-1/sts/aws4_request") {
					t.Error("expected request signed with the Vault access key and configured region")
				}
				if r.Header.Get("X-Amz-Security-Token") != testSource.SessionToken {
					t.Error("expected Vault session token in signed request")
				}
				w.Header().Set("Content-Type", "text/xml")
				_, _ = io.WriteString(w, `<GetScopedCredentialsResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
<GetScopedCredentialsResult><Credentials><AccessKeyId>CHILDKEY</AccessKeyId><SecretAccessKey>child-secret</SecretAccessKey>
<SessionToken>child-token</SessionToken><Expiration>2099-02-24T20:00:00.123Z</Expiration></Credentials>
</GetScopedCredentialsResult></GetScopedCredentialsResponse>`)
			}))
			defer server.Close()
			creds, err := NewClient().GetScopedCredentials(t.Context(), testSource, ScopeRequest{
				Region: "us-east-1", Endpoint: server.URL, Policy: tc.policy, DurationSeconds: tc.duration, Description: "task audit",
			})
			want := ScopedCredentials{
				AccessKeyID: "CHILDKEY", SecretAccessKey: "child-secret", SessionToken: "child-token",
				Expiration: time.Date(2099, 2, 24, 20, 0, 0, 123*int(time.Millisecond), time.UTC),
			}
			if err != nil || !creds.Expiration.Equal(want.Expiration) || creds.AccessKeyID != want.AccessKeyID ||
				creds.SecretAccessKey != want.SecretAccessKey || creds.SessionToken != want.SessionToken {
				t.Fatalf("unexpected scoped response: %+v, %v", creds, err)
			}
		})
	}
}

func TestGetScopedCredentialsSanitizesAPIErrors(t *testing.T) {
	for _, tc := range []struct{ code, message string }{
		{"AccessDenied", "allow sts:GetScopedCredentials"},
		{"InsufficientSessionLifetime", "shorten --scope-duration"},
		{"MalformedPolicyDocument", "check the IAM policy document"},
		{"PackedPolicyTooLarge", "reduce the scope policy"},
		{"InvalidAction", "check that the endpoint is regional"},
		{"InvalidSubjectCredentials", "check the Vault role"},
		{"UnrecognizedError", "GetScopedCredentials request failed"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/xml")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprintf(w, "<ErrorResponse><Error><Code>%s</Code><Message>sensitive-value</Message></Error></ErrorResponse>", tc.code)
			}))
			defer server.Close()
			_, err := NewClient().GetScopedCredentials(t.Context(), testSource, ScopeRequest{
				Region: "us-east-1", Endpoint: server.URL, DurationSeconds: 60,
			})
			if err == nil || !strings.Contains(err.Error(), tc.message) || strings.Contains(err.Error(), "sensitive-value") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestGetScopedCredentialsRejectsRedirects(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("STS request followed redirect")
	}))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	_, err := NewClient().GetScopedCredentials(t.Context(), testSource, ScopeRequest{
		Region: "us-east-1", Endpoint: server.URL, DurationSeconds: 60,
	})
	if err == nil {
		t.Fatal("expected redirect to fail")
	}
}
