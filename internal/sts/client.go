package sts

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssts "github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

type SourceCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

type ScopeRequest struct {
	Region          string
	Endpoint        string
	Policy          string
	DurationSeconds int32
	Description     string
}

func (r ScopeRequest) Enabled() bool {
	return r.Policy != "" || r.DurationSeconds != 0
}

type ScopedCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
}

type Client struct {
	httpClient *http.Client
}

func NewClient() *Client {
	return &Client{httpClient: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

var regionPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)+-[0-9]+$`)

func ValidateTarget(region, endpoint string) error {
	if len(region) > 63 || !regionPattern.MatchString(region) {
		return errors.New("scoping requires a regional STS signing region (set --sts-region or AWS_REGION)")
	}
	if endpoint == "" {
		return nil
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" ||
		u.ForceQuery || strings.Contains(endpoint, "#") || u.Opaque != "" {
		return errors.New("STS endpoint must be an absolute URL without userinfo, query, or fragment")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "sts.amazonaws.com" {
		return errors.New("scoping requires a regional STS endpoint")
	}
	if u.Scheme == "https" {
		return nil
	}
	ip, _ := netip.ParseAddr(host)
	if u.Scheme == "http" && ip.Unmap().IsLoopback() {
		return nil
	}
	return errors.New("STS endpoint requires HTTPS except for loopback test servers")
}

func (c *Client) GetScopedCredentials(ctx context.Context, source SourceCredentials, request ScopeRequest) (ScopedCredentials, error) {
	if source.AccessKeyID == "" || source.SecretAccessKey == "" || source.SessionToken == "" {
		return ScopedCredentials{}, errors.New("scoping requires temporary AWS credentials from Vault")
	}
	if err := ValidateTarget(request.Region, request.Endpoint); err != nil {
		return ScopedCredentials{}, err
	}
	// Use only the parent session supplied by Vault. Loading the SDK's default
	// configuration could invoke this same credential_process recursively.
	options := awssts.Options{
		Region:     request.Region,
		HTTPClient: c.httpClient,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{
				AccessKeyID:     source.AccessKeyID,
				SecretAccessKey: source.SecretAccessKey,
				SessionToken:    source.SessionToken,
			}, nil
		}),
	}
	if request.Endpoint != "" {
		options.BaseEndpoint = aws.String(request.Endpoint)
	}

	input := &awssts.GetScopedCredentialsInput{}
	if request.Policy != "" {
		input.Policy = aws.String(request.Policy)
	}
	if request.DurationSeconds != 0 {
		input.DurationSeconds = aws.Int32(request.DurationSeconds)
	}
	if request.Description != "" {
		input.ScopedSessionDescription = aws.String(request.Description)
	}

	resp, err := awssts.New(options).GetScopedCredentials(ctx, input)
	if err != nil {
		return ScopedCredentials{}, requestError(err)
	}
	if resp.Credentials == nil {
		return ScopedCredentials{}, errors.New("STS response did not include scoped credentials")
	}
	creds := resp.Credentials
	return ScopedCredentials{
		AccessKeyID:     aws.ToString(creds.AccessKeyId),
		SecretAccessKey: aws.ToString(creds.SecretAccessKey),
		SessionToken:    aws.ToString(creds.SessionToken),
		Expiration:      aws.ToTime(creds.Expiration),
	}, nil
}

func requestError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return errors.New("STS request canceled or timed out")
	}
	// Error messages may include policy contents, request details or credentials.
	// Only fixed messages are safe for credential_process stderr.
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "AccessDenied", "AccessDeniedException":
			return errors.New("access denied: allow sts:GetScopedCredentials in the effective permissions of the Vault-issued session")
		case "InsufficientSessionLifetime":
			return errors.New("requested duration exceeds the parent session lifetime: shorten --scope-duration or increase the Vault STS TTL")
		case "MalformedPolicyDocument":
			return errors.New("STS rejected the scope policy: check the IAM policy document")
		case "PackedPolicyTooLarge":
			return errors.New("STS session token is too large: reduce the scope policy or parent session policy and tags")
		case "InvalidAction", "InvalidActionException", "RegionDisabled", "RegionDisabledException":
			return errors.New("STS operation unavailable: check that the endpoint is regional and STS is enabled for that region")
		case "InvalidSubjectCredentials", "ExpiredToken", "ExpiredTokenException":
			return errors.New("STS rejected the Vault-issued session: check the Vault role and session lifetime")
		}
	}
	return errors.New("GetScopedCredentials request failed")
}
