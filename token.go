package bedrocktoken

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
)

const (
	defaultExpiresInSeconds = 43200
	maxExpiresInSeconds     = 43200
	authPrefix              = "bedrock-api-key-"
	tokenVersion            = "&Version=1"
	serviceName             = "bedrock"
	defaultHost             = "bedrock.amazonaws.com"
	action                  = "CallWithBearerToken"
	emptyPayloadHash        = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// GetTokenConfig configures short-term Bedrock API token generation.
type GetTokenConfig struct {
	// Credentials used for SigV4 signing.
	Credentials aws.CredentialsProvider

	// Region embedded in the presigned URL (for example, "us-west-2").
	Region string

	// ExpiresInSeconds sets token lifetime up to 12 hours.
	// Zero uses the default of 12 hours.
	ExpiresInSeconds int

	// SigningTime overrides the signing timestamp. Intended for tests.
	SigningTime *time.Time
}

// TokenProviderConfig configures a reusable token provider.
// Unset fields fall back to the default AWS config loader.
type TokenProviderConfig struct {
	Profile          string
	Credentials      aws.CredentialsProvider
	Region           string
	ExpiresInSeconds int
	SigningTime      *time.Time

	// AssumeRoleTokenProvider supplies MFA codes for profiles that assume a role
	// with mfa_serial. Defaults to prompting on stdin via stscreds.StdinTokenProvider.
	AssumeRoleTokenProvider func() (string, error)
}

// GetToken generates a short-term Amazon Bedrock API bearer token.
func GetToken(ctx context.Context, cfg GetTokenConfig) (string, error) {
	if cfg.Credentials == nil {
		return "", errors.New("credentials provider is required")
	}
	if strings.TrimSpace(cfg.Region) == "" {
		return "", errors.New("region is required")
	}

	expiresInSeconds := resolveExpiresInSeconds(cfg.ExpiresInSeconds)
	if err := validateExpiresInSeconds(expiresInSeconds); err != nil {
		return "", err
	}

	return createToken(ctx, createTokenConfig{
		Credentials:      cfg.Credentials,
		Region:           cfg.Region,
		ExpiresInSeconds: expiresInSeconds,
		SigningTime:      cfg.SigningTime,
	})
}

// NewTokenProvider returns a function that generates tokens using the given config.
// When credentials or region are omitted, they are loaded from the default AWS config chain.
func NewTokenProvider(cfg TokenProviderConfig) func(context.Context) (string, error) {
	var resolved createTokenConfig

	return func(ctx context.Context) (string, error) {
		if resolved.Credentials == nil || resolved.Region == "" {
			loaded, err := loadCreateTokenConfig(ctx, cfg)
			if err != nil {
				return "", err
			}
			resolved = loaded
		}

		callCfg := resolved
		if cfg.SigningTime != nil {
			callCfg.SigningTime = cfg.SigningTime
		}

		return createToken(ctx, callCfg)
	}
}

type createTokenConfig struct {
	Credentials      aws.CredentialsProvider
	Region           string
	ExpiresInSeconds int
	SigningTime      *time.Time
}

func loadCreateTokenConfig(ctx context.Context, cfg TokenProviderConfig) (createTokenConfig, error) {
	expiresInSeconds := resolveExpiresInSeconds(cfg.ExpiresInSeconds)
	if err := validateExpiresInSeconds(expiresInSeconds); err != nil {
		return createTokenConfig{}, err
	}

	loaded := createTokenConfig{
		ExpiresInSeconds: expiresInSeconds,
		SigningTime:      cfg.SigningTime,
	}

	if cfg.Credentials != nil {
		loaded.Credentials = cfg.Credentials
	}
	if cfg.Region != "" {
		loaded.Region = cfg.Region
	}

	if loaded.Credentials != nil && loaded.Region != "" {
		return loaded, nil
	}

	var opts []func(*config.LoadOptions) error
	if cfg.Profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(cfg.Profile))
	}
	opts = append(opts, withAssumeRoleCredentialOptions(cfg.AssumeRoleTokenProvider)...)

	awsCfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return createTokenConfig{}, fmt.Errorf("load AWS config: %w", err)
	}

	if loaded.Credentials == nil {
		loaded.Credentials = awsCfg.Credentials
	}
	if loaded.Region == "" {
		loaded.Region = awsCfg.Region
	}
	if loaded.Region == "" {
		return createTokenConfig{}, errors.New("region is required")
	}

	return loaded, nil
}

func loadConfigOptions(cfg TokenProviderConfig) []func(*config.LoadOptions) error {
	return withAssumeRoleCredentialOptions(cfg.AssumeRoleTokenProvider)
}

func withAssumeRoleCredentialOptions(
	tokenProvider func() (string, error),
) []func(*config.LoadOptions) error {
	return []func(*config.LoadOptions) error{
		config.WithAssumeRoleCredentialOptions(func(o *stscreds.AssumeRoleOptions) {
			if tokenProvider != nil {
				o.TokenProvider = tokenProvider
				return
			}
			o.TokenProvider = stscreds.StdinTokenProvider
		}),
	}
}

func createToken(ctx context.Context, cfg createTokenConfig) (string, error) {
	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return "", fmt.Errorf("retrieve credentials: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+defaultHost+"/", nil)
	if err != nil {
		return "", fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Host", defaultHost)

	query := req.URL.Query()
	query.Set("Action", action)
	query.Set("X-Amz-Expires", strconv.Itoa(cfg.ExpiresInSeconds))
	req.URL.RawQuery = query.Encode()

	signingTime := time.Now().UTC()
	if cfg.SigningTime != nil {
		signingTime = cfg.SigningTime.UTC()
	}

	signer := v4.NewSigner()
	presignedURL, _, err := signer.PresignHTTP(
		ctx,
		creds,
		req,
		emptyPayloadHash,
		serviceName,
		cfg.Region,
		signingTime,
	)
	if err != nil {
		return "", fmt.Errorf("presign request: %w", err)
	}

	return encodeToken(presignedURL), nil
}

func encodeToken(presignedURL string) string {
	withoutProtocol := strings.TrimPrefix(presignedURL, "https://")
	withVersion := withoutProtocol + tokenVersion
	encoded := base64.StdEncoding.EncodeToString([]byte(withVersion))
	return authPrefix + encoded
}

func resolveExpiresInSeconds(expiresInSeconds int) int {
	if expiresInSeconds == 0 {
		return defaultExpiresInSeconds
	}
	return expiresInSeconds
}

func validateExpiresInSeconds(expiresInSeconds int) error {
	if expiresInSeconds <= 0 || expiresInSeconds > maxExpiresInSeconds {
		return fmt.Errorf(
			"expires in seconds must be in the range (0, %d]",
			maxExpiresInSeconds,
		)
	}
	return nil
}
