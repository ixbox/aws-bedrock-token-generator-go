package bedrocktoken

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
)

func TestValidateExpiresInSeconds(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		expires int
		wantErr bool
	}{
		{name: "default max", expires: maxExpiresInSeconds},
		{name: "one second", expires: 1},
		{name: "zero is invalid", expires: 0, wantErr: true},
		{name: "negative is invalid", expires: -1, wantErr: true},
		{name: "over max is invalid", expires: maxExpiresInSeconds + 1, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateExpiresInSeconds(tt.expires)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateExpiresInSeconds(%d) error = %v, wantErr %v", tt.expires, err, tt.wantErr)
			}
		})
	}
}

func TestEncodeToken(t *testing.T) {
	t.Parallel()

	presignedURL := "https://bedrock.amazonaws.com/?Action=CallWithBearerToken&X-Amz-Signature=test"
	token := encodeToken(presignedURL)

	if !strings.HasPrefix(token, authPrefix) {
		t.Fatalf("token prefix = %q, want prefix %q", token, authPrefix)
	}

	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(token, authPrefix))
	if err != nil {
		t.Fatalf("decode token: %v", err)
	}

	decodedStr := string(decoded)
	if strings.Contains(decodedStr, "https://") {
		t.Fatalf("decoded token must not include protocol, got %q", decodedStr)
	}
	if !strings.Contains(decodedStr, "bedrock.amazonaws.com") {
		t.Fatalf("decoded token missing host, got %q", decodedStr)
	}
	if !strings.Contains(decodedStr, "Action=CallWithBearerToken") {
		t.Fatalf("decoded token missing action, got %q", decodedStr)
	}
	if !strings.HasSuffix(decodedStr, tokenVersion) {
		t.Fatalf("decoded token suffix = %q, want suffix %q", decodedStr, tokenVersion)
	}
}

func TestGetToken_generatesValidFormat(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	signingTime := time.Date(2025, 7, 15, 5, 0, 0, 0, time.UTC)

	token, err := GetToken(ctx, GetTokenConfig{
		Credentials: credentials.NewStaticCredentialsProvider(
			"AKIAIOSFODNN7EXAMPLE",
			"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			"",
		),
		Region:           "us-west-2",
		ExpiresInSeconds: 3600,
		SigningTime:      &signingTime,
	})
	if err != nil {
		t.Fatalf("GetToken() error = %v", err)
	}

	if !strings.HasPrefix(token, authPrefix) {
		t.Fatalf("token prefix = %q, want prefix %q", token, authPrefix)
	}

	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(token, authPrefix))
	if err != nil {
		t.Fatalf("decode token: %v", err)
	}

	decodedStr := string(decoded)
	if !strings.Contains(decodedStr, "X-Amz-Expires=3600") {
		t.Fatalf("decoded token missing expiry, got %q", decodedStr)
	}
	if !strings.Contains(decodedStr, "us-west-2") {
		t.Fatalf("decoded token missing region, got %q", decodedStr)
	}
}

func TestGetToken_rejectsInvalidExpiry(t *testing.T) {
	t.Parallel()

	_, err := GetToken(context.Background(), GetTokenConfig{
		Credentials: credentials.NewStaticCredentialsProvider(
			"AKIAIOSFODNN7EXAMPLE",
			"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			"",
		),
		Region:           "us-west-2",
		ExpiresInSeconds: maxExpiresInSeconds + 1,
	})
	if err == nil {
		t.Fatal("GetToken() expected error for expiry over max")
	}
}

func TestNewTokenProvider_usesProvidedCredentials(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	signingTime := time.Date(2025, 7, 15, 5, 0, 0, 0, time.UTC)
	staticCreds := credentials.NewStaticCredentialsProvider(
		"AKIAIOSFODNN7EXAMPLE",
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"",
	)

	provideToken := NewTokenProvider(TokenProviderConfig{
		Credentials:      staticCreds,
		Region:           "us-east-1",
		ExpiresInSeconds: 7200,
		SigningTime:      &signingTime,
	})

	token, err := provideToken(ctx)
	if err != nil {
		t.Fatalf("provideToken() error = %v", err)
	}

	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(token, authPrefix))
	if err != nil {
		t.Fatalf("decode token: %v", err)
	}

	decodedStr := string(decoded)
	if !strings.Contains(decodedStr, "us-east-1") {
		t.Fatalf("decoded token missing region, got %q", decodedStr)
	}
	if !strings.Contains(decodedStr, "X-Amz-Expires=7200") {
		t.Fatalf("decoded token missing expiry, got %q", decodedStr)
	}
}

func TestResolveExpiresInSeconds(t *testing.T) {
	t.Parallel()

	if got := resolveExpiresInSeconds(0); got != defaultExpiresInSeconds {
		t.Fatalf("resolveExpiresInSeconds(0) = %d, want %d", got, defaultExpiresInSeconds)
	}
	if got := resolveExpiresInSeconds(1800); got != 1800 {
		t.Fatalf("resolveExpiresInSeconds(1800) = %d, want 1800", got)
	}
}

func TestGetToken_requiresCredentialsAndRegion(t *testing.T) {
	t.Parallel()

	_, err := GetToken(context.Background(), GetTokenConfig{
		Credentials: nil,
		Region:      "us-west-2",
	})
	if err == nil {
		t.Fatal("expected error when credentials provider is nil")
	}

	_, err = GetToken(context.Background(), GetTokenConfig{
		Credentials: credentials.NewStaticCredentialsProvider("id", "secret", ""),
		Region:      "",
	})
	if err == nil {
		t.Fatal("expected error when region is empty")
	}
}

func TestGetToken_withSessionToken(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	signingTime := time.Date(2025, 7, 15, 5, 0, 0, 0, time.UTC)

	token, err := GetToken(ctx, GetTokenConfig{
		Credentials: credentials.NewStaticCredentialsProvider(
			"AKIAIOSFODNN7EXAMPLE",
			"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			"session-token",
		),
		Region:           "us-west-2",
		ExpiresInSeconds: 3600,
		SigningTime:      &signingTime,
	})
	if err != nil {
		t.Fatalf("GetToken() error = %v", err)
	}

	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(token, authPrefix))
	if err != nil {
		t.Fatalf("decode token: %v", err)
	}

	if !strings.Contains(string(decoded), "X-Amz-Security-Token=session-token") {
		t.Fatalf("decoded token missing session token, got %q", string(decoded))
	}
}

func TestNewTokenProvider_usesAssumeRoleTokenProvider(t *testing.T) {
	t.Parallel()

	providerCfg := TokenProviderConfig{
		AssumeRoleTokenProvider: func() (string, error) {
			return "123456", nil
		},
	}

	opts := loadConfigOptions(providerCfg)
	if len(opts) == 0 {
		t.Fatal("expected load config options")
	}

	loadOpts := config.LoadOptions{}
	for _, opt := range opts {
		if err := opt(&loadOpts); err != nil {
			t.Fatalf("apply load option: %v", err)
		}
	}

	if loadOpts.AssumeRoleCredentialOptions == nil {
		t.Fatal("expected assume role credential options")
	}

	assumeRoleOpts := stscreds.AssumeRoleOptions{
		SerialNumber: aws.String("arn:aws:iam::123456789012:mfa/device"),
	}
	loadOpts.AssumeRoleCredentialOptions(&assumeRoleOpts)

	if assumeRoleOpts.TokenProvider == nil {
		t.Fatal("expected token provider to be set")
	}

	token, err := assumeRoleOpts.TokenProvider()
	if err != nil {
		t.Fatalf("token provider error: %v", err)
	}
	if token != "123456" {
		t.Fatalf("token = %q, want 123456", token)
	}
}

func TestGetTokenConfig_usesStaticCredentials(t *testing.T) {
	t.Parallel()

	cfg := GetTokenConfig{
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{
				AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
				SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			}, nil
		}),
		Region: "ap-northeast-1",
	}

	if cfg.Credentials == nil {
		t.Fatal("expected credentials provider")
	}
	if cfg.Region != "ap-northeast-1" {
		t.Fatalf("region = %q, want ap-northeast-1", cfg.Region)
	}
}
