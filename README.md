# aws-bedrock-token-generator-go

A Go library and CLI for generating **short-term Amazon Bedrock API bearer tokens**.

AWS does not provide a CLI command for short-term Bedrock API keys. They must be created client-side from your current AWS credentials using SigV4 presigning. This project does that in Go, similar to the official libraries for [Python](https://github.com/aws/aws-bedrock-token-generator-python), [JavaScript](https://github.com/aws/aws-bedrock-token-generator-js), and [Java](https://github.com/aws/aws-bedrock-token-generator-java).

## Features

- Generate short-term Bedrock bearer tokens from the default AWS credential chain
- CLI for shell scripts and local workflows
- Go library for use in applications
- MFA support for AWS profiles that assume a role with `mfa_serial`
- Cross-platform binaries via GitHub Releases

## Installation

### Homebrew

```bash
brew tap ixbox/tap https://github.com/ixbox/homebrew-tap
brew install bedrock-token-generator
```

### Go

```bash
go install github.com/ixbox/aws-bedrock-token-generator-go/cmd/bedrock-token-generator@latest
```

### Prebuilt binaries

Download the archive for your platform from [GitHub Releases](https://github.com/ixbox/aws-bedrock-token-generator-go/releases).

## CLI usage

Generate a token using your default AWS credentials and region:

```bash
bedrock-token-generator
```

Common options:

```bash
# Specify region and profile
bedrock-token-generator --region ap-northeast-1 --profile my-profile

# Custom expiry in seconds (max 43200)
bedrock-token-generator --expires 3600

# Shell export format
eval "$(bedrock-token-generator --export --region ap-northeast-1)"

# MFA code for profiles that require it
bedrock-token-generator --mfa-token 123456

# Print version
bedrock-token-generator --version
```

Use the token with Bedrock or Bedrock Mantle:

```bash
export AWS_BEARER_TOKEN_BEDROCK="$(bedrock-token-generator --region us-west-2)"

curl -H "Authorization: Bearer $AWS_BEARER_TOKEN_BEDROCK" \
  https://bedrock-runtime.us-west-2.amazonaws.com/...
```

## Library usage

```go
package main

import (
	"context"
	"fmt"
	"log"

	bedrocktoken "github.com/ixbox/aws-bedrock-token-generator-go"
)

func main() {
	ctx := context.Background()

	// Use the default AWS credential chain
	provideToken := bedrocktoken.NewTokenProvider(bedrocktoken.TokenProviderConfig{
		Region: "ap-northeast-1",
	})

	token, err := provideToken(ctx)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(token)
}
```

With explicit credentials:

```go
token, err := bedrocktoken.GetToken(ctx, bedrocktoken.GetTokenConfig{
	Credentials: myCredentialsProvider,
	Region:      "us-west-2",
	ExpiresInSeconds: 3600,
})
```

## Token format

Tokens follow this format:

```text
bedrock-api-key-<base64-encoded-presigned-url>&Version=1
```

- **Prefix**: `bedrock-api-key-`
- **Payload**: Base64-encoded presigned URL (without the `https://` prefix)
- **Version**: `&Version=1`

## Expiration

A token is valid for the **shortest** of:

- the requested expiry (default: 12 hours, max: 12 hours)
- the remaining lifetime of the underlying AWS credentials

Tokens cannot be refreshed. Generate a new one when it expires.

## Prerequisites

- AWS credentials with permission to use Amazon Bedrock
- An AWS region where Bedrock is available

### AWS IAM Identity Center (SSO)

If your profile uses AWS SSO, sign in **before** generating a token. This tool reads credentials from the same default chain as the AWS CLI and does not run `sso login` for you.

```bash
aws sso login --profile my-sso-profile
bedrock-token-generator --profile my-sso-profile --region ap-northeast-1
```

With `AWS_PROFILE`:

```bash
export AWS_PROFILE=my-sso-profile
aws sso login
bedrock-token-generator --region ap-northeast-1
```

If the SSO session has expired, run `aws sso login` again. The Bedrock token lifetime is also limited by the remaining SSO session duration.

### MFA assume-role profiles

For profiles that assume a role with `mfa_serial`, the CLI prompts for an MFA code by default, or you can pass `--mfa-token`.

## Development

```bash
git clone https://github.com/ixbox/aws-bedrock-token-generator-go.git
cd aws-bedrock-token-generator-go

go test ./...
go build -o bin/bedrock-token-generator ./cmd/bedrock-token-generator
```

## Related documentation

- [Generate an Amazon Bedrock API key](https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys-generate.html)
- [API keys overview](https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html)
