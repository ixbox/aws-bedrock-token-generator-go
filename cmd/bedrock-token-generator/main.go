package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	bedrocktoken "github.com/ixbox/aws-bedrock-token-generator-go"
)

var version = "dev"

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bedrock-token-generator", flag.ContinueOnError)
	fs.SetOutput(stderr)

	region := fs.String("region", "", "AWS region (default: from AWS config)")
	profile := fs.String("profile", "", "AWS shared config profile")
	expires := fs.Int("expires", 0, "Token expiry in seconds, max 43200 (default: 43200)")
	export := fs.Bool("export", false, "Print export AWS_BEARER_TOKEN_BEDROCK=... for shell use")
	mfaToken := fs.String("mfa-token", "", "MFA token code for profiles that assume a role with MFA")
	showVersion := fs.Bool("version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintln(stdout, version)
		return 0
	}

	ctx := context.Background()
	providerCfg := bedrocktoken.TokenProviderConfig{
		Profile:          *profile,
		Region:           *region,
		ExpiresInSeconds: *expires,
	}
	if *mfaToken != "" {
		token := *mfaToken
		providerCfg.AssumeRoleTokenProvider = func() (string, error) {
			return token, nil
		}
	}

	provideToken := bedrocktoken.NewTokenProvider(providerCfg)

	token, err := provideToken(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if *export {
		fmt.Fprintf(stdout, "export AWS_BEARER_TOKEN_BEDROCK=%s\n", shellQuote(token))
		return 0
	}

	fmt.Fprintln(stdout, token)
	return 0
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	if !strings.ContainsAny(value, " \t\n'\"\\$`!") {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}
