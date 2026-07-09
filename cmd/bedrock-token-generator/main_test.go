package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestRun_printsVersion(t *testing.T) {
	stdout := new(bytes.Buffer)
	stderr := new(bytes.Buffer)

	code := runCLI([]string{"--version"}, stdout, stderr)
	if code != 0 {
		t.Fatalf("runCLI() = %d, stderr = %q", code, stderr.String())
	}

	if strings.TrimSpace(stdout.String()) == "" {
		t.Fatal("expected version output")
	}
}

func TestRun_printsToken(t *testing.T) {
	if os.Getenv("AWS_ACCESS_KEY_ID") == "" || os.Getenv("AWS_SECRET_ACCESS_KEY") == "" {
		t.Skip("AWS credentials not configured")
	}

	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = os.Getenv("AWS_DEFAULT_REGION")
	}
	if region == "" {
		t.Skip("AWS region not configured")
	}

	stdout := new(bytes.Buffer)
	stderr := new(bytes.Buffer)

	code := runCLI([]string{"--region", region}, stdout, stderr)
	if code != 0 {
		t.Fatalf("run() = %d, stderr = %q", code, stderr.String())
	}

	token := strings.TrimSpace(stdout.String())
	if !strings.HasPrefix(token, "bedrock-api-key-") {
		t.Fatalf("token = %q, want bedrock-api-key- prefix", token)
	}
}

func TestShellQuote(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want string
	}{
		{in: "plain-token", want: "plain-token"},
		{in: "", want: "''"},
		{in: "has space", want: "'has space'"},
		{in: "has'quote", want: "'has'\\''quote'"},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			if got := shellQuote(tt.in); got != tt.want {
				t.Fatalf("shellQuote(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
