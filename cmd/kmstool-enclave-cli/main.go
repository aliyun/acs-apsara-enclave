// Copyright (c) 2026 Alibaba Group and its affiliates

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/aliyun/acs-apsara-enclave/sdk/kms"
)

const (
	version = "0.1.0"
)

// Global configuration
var (
	endpoint        string
	accessKeyID     string
	accessKeySecret string
	securityToken   string
	caCert          string
	proxyPort       uint // Vsock proxy port, default 8000
)

func main() {
	// Parse subcommand
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	command := os.Args[1]

	switch command {
	case "encrypt":
		runEncrypt(os.Args[2:])
	case "decrypt":
		runDecrypt(os.Args[2:])
	case "genkey", "generate-data-key":
		runGenerateDataKey(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("kmstool-enclave-cli version %s\n", version)
		os.Exit(0)
	case "help", "--help", "-h":
		printUsage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "Error: Unknown command '%s'\n\n", command)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `kmstool-enclave-cli - KMS tool for Alibaba Cloud Enclave

USAGE:
    kmstool-enclave-cli <command> [options]

COMMANDS:
    encrypt                Encrypt plaintext using KMS
    decrypt                Decrypt ciphertext using KMS
    genkey                 Generate a data key
    generate-data-key      Alias for genkey
    version                Print version information
    help                   Print this help message

EXAMPLES:
    # Encrypt plaintext
    kmstool-enclave-cli encrypt \
        --endpoint kms.cn-hangzhou.aliyuncs.com \
        --access-key-id <access-key-id> \
        --access-key-secret <access-key-secret> \
        --key-id <key-id> \
        --plaintext <base64-plaintext>

    # Decrypt ciphertext
    kmstool-enclave-cli decrypt \
        --endpoint kms.cn-hangzhou.aliyuncs.com \
        --access-key-id <access-key-id> \
        --access-key-secret <access-key-secret> \
        --ciphertext <base64-ciphertext>

    # Generate data key
    kmstool-enclave-cli genkey \
        --endpoint kms.cn-hangzhou.aliyuncs.com \
        --access-key-id <access-key-id> \
        --access-key-secret <access-key-secret> \
        --key-id <key-id> \
        --key-spec AES_256

    # With custom proxy port
    kmstool-enclave-cli decrypt \
        --endpoint kms.cn-hangzhou.aliyuncs.com \
        --access-key-id <access-key-id> \
        --access-key-secret <access-key-secret> \
        --proxy-port 9000 \
        --ciphertext <base64-ciphertext>

For more information on a specific command, run:
    kmstool-enclave-cli <command> --help
`)
}

func runEncrypt(args []string) {
	fs := flag.NewFlagSet("encrypt", flag.ExitOnError)
	keyID := fs.String("key-id", "", "KMS master key ID (required)")
	plaintext := fs.String("plaintext", "", "Base64-encoded plaintext (required)")

	parseCommonFlags(fs)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `USAGE:
    kmstool-enclave-cli encrypt [options]

OPTIONS:
    --key-id <key-id>             KMS master key ID (required)
    --plaintext <base64>          Base64-encoded plaintext (required)
    --endpoint <endpoint>         KMS service endpoint
    --access-key-id <id>          Access Key ID
    --access-key-secret <secret>  Access Key Secret
    --security-token <token>      Security Token (optional)
    --ca-cert <path>              CA certificate file path (PEM format, optional, for dedicated endpoint)
    --proxy-port <port>           Vsock proxy port (optional, default 8000)
    --help                        Print this help message

OUTPUT:
    CIPHERTEXT: <base64-encoded-ciphertext>
`)
	}

	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}

	// Validate required parameters
	if *keyID == "" {
		fmt.Fprintf(os.Stderr, "Error: --key-id is required\n")
		fs.Usage()
		os.Exit(1)
	}

	if *plaintext == "" {
		fmt.Fprintf(os.Stderr, "Error: --plaintext is required\n")
		fs.Usage()
		os.Exit(1)
	}

	// Validate configuration
	if err := validateConfig(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Create KMS client
	client, err := createKMSClient()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Failed to create KMS client: %v\n", err)
		os.Exit(1)
	}
	defer client.Close()

	// Build request
	req := &kms.EncryptRequest{
		KeyId:     *keyID,
		Plaintext: *plaintext, // Already Base64 string
	}

	// Call Encrypt
	resp, err := client.Encrypt(context.Background(), req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Encrypt failed: %v\n", err)
		os.Exit(1)
	}

	// Output ciphertext (already Base64 string from KMS)
	fmt.Printf("CIPHERTEXT: %s\n", resp.CiphertextBlob)

	os.Exit(0)
}

func runDecrypt(args []string) {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	ciphertext := fs.String("ciphertext", "", "Base64-encoded ciphertext (required)")

	parseCommonFlags(fs)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `USAGE:
    kmstool-enclave-cli decrypt [options]

OPTIONS:
    --ciphertext <base64>         Base64-encoded ciphertext (required)
    --endpoint <endpoint>         KMS service endpoint
    --access-key-id <id>          Access Key ID
    --access-key-secret <secret>  Access Key Secret
    --security-token <token>      Security Token (optional)
    --ca-cert <path>              CA certificate file path (PEM format, optional, for dedicated endpoint)
    --proxy-port <port>           Vsock proxy port (optional, default 8000)
    --help                        Print this help message

OUTPUT:
    PLAINTEXT: <base64-encoded-plaintext>
`)
	}

	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}

	// Validate required parameters
	if *ciphertext == "" {
		fmt.Fprintf(os.Stderr, "Error: --ciphertext is required\n")
		fs.Usage()
		os.Exit(1)
	}

	// Validate configuration
	if err := validateConfig(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Create KMS client
	client, err := createKMSClient()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Failed to create KMS client: %v\n", err)
		os.Exit(1)
	}
	defer client.Close()

	// Build request (ciphertext is already Base64 string).
	// Recipient/attestation binding is always enabled — this CLI only makes
	// sense from inside an enclave, where the binding is what makes the
	// returned plaintext safe to consume.
	req := &kms.DecryptRequest{
		CiphertextBlob: *ciphertext,
		UseRecipient:   true,
	}

	// Call Decrypt
	resp, err := client.Decrypt(context.Background(), req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Decrypt failed: %v\n", err)
		os.Exit(1)
	}

	// Output plaintext (already Base64 string from KMS)
	fmt.Printf("PLAINTEXT: %s\n", resp.Plaintext)

	os.Exit(0)
}

func runGenerateDataKey(args []string) {
	fs := flag.NewFlagSet("genkey", flag.ExitOnError)
	keyID := fs.String("key-id", "", "KMS master key ID (required)")
	keySpec := fs.String("key-spec", string(kms.KEY_SPEC_AES_256), "Data key spec: AES_256 or AES_128 (optional, default AES_256)")

	parseCommonFlags(fs)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `USAGE:
    kmstool-enclave-cli genkey [options]

OPTIONS:
    --key-id <key-id>             KMS master key ID (required)
    --key-spec <spec>             Data key spec: AES_256 or AES_128 (optional, default AES_256)
    --endpoint <endpoint>         KMS service endpoint
    --access-key-id <id>          Access Key ID
    --access-key-secret <secret>  Access Key Secret
    --security-token <token>      Security Token (optional)
    --ca-cert <path>              CA certificate file path (PEM format, optional, for dedicated endpoint)
    --proxy-port <port>           Vsock proxy port (optional, default 8000)
    --help                        Print this help message

OUTPUT:
    CIPHERTEXT: <base64-encoded-encrypted-key>
    PLAINTEXT: <base64-encoded-plaintext-key>
`)
	}

	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(1)
	}

	// Validate required parameters
	if *keyID == "" {
		fmt.Fprintf(os.Stderr, "Error: --key-id is required\n")
		fs.Usage()
		os.Exit(1)
	}

	// Validate key spec if provided
	var spec *kms.KeySpec
	if *keySpec != "" {
		s := kms.KeySpec(*keySpec)
		if s != kms.KEY_SPEC_AES_256 && s != kms.KEY_SPEC_AES_128 {
			fmt.Fprintf(os.Stderr, "Error: Invalid key-spec '%s'. Must be AES_256 or AES_128\n", *keySpec)
			os.Exit(1)
		}
		spec = &s
	}

	// Validate configuration
	if err := validateConfig(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Create KMS client
	client, err := createKMSClient()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Failed to create KMS client: %v\n", err)
		os.Exit(1)
	}
	defer client.Close()

	// Build request. Recipient/attestation binding is always enabled
	// (see runDecrypt for rationale).
	req := &kms.GenerateDataKeyRequest{
		KeyId:        *keyID,
		KeySpec:      spec,
		UseRecipient: true,
	}

	// Call GenerateDataKey
	resp, err := client.GenerateDataKey(context.Background(), req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: GenerateDataKey failed: %v\n", err)
		os.Exit(1)
	}

	// Output ciphertext and plaintext (already Base64 strings from KMS)
	fmt.Printf("CIPHERTEXT: %s\n", resp.CiphertextBlob)
	fmt.Printf("PLAINTEXT: %s\n", resp.Plaintext)

	os.Exit(0)
}

func parseCommonFlags(fs *flag.FlagSet) {
	fs.StringVar(&endpoint, "endpoint", "", "KMS service endpoint")
	fs.StringVar(&accessKeyID, "access-key-id", "", "Access Key ID")
	fs.StringVar(&accessKeySecret, "access-key-secret", "", "Access Key Secret")
	fs.StringVar(&securityToken, "security-token", "", "Security Token")
	fs.StringVar(&caCert, "ca-cert", "", "CA certificate file path (PEM format)")
	fs.UintVar(&proxyPort, "proxy-port", 8000, "Vsock proxy port")
}

func validateConfig() error {
	if endpoint == "" {
		return fmt.Errorf("KMS endpoint is required (--endpoint)")
	}
	if accessKeyID == "" {
		return fmt.Errorf("Access Key ID is required (--access-key-id)")
	}
	if accessKeySecret == "" {
		return fmt.Errorf("Access Key Secret is required (--access-key-secret)")
	}
	if proxyPort == 0 {
		return fmt.Errorf("Vsock proxy port must be greater than 0 (--proxy-port)")
	}
	return nil
}

func createKMSClient() (kms.Client, error) {
	config := &kms.ClientConfig{
		Endpoint:        endpoint,
		AccessKeyID:     accessKeyID,
		AccessKeySecret: accessKeySecret,
		ProxyPort:       uint32(proxyPort),
	}

	if securityToken != "" {
		config.SecurityToken = &securityToken
	}

	if caCert != "" {
		config.CACert = &caCert
	}

	return kms.NewClient(config)
}
