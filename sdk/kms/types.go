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

// Package kms provides Alibaba Cloud KMS access from inside an enclave,
// using vTPM attestation as proof for the Recipient parameter.
// It is designed to be C-binding friendly for future multi-language support.
package kms

import (
	"context"
	"crypto/rsa"
	"time"

	"github.com/aliyun/acs-apsara-enclave/sdk/attest"
)

// ----------------- KMS API types -----------------
// KeySpec data key specification
type KeySpec string

const (
	KEY_SPEC_AES_256 KeySpec = "AES_256" // KeySpecAES256 AES 256-bit key
	KEY_SPEC_AES_128 KeySpec = "AES_128" // KeySpecAES128 AES 128-bit key
)

type KeyEncryptionAlgorithm string

const (
	KEY_ENC_ALG_RSAES_OAEP_SHA_256 KeyEncryptionAlgorithm = "RSAES_OAEP_SHA_256"
)

type DigestAlgorithm string

const (
	DIGEST_ALG_SHA_256 DigestAlgorithm = "sha256"
)

const (
	AttestationTTL = 12 * 3600 // Attestation validity period (12 hours)
)

type ExtendUserData struct {
	Aud       string          `json:"aud"`       // Fixed audience value "kms"
	Iat       int64           `json:"iat"`       // Issuance time (Unix timestamp, seconds)
	Exp       int64           `json:"exp"`       // Expiration time (Unix timestamp, seconds)
	Ver       string          `json:"ver"`       // Version of the ExtendUserData
	DigestAlg DigestAlgorithm `json:"digestAlg"` // Digest algorithm of the ExtendUserData
	PubKey    string          `json:"pubKey"`    // Base64-encoded SPKI format public key (supports RSA2048)
}

// AttestationDocument attestation document structure
// This extends TPM QuoteReport with ExtendUserData field
type AttestationDocument struct {
	attest.QuoteReport        // Embed TPM QuoteReport
	ExtendUserData  string `json:"extendUserData"` // Base64-encoded ExtendUserData JSON
}

type Recipient struct {
	AttestationDocument    string                 `json:"AttestationDocument"`    // Base64-encoded attestation document (JSON string)
	KeyEncryptionAlgorithm KeyEncryptionAlgorithm `json:"KeyEncryptionAlgorithm"` // key encryption algorithm, currently only supports RSAES_OAEP_SHA_256

	// boundPublicKey is the RSA public key sealed into the AttestationDocument.
	// Unexported and excluded from JSON; used internally to verify that the
	// private key used to decrypt CiphertextForRecipient matches the key the
	// attestation was issued for.
	boundPublicKey *rsa.PublicKey `json:"-"`
}

type GenerateDataKeyRequest struct {
	KeyId             string
	KeySpec           *KeySpec // Optional: mutually exclusive with NumberOfBytes
	NumberOfBytes     *int32   // Optional: mutually exclusive with KeySpec
	EncryptionContext map[string]string
	// UseRecipient enables the attestation-based Recipient mechanism for
	// Enclave environments. When true, the client generates a fresh RSA key
	// pair, seals its public key into a TPM attestation document, sends it
	// to KMS as the Recipient parameter, and unwraps the returned
	// CiphertextForRecipient locally. The plaintext field is then populated
	// with the unwrapped, base64-encoded plaintext.
	UseRecipient bool
}

// GenerateDataKeyResponse generate data key response
type GenerateDataKeyResponse struct {
	KeyVersionId   string `json:"KeyVersionId"`
	KeyId          string `json:"KeyId"`
	CiphertextBlob string `json:"CiphertextBlob"`
	RequestId      string `json:"RequestId"`
	Plaintext      string `json:"Plaintext"` // Base64-encoded plaintext
	// CiphertextForRecipient plaintext encrypted with Recipient's public key (optional, base64-encoded)
	// Only present when Recipient was provided in request
	CiphertextForRecipient string `json:"CiphertextForRecipient,omitempty"`
}

type EncryptRequest struct {
	KeyId             string
	Plaintext         string // Base64-encoded plaintext
	EncryptionContext map[string]string
}

type EncryptResponse struct {
	KeyVersionId   string `json:"KeyVersionId"`
	KeyId          string `json:"KeyId"`
	RequestId      string `json:"RequestId"`
	CiphertextBlob string `json:"CiphertextBlob"` // Base64-encoded ciphertext
}

type DecryptRequest struct {
	CiphertextBlob    string
	EncryptionContext map[string]string
	// UseRecipient — see GenerateDataKeyRequest.UseRecipient.
	UseRecipient bool
}

type DecryptResponse struct {
	KeyVersionId string `json:"KeyVersionId"`
	KeyId        string `json:"KeyId"`
	RequestId    string `json:"RequestId"`
	Plaintext    string `json:"Plaintext"` // Base64-encoded plaintext
	// CiphertextForRecipient plaintext encrypted with Recipient's public key (optional, base64-encoded)
	// Only present when Recipient was provided in request
	CiphertextForRecipient string `json:"CiphertextForRecipient,omitempty"`
}

type GenerateRandomRequest struct {
	Length int32
}

type GenerateRandomResponse struct {
	Random    []byte `json:"Random"`
	RequestId string `json:"RequestId"`
	// CiphertextForRecipient random bytes encrypted with Recipient's public key (optional, base64-encoded)
	// Only present when Recipient was provided in request
	CiphertextForRecipient string `json:"CiphertextForRecipient,omitempty"`
}

// ----------------- KMS OpenAPI Client types -----------------
// ClientConfig KMS client configuration
type ClientConfig struct {
	// Endpoint KMS service endpoint (e.g., kms.cn-hangzhou.aliyuncs.com or dedicated endpoint)
	Endpoint string
	// AccessKeyID Alibaba Cloud AccessKey ID
	AccessKeyID string
	// AccessKeySecret Alibaba Cloud AccessKey Secret
	AccessKeySecret string
	// SecurityToken temporary security token (optional)
	SecurityToken *string
	// CACert CA certificate file path (for dedicated endpoint, optional)
	CACert *string
	// HTTPTimeout HTTP request timeout
	HTTPTimeout time.Duration
	// ProxyPort vsock proxy port
	// In Enclave environment, KMS requests will be forwarded to parent VM's proxy through vsock
	ProxyPort uint32
}

// Client KMS client interface
type Client interface {
	// Encrypt encrypts plaintext
	Encrypt(ctx context.Context, req *EncryptRequest) (*EncryptResponse, error)
	// Decrypt decrypts ciphertext
	Decrypt(ctx context.Context, req *DecryptRequest) (*DecryptResponse, error)
	// GenerateDataKey generates data key
	GenerateDataKey(ctx context.Context, req *GenerateDataKeyRequest) (*GenerateDataKeyResponse, error)
	// GenerateRandom generates random bytes
	GenerateRandom(ctx context.Context, req *GenerateRandomRequest) (*GenerateRandomResponse, error)
	// Close closes the client
	Close() error
}

// ----------------- KMS Enclave Error codes -----------------
const (
	// ErrCodeInvalidArgument invalid argument
	ErrCodeInvalidArgument = "InvalidArgument"
	// ErrCodeAttestationFailed attestation failed
	ErrCodeAttestationFailed = "AttestationFailed"
	// ErrCodeDecryptionFailed decryption failed
	ErrCodeDecryptionFailed = "DecryptionFailed"
	// ErrCodeKMSAPIError KMS API error
	ErrCodeKMSAPIError = "KMSAPIError"
)

// KMSError KMS error type
type KMSError struct {
	Code    string
	Message string
	Err     error
}

func (e *KMSError) Error() string {
	if e.Err != nil {
		return e.Code + ": " + e.Message + " (" + e.Err.Error() + ")"
	}
	return e.Code + ": " + e.Message
}

func (e *KMSError) Unwrap() error {
	return e.Err
}

// NewError creates KMS error
func NewError(code, message string, err error) *KMSError {
	return &KMSError{
		Code:    code,
		Message: message,
		Err:     err,
	}
}
