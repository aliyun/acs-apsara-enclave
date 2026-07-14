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

package kms

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/alibabacloud-go/darabonba-openapi/v2/client"
	openapiutil "github.com/alibabacloud-go/darabonba-openapi/v2/models"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/alibabacloud-go/tea/tea"
)

const (
	kmsAPIVersion = "2016-01-20" // KMS API Version
	// defaultTimeout covers connect+read for one KMS call. Real-world latency
	// over vsock + parent socat + public Internet TLS handshake is usually a
	// few hundred ms; cold paths can spike. 10s leaves enough headroom while
	// still failing fast on dead endpoints.
	defaultTimeout = 10 * time.Second
)

// openapiCaller is the slice of the Aliyun OpenAPI client that kms uses.
// Production wires up *client.Client (which already implements this signature);
// tests inject fakes via newKMSClientForTest in tests.
type openapiCaller interface {
	CallApi(params *openapiutil.Params, request *openapiutil.OpenApiRequest, runtime *dara.RuntimeOptions) (map[string]interface{}, error)
}

// kmsClient implements KMS client
type kmsClient struct {
	config  *ClientConfig
	openapi openapiCaller
}

// NewClient creates KMS client.
//
// The supplied *ClientConfig is treated as read-only; the client makes an
// internal copy and applies defaults to that copy, so the caller's struct
// is never mutated.
func NewClient(config *ClientConfig) (Client, error) {
	if config == nil {
		return nil, NewError(ErrCodeInvalidArgument, "ClientConfig is nil", nil)
	}

	// Validate required parameters
	if config.Endpoint == "" {
		return nil, NewError(ErrCodeInvalidArgument, "Endpoint is required", nil)
	}

	if config.AccessKeyID == "" {
		return nil, NewError(ErrCodeInvalidArgument, "AccessKeyID is required", nil)
	}

	if config.AccessKeySecret == "" {
		return nil, NewError(ErrCodeInvalidArgument, "AccessKeySecret is required", nil)
	}

	// Work on a private copy so callers may safely reuse the struct.
	cfg := *config
	if cfg.HTTPTimeout == 0 {
		cfg.HTTPTimeout = defaultTimeout
	}
	config = &cfg

	// Create OpenAPI client config
	openapiConfig := &openapiutil.Config{
		AccessKeyId:     tea.String(config.AccessKeyID),
		AccessKeySecret: tea.String(config.AccessKeySecret),
		Endpoint:        tea.String(config.Endpoint),
		ConnectTimeout:  tea.Int(int(config.HTTPTimeout.Milliseconds())),
		ReadTimeout:     tea.Int(int(config.HTTPTimeout.Milliseconds()) * 2),
	}

	if config.SecurityToken != nil {
		openapiConfig.SecurityToken = tea.String(*config.SecurityToken)
	}

	// Configure custom CA if provided
	if config.CACert != nil && *config.CACert != "" {
		// Read CA certificate file
		caCertContent, err := os.ReadFile(*config.CACert)
		if err != nil {
			return nil, NewError(ErrCodeInvalidArgument, fmt.Sprintf("Failed to read CA certificate file: %s", *config.CACert), err)
		}
		openapiConfig.Ca = tea.String(string(caCertContent))
	}

	// Inject VsockHttpClient if ProxyPort is configured
	// All KMS requests will be forwarded to parent VM's proxy through vsock
	if config.ProxyPort > 0 {
		openapiConfig.HttpClient = NewVsockHttpClient(config.ProxyPort)
	}

	// Create OpenAPI client
	openapiClient, err := client.NewClient(openapiConfig)
	if err != nil {
		return nil, NewError(ErrCodeKMSAPIError, "Failed to create OpenAPI client", err)
	}

	return &kmsClient{
		config:  config,
		openapi: openapiClient,
	}, nil
}

// Encrypt encrypts plaintext
func (c *kmsClient) Encrypt(ctx context.Context, req *EncryptRequest) (*EncryptResponse, error) {
	if req == nil {
		return nil, NewError(ErrCodeInvalidArgument, "EncryptRequest is nil", nil)
	}
	if req.KeyId == "" {
		return nil, NewError(ErrCodeInvalidArgument, "KeyId is required", nil)
	}
	if req.Plaintext == "" {
		return nil, NewError(ErrCodeInvalidArgument, "Plaintext is required", nil)
	}

	params := map[string]interface{}{
		"KeyId":     req.KeyId,
		"Plaintext": req.Plaintext,
	}
	if err := addEncryptionContext(params, req.EncryptionContext); err != nil {
		return nil, err
	}
	return callAndDecode[EncryptResponse](ctx, c, "Encrypt", params)
}

// GenerateDataKey generates data key
func (c *kmsClient) GenerateDataKey(ctx context.Context, req *GenerateDataKeyRequest) (*GenerateDataKeyResponse, error) {
	if req == nil {
		return nil, NewError(ErrCodeInvalidArgument, "GenerateDataKeyRequest is nil", nil)
	}
	if req.KeyId == "" {
		return nil, NewError(ErrCodeInvalidArgument, "KeyId is required", nil)
	}
	if req.KeySpec != nil && req.NumberOfBytes != nil {
		return nil, NewError(ErrCodeInvalidArgument, "KeySpec and NumberOfBytes cannot both be provided", nil)
	}

	params := map[string]interface{}{"KeyId": req.KeyId}
	if req.KeySpec != nil {
		params["KeySpec"] = string(*req.KeySpec)
	}
	if req.NumberOfBytes != nil {
		params["NumberOfBytes"] = *req.NumberOfBytes
	}
	if err := addEncryptionContext(params, req.EncryptionContext); err != nil {
		return nil, err
	}

	rsaKeyPair, boundPub, err := c.attachRecipient(params, req.UseRecipient)
	if err != nil {
		return nil, err
	}
	if rsaKeyPair != nil {
		defer ZeroPrivateKey(rsaKeyPair.PrivateKey)
	}

	resp, err := callAndDecode[GenerateDataKeyResponse](ctx, c, "GenerateDataKey", params)
	if err != nil {
		return nil, err
	}
	if rsaKeyPair != nil {
		if err := unwrapRecipientPlaintext(rsaKeyPair, boundPub, resp.CiphertextForRecipient, &resp.Plaintext); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// Decrypt decrypts ciphertext
func (c *kmsClient) Decrypt(ctx context.Context, req *DecryptRequest) (*DecryptResponse, error) {
	if req == nil {
		return nil, NewError(ErrCodeInvalidArgument, "DecryptRequest is nil", nil)
	}
	if req.CiphertextBlob == "" {
		return nil, NewError(ErrCodeInvalidArgument, "CiphertextBlob is required", nil)
	}

	params := map[string]interface{}{"CiphertextBlob": req.CiphertextBlob}
	if err := addEncryptionContext(params, req.EncryptionContext); err != nil {
		return nil, err
	}

	rsaKeyPair, boundPub, err := c.attachRecipient(params, req.UseRecipient)
	if err != nil {
		return nil, err
	}
	if rsaKeyPair != nil {
		defer ZeroPrivateKey(rsaKeyPair.PrivateKey)
	}

	resp, err := callAndDecode[DecryptResponse](ctx, c, "Decrypt", params)
	if err != nil {
		return nil, err
	}
	if rsaKeyPair != nil {
		if err := unwrapRecipientPlaintext(rsaKeyPair, boundPub, resp.CiphertextForRecipient, &resp.Plaintext); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// GenerateRandom generates random bytes
func (c *kmsClient) GenerateRandom(ctx context.Context, req *GenerateRandomRequest) (*GenerateRandomResponse, error) {
	if req == nil {
		return nil, NewError(ErrCodeInvalidArgument, "GenerateRandomRequest is nil", nil)
	}
	if req.Length < 1 || req.Length > 1024 {
		return nil, NewError(ErrCodeInvalidArgument, "Length must be in [1, 1024]", nil)
	}

	params := map[string]interface{}{"Length": req.Length}
	// Note: GenerateRandom does not currently support the Recipient mechanism.
	return callAndDecode[GenerateRandomResponse](ctx, c, "GenerateRandom", params)
}

// addEncryptionContext serialises a non-empty EncryptionContext into params.
func addEncryptionContext(params map[string]interface{}, ctx map[string]string) error {
	if len(ctx) == 0 {
		return nil
	}
	b, err := json.Marshal(ctx)
	if err != nil {
		return NewError(ErrCodeInvalidArgument, "Failed to marshal EncryptionContext", err)
	}
	params["EncryptionContext"] = string(b)
	return nil
}

// attachRecipient generates an attestation Recipient when one is requested,
// adds the JSON-encoded parameter to params, and returns the underlying RSA
// key pair plus the public key sealed into the attestation. Returns
// (nil, nil, nil) when no Recipient is requested.
func (c *kmsClient) attachRecipient(params map[string]interface{}, want bool) (*RSAKeyPair, *rsa.PublicKey, error) {
	if !want {
		return nil, nil, nil
	}
	recipient, kp, boundPub, err := c.buildRecipientParam()
	if err != nil {
		return nil, nil, err
	}
	params["Recipient"] = recipient
	return kp, boundPub, nil
}

// unwrapRecipientPlaintext decrypts the recipient-encrypted plaintext from KMS
// and writes the base64-encoded result into *plaintextOut. boundPub is the
// public key sealed into the attestation document; it MUST be non-nil and MUST
// match kp.PublicKey, otherwise the call is refused before touching the cipher
// to prevent attestation/key-binding bypass.
func unwrapRecipientPlaintext(kp *RSAKeyPair, boundPub *rsa.PublicKey, ciphertextForRecipient string, plaintextOut *string) error {
	if ciphertextForRecipient == "" {
		return NewError(ErrCodeKMSAPIError, "CiphertextForRecipient not found in response when using Recipient", nil)
	}
	if boundPub == nil {
		return NewError(ErrCodeAttestationFailed,
			"missing public key sealed into the attestation document", nil)
	}
	if kp.PublicKey == nil ||
		kp.PublicKey.N.Cmp(boundPub.N) != 0 || kp.PublicKey.E != boundPub.E {
		return NewError(ErrCodeAttestationFailed,
			"private key does not match the public key sealed into the attestation document",
			nil)
	}
	ct, err := base64.StdEncoding.DecodeString(ciphertextForRecipient)
	if err != nil {
		return NewError(ErrCodeKMSAPIError, "Failed to decode CiphertextForRecipient", err)
	}
	pt, err := RSADecrypt(kp.PrivateKey, ct)
	if err != nil {
		return NewError(ErrCodeDecryptionFailed, "Failed to decrypt CiphertextForRecipient", err)
	}
	*plaintextOut = base64.StdEncoding.EncodeToString(pt)
	return nil
}

// Close closes the client
func (c *kmsClient) Close() error {
	// OpenAPI client doesn't need explicit closing
	return nil
}

// buildRecipientParam builds the Recipient parameter for a KMS request.
// Returns the JSON payload, the RSA key pair backing the attestation, and
// the public key sealed into the AttestationDocument (mirrors
// rsaKeyPair.PublicKey, returned explicitly for binding checks).
//
// On any error path the freshly generated private key is zeroed before
// returning, so callers cannot accidentally leak it via a partial result.
func (c *kmsClient) buildRecipientParam() (_ string, _ *RSAKeyPair, _ *rsa.PublicKey, err error) {
	rsaKeyPair, err := GenerateRSAKeyPair()
	if err != nil {
		return "", nil, nil, err
	}
	defer func() {
		if err != nil {
			ZeroPrivateKey(rsaKeyPair.PrivateKey)
		}
	}()

	recipient, err := GenerateRecipient(
		rsaKeyPair,
		"v1",
		DIGEST_ALG_SHA_256,
		KEY_ENC_ALG_RSAES_OAEP_SHA_256,
	)
	if err != nil {
		return "", nil, nil, err
	}

	recipientParam := map[string]interface{}{
		"AttestationDocument":    recipient.AttestationDocument,
		"KeyEncryptionAlgorithm": string(recipient.KeyEncryptionAlgorithm),
	}
	recipientJSON, err := json.Marshal(recipientParam)
	if err != nil {
		return "", nil, nil, NewError(ErrCodeInvalidArgument, "Failed to marshal Recipient", err)
	}

	return string(recipientJSON), rsaKeyPair, recipient.boundPublicKey, nil
}

// encodeParam stringifies a query value for the OpenAPI RPC request.
// Numeric, bool and string types are handled explicitly; map/struct values
// must be pre-marshaled by the caller (EncryptionContext is JSON).
func encodeParam(value interface{}) (string, bool) {
	switch v := value.(type) {
	case nil:
		return "", false
	case string:
		if v == "" {
			return "", false
		}
		return v, true
	case *string:
		if v == nil || *v == "" {
			return "", false
		}
		return *v, true
	case int:
		return strconv.Itoa(v), true
	case int32:
		return strconv.FormatInt(int64(v), 10), true
	case int64:
		return strconv.FormatInt(v, 10), true
	case uint32:
		return strconv.FormatUint(uint64(v), 10), true
	case bool:
		return strconv.FormatBool(v), true
	default:
		return fmt.Sprintf("%v", v), true
	}
}

// callAndDecode runs one KMS RPC call and unmarshals the JSON body into T.
// All failures surface as typed *KMSError values.
func callAndDecode[T any](ctx context.Context, c *kmsClient, action string, params map[string]interface{}) (*T, error) {
	query := make(map[string]*string, len(params))
	for key, value := range params {
		if s, ok := encodeParam(value); ok {
			str := s
			query[key] = &str
		}
	}

	request := &openapiutil.OpenApiRequest{Query: query}
	requestParams := &openapiutil.Params{
		Action:      tea.String(action),
		Version:     tea.String(kmsAPIVersion),
		Protocol:    tea.String("HTTPS"),
		Method:      tea.String("POST"),
		AuthType:    tea.String("AK"),
		Style:       tea.String("RPC"),
		Pathname:    tea.String("/"),
		ReqBodyType: tea.String("formData"),
		BodyType:    tea.String("json"),
	}

	response, err := c.openapi.CallApi(requestParams, request, &dara.RuntimeOptions{})
	if err != nil {
		return nil, NewError(ErrCodeKMSAPIError, fmt.Sprintf("KMS API %s failed", action), err)
	}
	if response == nil {
		return nil, NewError(ErrCodeKMSAPIError, "Empty response from KMS API", nil)
	}

	body, ok := response["body"].(map[string]interface{})
	if !ok {
		return nil, NewError(ErrCodeKMSAPIError, "Invalid response format: body field not found", nil)
	}
	bodyJSON, err := json.Marshal(body)
	if err != nil {
		return nil, NewError(ErrCodeKMSAPIError, "Failed to marshal KMS response", err)
	}
	out := new(T)
	if err := json.Unmarshal(bodyJSON, out); err != nil {
		return nil, NewError(ErrCodeKMSAPIError, "Failed to unmarshal KMS response", err)
	}
	return out, nil
}
