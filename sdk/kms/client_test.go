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
	"errors"
	"testing"

	openapiutil "github.com/alibabacloud-go/darabonba-openapi/v2/models"
	"github.com/alibabacloud-go/tea/dara"
)

// fakeOpenAPI satisfies openapiCaller so KMS methods can be exercised
// without real network access.
type fakeOpenAPI struct {
	calls    int
	lastReq  *openapiutil.OpenApiRequest
	lastAct  string
	response map[string]interface{}
	err      error
}

func (f *fakeOpenAPI) CallApi(params *openapiutil.Params, request *openapiutil.OpenApiRequest, _ *dara.RuntimeOptions) (map[string]interface{}, error) {
	f.calls++
	f.lastReq = request
	if params != nil && params.Action != nil {
		f.lastAct = *params.Action
	}
	if f.err != nil {
		return nil, f.err
	}
	return f.response, nil
}

func newTestClient(t *testing.T, openapi *fakeOpenAPI) *kmsClient {
	t.Helper()
	return &kmsClient{
		config: &ClientConfig{
			Endpoint:        "kms.test.local",
			AccessKeyID:     "ak",
			AccessKeySecret: "sk",
		},
		openapi: openapi,
	}
}

func TestNewClientDoesNotMutateCallerConfig(t *testing.T) {
	cfg := &ClientConfig{
		Endpoint:        "kms.cn-hangzhou.aliyuncs.com",
		AccessKeyID:     "LTAI-fake",
		AccessKeySecret: "secret",
	}
	if _, err := NewClient(cfg); err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if cfg.HTTPTimeout != 0 {
		t.Fatalf("caller HTTPTimeout was rewritten to %v", cfg.HTTPTimeout)
	}
}

func TestEncryptForwardsParamsAndDecodesResponse(t *testing.T) {
	fake := &fakeOpenAPI{
		response: map[string]interface{}{
			"body": map[string]interface{}{
				"CiphertextBlob": "ZW5jcnlwdGVk",
				"KeyId":          "key-xxx",
				"KeyVersionId":   "v1",
				"RequestId":      "req-1",
			},
		},
	}
	c := newTestClient(t, fake)

	resp, err := c.Encrypt(context.Background(), &EncryptRequest{
		KeyId:     "key-xxx",
		Plaintext: "aGVsbG8=",
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if resp.CiphertextBlob != "ZW5jcnlwdGVk" {
		t.Fatalf("CiphertextBlob = %q", resp.CiphertextBlob)
	}
	if fake.lastAct != "Encrypt" {
		t.Errorf("Action = %q", fake.lastAct)
	}
	q := fake.lastReq.Query
	if q["KeyId"] == nil || *q["KeyId"] != "key-xxx" {
		t.Errorf("KeyId not forwarded: %+v", q)
	}
	if q["Plaintext"] == nil || *q["Plaintext"] != "aGVsbG8=" {
		t.Errorf("Plaintext not forwarded: %+v", q)
	}
}

func TestEncryptWrapsKMSErrorsAsTypedKMSError(t *testing.T) {
	c := newTestClient(t, &fakeOpenAPI{err: errors.New("kms is down")})
	_, err := c.Encrypt(context.Background(), &EncryptRequest{KeyId: "k", Plaintext: "aGk="})
	var ke *KMSError
	if !errors.As(err, &ke) || ke.Code != ErrCodeKMSAPIError {
		t.Fatalf("got %v, want KMSAPIError", err)
	}
}

func TestEncryptDetectsMissingResponseBody(t *testing.T) {
	c := newTestClient(t, &fakeOpenAPI{response: map[string]interface{}{"headers": nil}})
	_, err := c.Encrypt(context.Background(), &EncryptRequest{KeyId: "k", Plaintext: "aGk="})
	var ke *KMSError
	if !errors.As(err, &ke) || ke.Code != ErrCodeKMSAPIError {
		t.Fatalf("got %v, want KMSAPIError", err)
	}
}

func TestDecryptForwardsCiphertext(t *testing.T) {
	fake := &fakeOpenAPI{response: map[string]interface{}{
		"body": map[string]interface{}{
			"Plaintext": "aGVsbG8=",
			"KeyId":     "key-xxx",
			"RequestId": "req-1",
		},
	}}
	c := newTestClient(t, fake)
	resp, err := c.Decrypt(context.Background(), &DecryptRequest{CiphertextBlob: "Y2lwaGVy"})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if resp.Plaintext != "aGVsbG8=" {
		t.Fatalf("Plaintext = %q", resp.Plaintext)
	}
	if fake.lastAct != "Decrypt" {
		t.Errorf("Action = %q", fake.lastAct)
	}
}

func TestGenerateDataKeyRejectsKeySpecAndNumberOfBytesTogether(t *testing.T) {
	c := newTestClient(t, &fakeOpenAPI{})
	spec := KEY_SPEC_AES_256
	bytes := int32(32)
	_, err := c.GenerateDataKey(context.Background(), &GenerateDataKeyRequest{
		KeyId:         "k",
		KeySpec:       &spec,
		NumberOfBytes: &bytes,
	})
	if err == nil {
		t.Fatal("conflicting KeySpec+NumberOfBytes accepted")
	}
}

func TestGenerateDataKeyDecodesResponse(t *testing.T) {
	fake := &fakeOpenAPI{response: map[string]interface{}{
		"body": map[string]interface{}{
			"CiphertextBlob": "Y2lwaGVy",
			"Plaintext":      "cGxhaW4=",
			"KeyId":          "k",
			"KeyVersionId":   "v1",
			"RequestId":      "rid",
		},
	}}
	c := newTestClient(t, fake)
	resp, err := c.GenerateDataKey(context.Background(), &GenerateDataKeyRequest{KeyId: "k"})
	if err != nil {
		t.Fatalf("GenerateDataKey: %v", err)
	}
	if resp.CiphertextBlob != "Y2lwaGVy" || resp.Plaintext != "cGxhaW4=" {
		t.Fatalf("unexpected resp: %+v", resp)
	}
}

func TestGenerateRandomDecodesResponse(t *testing.T) {
	fake := &fakeOpenAPI{response: map[string]interface{}{
		"body": map[string]interface{}{
			"Random":    "AAECAwQ=",
			"RequestId": "rid",
		},
	}}
	c := newTestClient(t, fake)
	resp, err := c.GenerateRandom(context.Background(), &GenerateRandomRequest{Length: 5})
	if err != nil {
		t.Fatalf("GenerateRandom: %v", err)
	}
	if len(resp.Random) == 0 {
		t.Fatalf("Random empty: %+v", resp)
	}
}

func TestGenerateRandomEnforcesLengthBounds(t *testing.T) {
	c := newTestClient(t, &fakeOpenAPI{})
	if _, err := c.GenerateRandom(context.Background(), &GenerateRandomRequest{Length: 0}); err == nil {
		t.Error("length 0 accepted")
	}
	if _, err := c.GenerateRandom(context.Background(), &GenerateRandomRequest{Length: 1025}); err == nil {
		t.Error("length 1025 accepted")
	}
}
