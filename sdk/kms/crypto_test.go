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
	"encoding/base64"
	"errors"
	"testing"
)

// TestUnwrapRecipientRejectsMismatchedPublicKey is the regression guard for
// the Recipient binding: if the private key does not match the public key
// sealed into the AttestationDocument, decryption must be refused before
// touching the cipher. Without this guard a key-handling bug would silently
// produce garbage plaintext.
func TestUnwrapRecipientRejectsMismatchedPublicKey(t *testing.T) {
	bound, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair (bound): %v", err)
	}
	other, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair (other): %v", err)
	}
	ct, err := RSAEncrypt(bound.PublicKey, []byte("hi"))
	if err != nil {
		t.Fatalf("RSAEncrypt: %v", err)
	}

	var pt string
	err = unwrapRecipientPlaintext(other, bound.PublicKey, base64.StdEncoding.EncodeToString(ct), &pt)
	var ke *KMSError
	if !errors.As(err, &ke) || ke.Code != ErrCodeAttestationFailed {
		t.Fatalf("expected AttestationFailed, got %v", err)
	}
	if pt != "" {
		t.Fatalf("plaintextOut written despite error: %q", pt)
	}
}

func TestUnwrapRecipientHappyPath(t *testing.T) {
	kp, err := GenerateRSAKeyPair()
	if err != nil {
		t.Fatalf("GenerateRSAKeyPair: %v", err)
	}
	ct, err := RSAEncrypt(kp.PublicKey, []byte("hello"))
	if err != nil {
		t.Fatalf("RSAEncrypt: %v", err)
	}
	var pt string
	if err := unwrapRecipientPlaintext(kp, kp.PublicKey, base64.StdEncoding.EncodeToString(ct), &pt); err != nil {
		t.Fatalf("unwrapRecipientPlaintext: %v", err)
	}
	if want := base64.StdEncoding.EncodeToString([]byte("hello")); pt != want {
		t.Fatalf("plaintext = %q, want %q", pt, want)
	}
}
