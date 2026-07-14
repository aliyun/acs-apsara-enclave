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
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/aliyun/acs-apsara-enclave/sdk/attest"
)

// GenerateRecipient produces a KMS Recipient parameter that binds the given
// RSA public key to a fresh enclave attestation quote. The returned Recipient
// is meant to be sent verbatim to KMS as the Recipient field of a
// Decrypt/GenerateDataKey call.
func GenerateRecipient(rsaKeyPair *RSAKeyPair, version string, digestAlg DigestAlgorithm, keyEncryptionAlg KeyEncryptionAlgorithm) (*Recipient, error) {
	if rsaKeyPair == nil || rsaKeyPair.PublicKey == nil {
		return nil, NewError(ErrCodeInvalidArgument, "RSA key pair is nil", nil)
	}

	tpmGuest, err := attest.NewTPMGuest()
	if err != nil {
		return nil, NewError(ErrCodeAttestationFailed, "Failed to create TPM guest", err)
	}
	defer tpmGuest.Close()

	if err := tpmGuest.CreateEK(attest.SigningEKRSATemplate, attest.SigningEKRSAHandle); err != nil {
		return nil, NewError(ErrCodeAttestationFailed, "Failed to create/ensure EK", err)
	}

	// Export RSA public key to Base64-encoded SPKI format
	pubKeyBase64, err := rsaKeyPair.ExportPublicKeyBase64()
	if err != nil {
		return nil, err
	}

	// Build ExtendUserData with fixed 12-hour validity
	now := time.Now().Unix()
	extendUserData := ExtendUserData{
		Aud:       "kms",
		Iat:       now,
		Exp:       now + AttestationTTL,
		PubKey:    pubKeyBase64,
		Ver:       version,
		DigestAlg: digestAlg,
	}

	extendUserDataJSON, err := json.Marshal(extendUserData)
	if err != nil {
		return nil, NewError(ErrCodeInvalidArgument, "Failed to marshal ExtendUserData", err)
	}

	// Calculate SHA256 digest of ExtendUserData
	extendUserDataHash := sha256.Sum256(extendUserDataJSON)

	// Call TPM GetQuote, passing extendUserDataRef as userData
	quote, err := tpmGuest.GetQuote(attest.SigningEKRSAHandle, extendUserDataHash[:])
	if err != nil {
		return nil, NewError(ErrCodeAttestationFailed, "Failed to get Enclave quote", err)
	}

	// Build AttestationDocument (TPM Quote + ExtendUserData)
	attestationDoc := &AttestationDocument{
		QuoteReport:    *quote,
		ExtendUserData: base64.StdEncoding.EncodeToString(extendUserDataJSON),
	}

	attestationDocJSON, err := json.Marshal(attestationDoc)
	if err != nil {
		return nil, NewError(ErrCodeInvalidArgument, "Failed to marshal AttestationDocument", err)
	}

	// Build Recipient. boundPublicKey records the RSA public key the
	// attestation was sealed with, so callers can later assert that the
	// matching private key is being used to decrypt CiphertextForRecipient.
	recipient := &Recipient{
		AttestationDocument:    base64.StdEncoding.EncodeToString(attestationDocJSON),
		KeyEncryptionAlgorithm: keyEncryptionAlg,
		boundPublicKey:         rsaKeyPair.PublicKey,
	}

	return recipient, nil
}
