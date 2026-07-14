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
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

// maxFrameSize bounds a single request/response payload to keep a malformed
// or hostile peer from forcing the server to allocate unbounded memory. The
// largest realistic payload is an encrypted private key + metadata, which is
// well under 64 KiB.
const maxFrameSize = 1 << 20 // 1 MiB

// readFrame reads one length-prefixed frame from r. Layout: 4-byte big-endian
// length followed by exactly that many payload bytes. Frames larger than
// maxFrameSize are rejected before any payload bytes are read.
func readFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return nil, fmt.Errorf("frame length is zero")
	}
	if n > maxFrameSize {
		return nil, fmt.Errorf("frame length %d exceeds max %d", n, maxFrameSize)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// writeFrame writes a length-prefixed frame to w using a single buffered
// Write so the header and payload cannot be separated by a short write.
func writeFrame(w io.Writer, payload []byte) error {
	if len(payload) > maxFrameSize {
		return fmt.Errorf("frame length %d exceeds max %d", len(payload), maxFrameSize)
	}
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(payload)))
	copy(buf[4:], payload)
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		buf = buf[n:]
	}
	return nil
}

type requestPayload struct {
	ApiCall             string
	AccessKeyId         string
	AccessKeySecret     string
	SecurityToken       string
	KmsEndpoint         string
	KmsKeyId            string
	EncryptedSigningKey string
	EncryptedDataKey    string
	Payload             string
}

type generateDataKeyResponse struct {
	plaintextBase64  string
	ciphertextBase64 string
	errorMsg         string
}

type encryptResponse struct {
	ciphertextBase64 string
	errorMsg         string
}

type decryptResponse struct {
	plaintextBase64 string
	errorMsg        string
}

type generateSigningKeyResponse struct {
	EncryptedSigningKey string
	KeyHandle           string
	EncryptedDataKey    string
	Error               string `json:",omitempty"`
}

type testEncryptResponse struct {
	Ciphertext string
	Plaintext  string
	Error      string `json:",omitempty"`
}

type signResponse struct {
	Signature string
	Error     string `json:",omitempty"`
}

// callKMSGenerateDataKey calls kmstool-enclave-cli to generate a data key
func callKMSGenerateDataKey(akId, akSecret, token, endpoint, keyId string) generateDataKeyResponse {
	var result generateDataKeyResponse

	args := []string{
		"genkey",
		"--endpoint", endpoint,
		"--access-key-id", akId,
		"--access-key-secret", akSecret,
		"--key-id", keyId,
		"--ca-cert", "/app/ca.pem",
	}

	if token != "" {
		args = append(args, "--security-token", token)
	}

	cmd := exec.Command("/app/kmstool-enclave-cli", args...)

	var out bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		fmt.Println("KMS generate datakey error:", err)
		fmt.Println("stderr:", stderr.String())
		result.errorMsg = stderr.String()
		return result
	}

	// Parse output: CIPHERTEXT: xxx\nPLAINTEXT: xxx
	lines := strings.Split(out.String(), "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "CIPHERTEXT:") {
			result.ciphertextBase64 = strings.TrimSpace(strings.TrimPrefix(line, "CIPHERTEXT:"))
		} else if strings.HasPrefix(line, "PLAINTEXT:") {
			result.plaintextBase64 = strings.TrimSpace(strings.TrimPrefix(line, "PLAINTEXT:"))
		}
	}

	return result
}

// callKMSEncrypt calls kmstool-enclave-cli to encrypt plaintext
func callKMSEncrypt(akId, akSecret, token, endpoint, keyId, plaintext string) encryptResponse {
	var result encryptResponse

	args := []string{
		"encrypt",
		"--endpoint", endpoint,
		"--access-key-id", akId,
		"--access-key-secret", akSecret,
		"--key-id", keyId,
		"--plaintext", plaintext,
		"--ca-cert", "/app/ca.pem",
	}

	if token != "" {
		args = append(args, "--security-token", token)
	}

	cmd := exec.Command("/app/kmstool-enclave-cli", args...)

	var out bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		fmt.Println("KMS encrypt error:", err)
		fmt.Println("stderr:", stderr.String())
		result.errorMsg = stderr.String()
		return result
	}

	// Parse output: CIPHERTEXT: xxx
	lines := strings.Split(out.String(), "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "CIPHERTEXT:") {
			result.ciphertextBase64 = strings.TrimSpace(strings.TrimPrefix(line, "CIPHERTEXT:"))
		}
	}

	return result
}

// callKMSDecrypt calls kmstool-enclave-cli to decrypt ciphertext
func callKMSDecrypt(akId, akSecret, token, endpoint, ciphertext string) decryptResponse {
	var result decryptResponse

	args := []string{
		"decrypt",
		"--endpoint", endpoint,
		"--access-key-id", akId,
		"--access-key-secret", akSecret,
		"--ciphertext", ciphertext,
		"--ca-cert", "/app/ca.pem",
	}

	if token != "" {
		args = append(args, "--security-token", token)
	}

	cmd := exec.Command("/app/kmstool-enclave-cli", args...)

	var out bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil {
		log.Printf("KMS decrypt error: %v", err)
		log.Printf("stderr: %s", stderr.String())
		result.errorMsg = stderr.String()
		return result
	}

	// Parse output: PLAINTEXT: xxx
	output := out.String()
	if strings.HasPrefix(output, "PLAINTEXT:") {
		result.plaintextBase64 = strings.TrimSpace(strings.TrimPrefix(output, "PLAINTEXT:"))
	} else {
		result.plaintextBase64 = strings.TrimSpace(output)
	}

	return result
}

// generateSigningKey generates an ECDSA P-256 signing key pair and seals the
// private key with a KMS-issued data key. The returned key handle is a stable
// public identifier for this demo key, derived from the public key.
func generateSigningKey(akId, akSecret, token, endpoint, keyId string) generateSigningKeyResponse {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return generateSigningKeyResponse{Error: fmt.Sprintf("Failed to generate signing key: %v", err)}
	}

	// The plaintext private key is wrapped with the KMS data key below and
	// only the ciphertext is returned; never log or print privateKeyBytes.
	privateKeyBytes := privateKey.D.Bytes()

	// Uncompressed SEC1 public key (0x04 || X || Y) for transport / display.
	publicKeyBytes := elliptic.Marshal(elliptic.P256(), privateKey.PublicKey.X, privateKey.PublicKey.Y)
	fmt.Println("Public Key:", "0x"+hex.EncodeToString(publicKeyBytes))

	// Opaque key handle: SHA-256 of the uncompressed pubkey, truncated.
	hash := sha256.Sum256(publicKeyBytes[1:])
	keyHandle := "0x" + hex.EncodeToString(hash[len(hash)-20:])
	fmt.Println("Key Handle:", keyHandle)

	// Call KMS to generate data key
	datakeys := callKMSGenerateDataKey(akId, akSecret, token, endpoint, keyId)
	if datakeys.errorMsg != "" {
		return generateSigningKeyResponse{Error: fmt.Sprintf("KMS GenerateDataKey failed: %s", datakeys.errorMsg)}
	}
	if datakeys.plaintextBase64 == "" || datakeys.ciphertextBase64 == "" {
		return generateSigningKeyResponse{Error: "KMS GenerateDataKey failed: empty response"}
	}
	plaintextBase64 := datakeys.plaintextBase64
	ciphertextBase64 := datakeys.ciphertextBase64

	// Decode base64 plaintext
	plaintext, err := base64.StdEncoding.DecodeString(plaintextBase64)
	if err != nil {
		return generateSigningKeyResponse{Error: fmt.Sprintf("Failed to decode plaintext: %v", err)}
	}

	// Encrypt private key with data key
	encryptedSigningKey, err := encryptWithError(plaintext, string(privateKeyBytes))
	if err != nil {
		return generateSigningKeyResponse{Error: fmt.Sprintf("Failed to encrypt signing key: %v", err)}
	}

	response := generateSigningKeyResponse{
		EncryptedSigningKey: encryptedSigningKey,
		KeyHandle:           keyHandle,
		EncryptedDataKey:    ciphertextBase64,
	}

	return response
}

// sign decrypts the wrapped ECDSA private key and signs an arbitrary
// payload (SHA-256 hashed) with it. Output is a hex-encoded r||s pair.
func sign(akId, akSecret, token, endpoint, encryptedDataKey, encryptedSigningKey, payload string) signResponse {
	// Decrypt data key using KMS
	decryptResult := callKMSDecrypt(akId, akSecret, token, endpoint, encryptedDataKey)
	if decryptResult.errorMsg != "" {
		return signResponse{Error: fmt.Sprintf("KMS Decrypt failed: %s", decryptResult.errorMsg)}
	}
	if decryptResult.plaintextBase64 == "" {
		return signResponse{Error: "KMS Decrypt failed: empty response"}
	}

	// Decode base64 plaintext
	plaintext, err := base64.StdEncoding.DecodeString(decryptResult.plaintextBase64)
	if err != nil {
		return signResponse{Error: fmt.Sprintf("Failed to decode plaintext: %v", err)}
	}

	// Decrypt private key with data key
	privateKeyStr, err := decryptWithError(plaintext, encryptedSigningKey)
	if err != nil {
		return signResponse{Error: fmt.Sprintf("Failed to decrypt private key: %v", err)}
	}

	// Reconstruct private key from bytes
	privateKey := new(ecdsa.PrivateKey)
	privateKey.PublicKey.Curve = elliptic.P256()
	privateKey.D = new(big.Int).SetBytes([]byte(privateKeyStr))
	privateKey.PublicKey.X, privateKey.PublicKey.Y = privateKey.PublicKey.Curve.ScalarBaseMult([]byte(privateKeyStr))

	// Hash and sign the business payload.
	data := []byte(payload)
	hash := sha256.Sum256(data)

	r, s, err := ecdsa.Sign(rand.Reader, privateKey, hash[:])
	if err != nil {
		return signResponse{Error: fmt.Sprintf("Failed to sign payload: %v", err)}
	}

	// Encode signature as fixed-width r||s. P-256 scalars are 32 bytes each.
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	signatureHex := "0x" + hex.EncodeToString(signature)
	fmt.Println("Signature (hex):", signatureHex)

	return signResponse{Signature: signatureHex}
}

// testEncrypt tests KMS Encrypt and Decrypt functionality
func testEncrypt(akId, akSecret, token, endpoint, keyId, plaintext string) testEncryptResponse {
	// Step 1: Encrypt plaintext using KMS
	fmt.Println("Encrypting plaintext...")
	encryptResult := callKMSEncrypt(akId, akSecret, token, endpoint, keyId, plaintext)
	if encryptResult.errorMsg != "" {
		return testEncryptResponse{Error: fmt.Sprintf("KMS Encrypt failed: %s", encryptResult.errorMsg)}
	}
	if encryptResult.ciphertextBase64 == "" {
		return testEncryptResponse{Error: "KMS Encrypt failed: empty ciphertext"}
	}

	fmt.Println("Ciphertext:", encryptResult.ciphertextBase64)

	// Step 2: Decrypt ciphertext using KMS (with Recipient)
	fmt.Println("Decrypting ciphertext...")
	decryptResult := callKMSDecrypt(akId, akSecret, token, endpoint, encryptResult.ciphertextBase64)
	if decryptResult.errorMsg != "" {
		return testEncryptResponse{
			Ciphertext: encryptResult.ciphertextBase64,
			Error:      fmt.Sprintf("KMS Decrypt failed: %s", decryptResult.errorMsg),
		}
	}
	if decryptResult.plaintextBase64 == "" {
		return testEncryptResponse{
			Ciphertext: encryptResult.ciphertextBase64,
			Error:      "KMS Decrypt failed: empty plaintext",
		}
	}

	fmt.Println("Decrypted plaintext:", decryptResult.plaintextBase64)

	// Verify plaintext matches original
	if decryptResult.plaintextBase64 != plaintext {
		return testEncryptResponse{
			Ciphertext: encryptResult.ciphertextBase64,
			Plaintext:  decryptResult.plaintextBase64,
			Error:      fmt.Sprintf("Plaintext mismatch: expected %s, got %s", plaintext, decryptResult.plaintextBase64),
		}
	}

	fmt.Println("Encrypt/Decrypt test passed")

	return testEncryptResponse{
		Ciphertext: encryptResult.ciphertextBase64,
		Plaintext:  decryptResult.plaintextBase64,
	}
}

// encryptWithError seals plaintext with AES-GCM. Output layout is
// nonce (12 bytes) || ciphertext+tag, base64-encoded for transport.
// AES-GCM provides authenticity in addition to confidentiality, unlike the
// previous AES-CFB construction which was malleable.
func encryptWithError(key []byte, message string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(message), nil)
	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

// decryptWithError reverses encryptWithError. A single bit flip in the
// ciphertext or tag causes Open to fail (AEAD authentication).
func decryptWithError(key []byte, secure string) (string, error) {
	blob, err := base64.RawStdEncoding.DecodeString(secure)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(blob) < aead.NonceSize() {
		return "", fmt.Errorf("ciphertext too short: %d bytes", len(blob))
	}
	nonce, ct := blob[:aead.NonceSize()], blob[aead.NonceSize():]
	pt, err := aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

func main() {
	fmt.Println("Start Alibaba Cloud Enclave vsock server...")

	// Create vsock socket
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	if err != nil {
		log.Fatal(err)
	}

	// Bind socket to any CID, port 5000
	sockaddr := &unix.SockaddrVM{
		CID:  unix.VMADDR_CID_ANY,
		Port: 5000,
	}
	err = unix.Bind(fd, sockaddr)
	if err != nil {
		log.Fatal("Bind error:", err)
	}

	// Listen for connections
	err = unix.Listen(fd, 32)
	if err != nil {
		log.Fatal("Listen error:", err)
	}

	fmt.Println("Enclave server listening on vsock port 5000...")

	for {
		nfd, fromSockAddr, err := unix.Accept(fd)
		if err != nil {
			log.Fatal("Accept error:", err)
		}
		fmt.Println("New connection from:", fromSockAddr)
		handleConn(nfd)
	}
}

// handleConn services one vsock client. The wire format is a 4-byte
// big-endian length prefix followed by a JSON payload, in both directions.
// Replacing the previous "single unix.Read into an 8 KiB buffer" path fixes
// silent truncation/short-read bugs when payloads exceed 8 KiB or when the
// kernel splits reads.
func handleConn(nfd int) {
	// Wrap the raw fd in *os.File so io.ReadFull / io.Writer behaves
	// correctly across short reads. *os.File takes ownership of the fd, so
	// closing the file is what actually closes the socket.
	conn := os.NewFile(uintptr(nfd), "vsock")
	defer conn.Close()

	frame, err := readFrame(conn)
	if err != nil {
		log.Println("read frame:", err)
		return
	}

	var payload requestPayload
	if err := json.Unmarshal(frame, &payload); err != nil {
		log.Println("JSON unmarshal:", err)
		return
	}

	fmt.Println("API call:", payload.ApiCall)

	var resp interface{}
	switch payload.ApiCall {
	case "generateSigningKey":
		fmt.Println("Generating signing key...")
		resp = generateSigningKey(
			payload.AccessKeyId,
			payload.AccessKeySecret,
			payload.SecurityToken,
			payload.KmsEndpoint,
			payload.KmsKeyId,
		)
	case "testEncrypt":
		fmt.Println("Testing Encrypt/Decrypt...")
		resp = testEncrypt(
			payload.AccessKeyId,
			payload.AccessKeySecret,
			payload.SecurityToken,
			payload.KmsEndpoint,
			payload.KmsKeyId,
			payload.Payload,
		)
	case "sign":
		fmt.Println("Signing payload...")
		resp = sign(
			payload.AccessKeyId,
			payload.AccessKeySecret,
			payload.SecurityToken,
			payload.KmsEndpoint,
			payload.EncryptedDataKey,
			payload.EncryptedSigningKey,
			payload.Payload,
		)
	default:
		log.Println("Unknown API call:", payload.ApiCall)
		return
	}

	b, err := json.Marshal(resp)
	if err != nil {
		log.Println("JSON marshal:", err)
		return
	}
	if err := writeFrame(conn, b); err != nil {
		log.Println("write frame:", err)
		return
	}
	fmt.Println(payload.ApiCall, "finished")
}
