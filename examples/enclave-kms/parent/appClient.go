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

// Parent-side demo client for the enclave KMS example.
//
// Persistence note: this demo stores per-key encrypted material in a
// plain JSON file on the parent VM (default: /tmp/enclave-kms-accounts.json,
// override with $ACS_ACCOUNT_STORE). The parent VM is *untrusted* in the
// enclave threat model — only the enclave holds the ability to decrypt the
// material. Storing it on disk in the parent therefore exercises the same
// security property a real deployment would rely on (encrypted blobs may
// live in any storage system; trust lives only inside the enclave). A real
// application would swap the file for OSS, a database, or another storage
// service — the contents
// are the same.
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// maxFrameSize bounds a single request/response payload (see enclave server
// for the matching constant). Keep these in sync.
const maxFrameSize = 1 << 20 // 1 MiB

// readFrame / writeFrame implement the same 4-byte big-endian length-prefix
// framing as the enclave side. Replaces the previous "single unix.Read into
// an 8 KiB buffer" pattern that silently truncated larger payloads.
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

// dialEnclave opens a vsock connection to the enclave server and returns it
// wrapped as *os.File (which implements io.ReadWriteCloser and owns the fd).
func (ac signingClient) dialEnclave() (*os.File, error) {
	socket, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	if err != nil {
		return nil, fmt.Errorf("vsock socket: %w", err)
	}
	if err := unix.Connect(socket, &unix.SockaddrVM{CID: ac.cid, Port: ac.port}); err != nil {
		unix.Close(socket)
		return nil, fmt.Errorf("vsock connect cid=%d port=%d: %w", ac.cid, ac.port, err)
	}
	return os.NewFile(uintptr(socket), "vsock"), nil
}

// signingKeyRecord is the on-disk shape of one stored signing key. KmsKeyId
// and Name form the composite identity.
type signingKeyRecord struct {
	KmsKeyId            string `json:"kmsKeyId"`
	Name                string `json:"name"`
	KeyHandle           string `json:"keyHandle"`
	EncryptedDataKey    string `json:"encryptedDataKey"`
	EncryptedSigningKey string `json:"encryptedSigningKey"`
}

// signingKeyStore is a trivial file-backed map. It is NOT concurrency-safe —
// the demo is single-threaded. A real deployment would replace this with
// object storage, a database, or another backing store; the encrypted contents
// are unchanged.
type signingKeyStore struct {
	path string
}

func newSigningKeyStore(path string) *signingKeyStore { return &signingKeyStore{path: path} }

// load returns all records on disk, or an empty slice if the file does not
// yet exist. Any other I/O / parse failure is fatal — corruption would
// silently swallow signing keys.
func (s *signingKeyStore) load() []signingKeyRecord {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		log.Fatalf("signing key store: read %s: %v", s.path, err)
	}
	if len(data) == 0 {
		return nil
	}
	var records []signingKeyRecord
	if err := json.Unmarshal(data, &records); err != nil {
		log.Fatalf("signing key store: parse %s: %v", s.path, err)
	}
	return records
}

// upsert inserts r, or replaces an existing record with the same KmsKeyId+Name.
// Writes are done via a tmp-file rename so a crash mid-write cannot leave a
// truncated/corrupted store on disk.
func (s *signingKeyStore) upsert(r signingKeyRecord) {
	records := s.load()
	replaced := false
	for i := range records {
		if records[i].KmsKeyId == r.KmsKeyId && records[i].Name == r.Name {
			records[i] = r
			replaced = true
			break
		}
	}
	if !replaced {
		records = append(records, r)
	}

	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		log.Fatalf("signing key store: marshal: %v", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		log.Fatalf("signing key store: write %s: %v", tmp, err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		log.Fatalf("signing key store: rename %s -> %s: %v", tmp, s.path, err)
	}
}

// get returns the record for (kmsKeyId, name), or fatal-exits if none exists.
func (s *signingKeyStore) get(kmsKeyId, name string) signingKeyRecord {
	for _, r := range s.load() {
		if r.KmsKeyId == kmsKeyId && r.Name == name {
			return r
		}
	}
	log.Fatalf("signing key store: no record for KmsKeyId=%s Name=%s in %s", kmsKeyId, name, s.path)
	return signingKeyRecord{} // unreachable
}

type signingClient struct {
	kmsKeyId    string
	kmsEndpoint string
	store       *signingKeyStore
	cid         uint32
	port        uint32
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

func (ac signingClient) generateSigningKey(name string) {
	credential := getRamStsToken()

	conn, err := ac.dialEnclave()
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	payload := requestPayload{
		ApiCall:         "generateSigningKey",
		AccessKeyId:     credential.AccessKeyId,
		AccessKeySecret: credential.AccessKeySecret,
		SecurityToken:   credential.SecurityToken,
		KmsEndpoint:     ac.kmsEndpoint,
		KmsKeyId:        ac.kmsKeyId,
	}

	b, err := json.Marshal(payload)
	if err != nil {
		log.Fatal("marshal request: ", err)
	}
	if err := writeFrame(conn, b); err != nil {
		log.Fatal("write request: ", err)
	}

	respBytes, err := readFrame(conn)
	if err != nil {
		log.Fatal("read response: ", err)
	}
	var responseStruct generateSigningKeyResponse
	if err := json.Unmarshal(respBytes, &responseStruct); err != nil {
		fmt.Printf("Failed to unmarshal generateSigningKey response: %v\n", err)
		return
	}

	if responseStruct.Error != "" {
		fmt.Printf("Error from enclave: %s\n", responseStruct.Error)
		log.Fatal("Enclave returned error, exiting...")
	}

	fmt.Println("========================================")
	fmt.Println("Signing Key Generated Successfully")
	fmt.Println("========================================")
	fmt.Printf("Key Name           : %s\n", name)
	fmt.Printf("Key Handle         : %s\n", responseStruct.KeyHandle)
	fmt.Printf("Encrypted Data Key : %s\n", responseStruct.EncryptedDataKey)
	fmt.Printf("Encrypted Sign Key : %s\n", responseStruct.EncryptedSigningKey)
	fmt.Println("========================================")

	ac.store.upsert(signingKeyRecord{
		KmsKeyId:            ac.kmsKeyId,
		Name:                name,
		KeyHandle:           responseStruct.KeyHandle,
		EncryptedDataKey:    responseStruct.EncryptedDataKey,
		EncryptedSigningKey: responseStruct.EncryptedSigningKey,
	})
	fmt.Printf("signing key %s saved to %s\n", name, ac.store.path)
}

func (ac signingClient) testEncrypt(plaintext string) {
	credential := getRamStsToken()

	conn, err := ac.dialEnclave()
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	payload := requestPayload{
		ApiCall:         "testEncrypt",
		AccessKeyId:     credential.AccessKeyId,
		AccessKeySecret: credential.AccessKeySecret,
		SecurityToken:   credential.SecurityToken,
		KmsEndpoint:     ac.kmsEndpoint,
		KmsKeyId:        ac.kmsKeyId,
		Payload:         plaintext,
	}

	b, err := json.Marshal(payload)
	if err != nil {
		log.Fatal("marshal request: ", err)
	}
	if err := writeFrame(conn, b); err != nil {
		log.Fatal("write request: ", err)
	}

	respBytes, err := readFrame(conn)
	if err != nil {
		log.Fatal("read response: ", err)
	}

	var responseStruct testEncryptResponse
	if err := json.Unmarshal(respBytes, &responseStruct); err != nil {
		log.Fatal("unmarshal response: ", err)
	}

	if responseStruct.Error != "" {
		fmt.Printf("Error from enclave: %s\n", responseStruct.Error)
		fmt.Printf("Partial result - Ciphertext: %s\n", responseStruct.Ciphertext)
		fmt.Println("Test failed due to enclave error")
		return
	}

	fmt.Println("========================================")
	fmt.Println("Encrypt/Decrypt Test Successful")
	fmt.Println("========================================")
	fmt.Printf("Original Plaintext : %s\n", plaintext)
	fmt.Printf("Ciphertext         : %s\n", responseStruct.Ciphertext)
	fmt.Printf("Decrypted Plaintext: %s\n", responseStruct.Plaintext)
	fmt.Println("========================================")
}

func (ac signingClient) sign(kmsKeyId string, name string, payload string) string {
	credential := getRamStsToken()

	rec := ac.store.get(kmsKeyId, name)

	fmt.Println("========================================")
	fmt.Println("Retrieved Signing Key")
	fmt.Println("========================================")
	fmt.Printf("Key Handle         : %s\n", rec.KeyHandle)
	fmt.Printf("Encrypted Data Key : %s\n", rec.EncryptedDataKey)
	fmt.Printf("Encrypted Sign Key : %s\n", rec.EncryptedSigningKey)
	fmt.Println("========================================")

	conn, err := ac.dialEnclave()
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	req := requestPayload{
		ApiCall:             "sign",
		AccessKeyId:         credential.AccessKeyId,
		AccessKeySecret:     credential.AccessKeySecret,
		SecurityToken:       credential.SecurityToken,
		KmsEndpoint:         ac.kmsEndpoint,
		EncryptedSigningKey: rec.EncryptedSigningKey,
		EncryptedDataKey:    rec.EncryptedDataKey,
		Payload:             payload,
	}

	b, err := json.Marshal(req)
	if err != nil {
		log.Fatal("marshal request: ", err)
	}
	if err := writeFrame(conn, b); err != nil {
		log.Fatal("write request: ", err)
	}

	respBytes, err := readFrame(conn)
	if err != nil {
		log.Fatal("read response: ", err)
	}

	var signResp signResponse
	if err := json.Unmarshal(respBytes, &signResp); err != nil {
		log.Fatal("unmarshal sign response: ", err)
	}

	if signResp.Error != "" {
		fmt.Printf("Error from enclave: %s\n", signResp.Error)
		log.Fatal("Enclave returned error, exiting...")
	}

	return signResp.Signature
}

type ramStsToken struct {
	AccessKeyId     string
	AccessKeySecret string
	SecurityToken   string
}

// struct of response from metadata get function
type metaServerCredentialResponse struct {
	AccessKeyId     string
	AccessKeySecret string
	SecurityToken   string
	Expiration      string
	LastUpdated     string
	Code            string
}

func requiredEnv(name string) string {
	value := os.Getenv(name)
	if value == "" {
		log.Fatalf("%s is required", name)
	}
	return value
}

// getRamStsToken fetches STS credentials from the ECS metadata service for
// the RAM role attached to this instance. Any failure is fatal — without
// credentials, the rest of the demo cannot make authenticated calls.
func getRamStsToken() ramStsToken {
	const metaBase = "http://100.100.100.200/latest/meta-data/ram/security-credentials/"
	client := &http.Client{Timeout: 2 * time.Second}

	res, err := client.Get(metaBase)
	if err != nil {
		log.Fatalf("metadata: list roles: %v", err)
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		log.Fatalf("metadata: list roles returned HTTP %d", res.StatusCode)
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		log.Fatalf("metadata: read role list: %v", err)
	}
	instanceRoleName := string(body)
	if instanceRoleName == "" {
		log.Fatal("metadata: no RAM role attached to this ECS instance")
	}

	res, err = client.Get(metaBase + instanceRoleName)
	if err != nil {
		log.Fatalf("metadata: fetch credentials for %s: %v", instanceRoleName, err)
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		log.Fatalf("metadata: fetch credentials for %s returned HTTP %d", instanceRoleName, res.StatusCode)
	}
	body, err = io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		log.Fatalf("metadata: read credentials: %v", err)
	}

	var result metaServerCredentialResponse
	if err := json.Unmarshal(body, &result); err != nil {
		log.Fatalf("metadata: parse credentials JSON: %v", err)
	}
	if result.AccessKeyId == "" || result.AccessKeySecret == "" {
		log.Fatalf("metadata: empty credentials returned (Code=%s)", result.Code)
	}

	return ramStsToken{
		AccessKeyId:     result.AccessKeyId,
		AccessKeySecret: result.AccessKeySecret,
		SecurityToken:   result.SecurityToken,
	}
}

func main() {
	kmsEndpoint := requiredEnv("KMS_ENDPOINT")
	kmsKeyId := requiredEnv("KMS_KEY_ID")
	// Demo key label persisted in the local store.
	keyName := "audit-event-signer"

	// On-disk store for encrypted signing key material. Override with
	// $ACS_ACCOUNT_STORE if /tmp is unwritable. The path is on the parent VM
	// (untrusted in the enclave model), which is fine — the contents are
	// only useful to the enclave that holds the matching attestation key.
	storePath := os.Getenv("ACS_ACCOUNT_STORE")
	if storePath == "" {
		storePath = "/tmp/enclave-kms-accounts.json"
	}
	store := newSigningKeyStore(storePath)
	fmt.Println("signing key store:", storePath)

	ac := signingClient{
		kmsKeyId:    kmsKeyId,
		kmsEndpoint: kmsEndpoint,
		store:       store,
		cid:         16,
		port:        5000,
	}

	fmt.Println("\n========================================")
	fmt.Println("Test 1: Encrypt/Decrypt")
	fmt.Println("========================================")
	testPlaintext := "SGVsbG8gV29ybGQh" // Base64("Hello World!")
	ac.testEncrypt(testPlaintext)

	fmt.Println("\n========================================")
	fmt.Println("Test 2: Generate Signing Key")
	fmt.Println("========================================")
	ac.generateSigningKey(keyName)

	fmt.Println("\n========================================")
	fmt.Println("Test 3: Sign Business Payload")
	fmt.Println("========================================")
	fmt.Printf("Key Name: %s\n", keyName)
	businessPayload := map[string]interface{}{
		"recordType": "audit_event",
		"recordId":   "audit-20260622-0001",
		"action":     "submit_to_chain",
		"timestamp":  "2026-06-22T12:00:00Z",
		"digest":     "sha256:4f1f2c1b8b36d5f7b0c2d4e6a8c0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6",
	}

	b, err := json.Marshal(businessPayload)
	if err != nil {
		log.Fatal("marshal business payload: ", err)
	}

	signedValue := ac.sign(kmsKeyId, keyName, string(b))
	fmt.Println("========================================")
	fmt.Println("Payload Signed Successfully")
	fmt.Println("========================================")
	fmt.Printf("Signature: %s\n", signedValue)
	fmt.Println("========================================")
}
