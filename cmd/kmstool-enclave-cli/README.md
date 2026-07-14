# kmstool-enclave-cli Guide

[中文](README_zh.md)

`kmstool-enclave-cli` is a command-line tool for accessing Alibaba Cloud KMS from an Alibaba Cloud Enclave environment with Enclave remote attestation.

## Core Features

- **genkey**: calls the KMS GenerateDataKey API with Enclave remote attestation to generate a data key.
- **decrypt**: calls the KMS Decrypt API with Enclave remote attestation to decrypt KMS ciphertext.
- **encrypt**: calls the KMS Encrypt API to encrypt plaintext, without Enclave remote attestation.

**Important notes**:

- `genkey` and `decrypt` use the KMS Recipient mechanism and Enclave Quote attestation, so KMS plaintext can only be opened inside the trusted Enclave.
- `encrypt` is a regular KMS encryption operation and does not involve Enclave remote attestation. It is kept in the tool mainly for link testing and for example programs that need to generate ciphertext.
- The tool accesses the KMS dedicated endpoint through a vsock proxy on the parent instance by default. The default proxy port is `8000`.

## Commands

### 1. genkey - Generate a Data Key

```bash
kmstool-enclave-cli genkey \
  --endpoint <kms-endpoint> \
  --access-key-id <access-key-id> \
  --access-key-secret <access-key-secret> \
  --key-id <kms-key-id> \
  [--key-spec <AES_256|AES_128>] \
  [--security-token <token>] \
  [--ca-cert <ca-cert-path>] \
  [--proxy-port <port>]
```

**Required parameters**:

- `--endpoint`: KMS dedicated endpoint without the `https://` prefix, such as `kst-xxx.cryptoservice.kms.aliyuncs.com`.
- `--access-key-id`: AccessKey ID.
- `--access-key-secret`: AccessKey Secret.
- `--key-id`: KMS key ID, such as `key-xxxx`.

**Optional parameters**:

- `--key-spec`: data key spec. Supported values are `AES_256` and `AES_128`. Default: `AES_256`.
- `--security-token`: temporary security token, required when using STS credentials obtained through a RAM Role.
- `--ca-cert`: CA certificate file path. Usually required when accessing a KMS dedicated endpoint.
- `--proxy-port`: parent-instance vsock proxy port. Must be greater than `0`. Default: `8000`.

**Output**:

```text
CIPHERTEXT: <base64-encoded-encrypted-data-key>
PLAINTEXT: <base64-encoded-plaintext-data-key>
```

**Example**:

```bash
kmstool-enclave-cli genkey \
  --endpoint kst-xxx.cryptoservice.kms.aliyuncs.com \
  --access-key-id <your-ak> \
  --access-key-secret <your-sk> \
  --security-token <your-security-token> \
  --key-id key-************** \
  --ca-cert /app/ca.pem \
  --key-spec AES_256
```

**Note**: `genkey` uses the Recipient attestation flow by default.

### 2. decrypt - Decrypt Ciphertext

```bash
kmstool-enclave-cli decrypt \
  --endpoint <kms-endpoint> \
  --access-key-id <access-key-id> \
  --access-key-secret <access-key-secret> \
  --ciphertext <base64-ciphertext> \
  [--security-token <token>] \
  [--ca-cert <ca-cert-path>] \
  [--proxy-port <port>]
```

**Required parameters**:

- `--endpoint`: KMS dedicated endpoint without the `https://` prefix, such as `kst-xxx.cryptoservice.kms.aliyuncs.com`.
- `--access-key-id`: AccessKey ID.
- `--access-key-secret`: AccessKey Secret.
- `--ciphertext`: Base64-encoded KMS ciphertext.

**Optional parameters**:

- `--security-token`: temporary security token, required when using STS credentials obtained through a RAM Role.
- `--ca-cert`: CA certificate file path. Usually required when accessing a KMS dedicated endpoint.
- `--proxy-port`: parent-instance vsock proxy port. Must be greater than `0`. Default: `8000`.

**Output**:

```text
PLAINTEXT: <base64-encoded-plaintext>
```

**Example**:

```bash
kmstool-enclave-cli decrypt \
  --endpoint kst-xxx.cryptoservice.kms.aliyuncs.com \
  --access-key-id <your-ak> \
  --access-key-secret <your-sk> \
  --security-token <your-security-token> \
  --ca-cert /app/ca.pem \
  --ciphertext <your-kms-ciphertext>
```

### 3. encrypt - Encrypt Plaintext

```bash
kmstool-enclave-cli encrypt \
  --endpoint <kms-endpoint> \
  --access-key-id <access-key-id> \
  --access-key-secret <access-key-secret> \
  --key-id <kms-key-id> \
  --plaintext <base64-plaintext> \
  [--security-token <token>] \
  [--ca-cert <ca-cert-path>] \
  [--proxy-port <port>]
```

**Required parameters**:

- `--endpoint`: KMS dedicated endpoint without the `https://` prefix, such as `kst-xxx.cryptoservice.kms.aliyuncs.com`.
- `--access-key-id`: AccessKey ID.
- `--access-key-secret`: AccessKey Secret.
- `--key-id`: KMS key ID, such as `key-xxxx`.
- `--plaintext`: Base64-encoded plaintext.

**Optional parameters**:

- `--security-token`: temporary security token, required when using STS credentials obtained through a RAM Role.
- `--ca-cert`: CA certificate file path. Usually required when accessing a KMS dedicated endpoint.
- `--proxy-port`: parent-instance vsock proxy port. Must be greater than `0`. Default: `8000`.

**Output**:

```text
CIPHERTEXT: <base64-encoded-ciphertext>
```

**Example**:

```bash
kmstool-enclave-cli encrypt \
  --endpoint kst-xxx.cryptoservice.kms.aliyuncs.com \
  --access-key-id <your-ak> \
  --access-key-secret <your-sk> \
  --security-token <your-security-token> \
  --key-id key-************** \
  --ca-cert /app/ca.pem \
  --plaintext SGVsbG8gV29ybGQ=
```

**Important notes**:

- `encrypt` does not use Enclave remote attestation. It is a regular KMS Encrypt call.
- The encrypted ciphertext can be stored on the parent instance or in external storage. Remote attestation happens later when `decrypt` is invoked inside the Enclave.

## Remote Attestation Flow

`genkey` and `decrypt` enable Enclave remote attestation through KMS Recipient by default, ensuring that plaintext returned by KMS can only be decrypted inside the Enclave:

1. The tool generates a temporary RSA key pair inside the Enclave. The private key remains only in Enclave memory.
2. The tool writes the temporary public key into `extendUserData` and generates an Enclave Quote that binds the digest and current PCR values.
3. The tool sends the Quote and `extendUserData` to KMS as the `Recipient` parameter.
4. After KMS verifies the Quote, PCR conditions, and caller permissions, it encrypts plaintext with the Recipient public key.
5. The tool decrypts the response with the temporary private key inside the Enclave and outputs Base64 plaintext.
6. The temporary private key is not retained after the request.

If the RAM policy includes `kms:RecipientAttestation:*` conditions, KMS performs PCR matching while processing the Recipient request.

## Environment Setup

### Start the Vsock Proxy

Run the proxy on the parent instance:

```bash
socat-vsock vsock-listen:8000,fork,reuseaddr \
  tcp-connect:kst-xxx.cryptoservice.kms.aliyuncs.com:443
```

`kmstool-enclave-cli` connects to parent-instance vsock port `8000` by default. Use `--proxy-port` to specify a different port.

### Prepare the CA Certificate

Download the CA certificate of the KMS dedicated instance from the KMS console and copy it into the Enclave image:

```dockerfile
COPY ca.pem /app/ca.pem
```

Specify the certificate path with `--ca-cert /app/ca.pem` when running commands.

## Calling from Code

An application can execute `kmstool-enclave-cli` and parse its fixed output prefixes.

### Go Examples

#### Generate a Data Key

```go
func callKMSGenerateDataKey(akId, akSecret, token, endpoint, keyId string) (plaintext, ciphertext string) {
    cmd := exec.Command("/app/kmstool-enclave-cli",
        "genkey",
        "--endpoint", endpoint,
        "--access-key-id", akId,
        "--access-key-secret", akSecret,
        "--security-token", token,
        "--key-id", keyId,
        "--ca-cert", "/app/ca.pem",
    )

    output, err := cmd.Output()
    if err != nil {
        log.Fatal(err)
    }

    lines := strings.Split(string(output), "\n")
    for _, line := range lines {
        if strings.HasPrefix(line, "CIPHERTEXT:") {
            ciphertext = strings.TrimSpace(strings.TrimPrefix(line, "CIPHERTEXT:"))
        } else if strings.HasPrefix(line, "PLAINTEXT:") {
            plaintext = strings.TrimSpace(strings.TrimPrefix(line, "PLAINTEXT:"))
        }
    }

    return
}
```

#### Decrypt Data

```go
func callKMSDecrypt(akId, akSecret, token, endpoint, ciphertext string) string {
    cmd := exec.Command("/app/kmstool-enclave-cli",
        "decrypt",
        "--endpoint", endpoint,
        "--access-key-id", akId,
        "--access-key-secret", akSecret,
        "--security-token", token,
        "--ciphertext", ciphertext,
        "--ca-cert", "/app/ca.pem",
    )

    output, err := cmd.Output()
    if err != nil {
        log.Fatal(err)
    }

    lines := strings.Split(string(output), "\n")
    for _, line := range lines {
        if strings.HasPrefix(line, "PLAINTEXT:") {
            return strings.TrimSpace(strings.TrimPrefix(line, "PLAINTEXT:"))
        }
    }

    return ""
}
```

### Bash Example

```bash
#!/bin/bash

GENKEY_OUTPUT=$(kmstool-enclave-cli genkey \
  --endpoint kst-xxx.cryptoservice.kms.aliyuncs.com \
  --access-key-id "$ACCESS_KEY_ID" \
  --access-key-secret "$ACCESS_KEY_SECRET" \
  --security-token "$SECURITY_TOKEN" \
  --key-id key-xxxx \
  --ca-cert /app/ca.pem)

DATA_KEY_CIPHERTEXT=$(echo "$GENKEY_OUTPUT" | awk -F': ' '/^CIPHERTEXT:/{print $2}')
DATA_KEY_PLAINTEXT=$(echo "$GENKEY_OUTPUT" | awk -F': ' '/^PLAINTEXT:/{print $2}')

echo "data key ciphertext: $DATA_KEY_CIPHERTEXT"
echo "data key plaintext: $DATA_KEY_PLAINTEXT"

DECRYPT_OUTPUT=$(kmstool-enclave-cli decrypt \
  --endpoint kst-xxx.cryptoservice.kms.aliyuncs.com \
  --access-key-id "$ACCESS_KEY_ID" \
  --access-key-secret "$ACCESS_KEY_SECRET" \
  --security-token "$SECURITY_TOKEN" \
  --ca-cert /app/ca.pem \
  --ciphertext "$CIPHERTEXT")

PLAINTEXT=$(echo "$DECRYPT_OUTPUT" | awk -F': ' '/^PLAINTEXT:/{print $2}')
echo "plaintext: $PLAINTEXT"
```

### Notes

- Other languages can call the CLI in the same way and parse the `CIPHERTEXT:` and `PLAINTEXT:` output prefixes.
- During development, you can start the Enclave in debug mode to observe Enclave-side output.
