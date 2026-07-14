# Alibaba Cloud Enclave KMS Application Example

[中文](README_zh.md)

This example shows how to use Alibaba Cloud KMS and Enclave to protect signing private keys for blockchain-related business workflows. Before a business system submits payloads such as notarization records, audit events, approval results, or contract invocation requests, it can sign the payload with a protected signing private key.

In this example, the signing private key is generated inside the Enclave and encrypted with a KMS data key. The parent instance only stores encrypted key material. When a signing request is issued, the parent instance sends the payload to the Enclave through vsock. The Enclave uses the KMS Recipient mechanism to decrypt the data key and signing private key, then signs the payload inside the Enclave.

**Notes:**

- This example demonstrates how to protect signing key material in Alibaba Cloud Enclave with Enclave remote attestation and KMS. It is for reference only and should not be used directly in production.
- Users should integrate `kmstool-enclave-cli` into their own Enclave applications according to their business requirements.
- The example uses Go standard-library ECDSA P-256 and SHA-256 as the demonstration signing algorithm. When integrating with a specific blockchain network, adapt the key algorithm, payload encoding, and signature format to that chain.

For `kmstool-enclave-cli` usage, see [cmd/kmstool-enclave-cli/README.md](../../cmd/kmstool-enclave-cli/README.md).

## Security Properties

- The signing private key is generated inside the Enclave and never leaves the Enclave in plaintext.
- KMS validates Enclave remote attestation and encrypts the data key.
- Sensitive material is encrypted before it is written to the parent instance disk.
- Parent-to-Enclave communication uses vsock and is isolated from ordinary network access.

## Architecture

- **Enclave server**: runs inside the Enclave and provides:
  - **Encrypt/Decrypt**: tests KMS encryption and decryption. Encrypt does not use remote attestation, while Decrypt does.
  - **GenerateSigningKey**: generates an ECDSA signing private key and encrypts it with a KMS data key.
  - **Sign**: signs a payload with the private key decrypted inside the Enclave.
- **Parent-side client**: runs on the parent instance and communicates with the Enclave through vsock.
- **KMS**: provides encryption services. Decrypt and GenerateDataKey use remote-attestation-based access control.
- **Local JSON file**: parent-side example storage for encrypted signing key material.

**Details**:

- `Encrypt` is a regular KMS API call and does not use Enclave remote attestation.
- `Decrypt` and `GenerateDataKey` use the Recipient mechanism with an Enclave Attestation Report.
- The parent instance only stores the KMS-encrypted data key and encrypted signing private key. It cannot directly obtain plaintext private keys.

## Prerequisites

### 1. KMS Setup

**Note: Currently, only KMS dedicated endpoints are supported.**

1. Create a KMS instance in the KMS console.
2. Create a KMS key in the KMS instance.
3. Record the KMS key ID, such as `key-xxxx`.
4. Record the dedicated endpoint, such as `kst-xxxx.cryptoservice.kms.aliyuncs.com`.
5. Download the CA certificate of the dedicated KMS instance.

### 2. RAM Role Configuration

Create a RAM policy, attach it to a RAM Role, and attach the RAM Role to the Enclave ECS instance. The role needs at least the following permissions:

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "acs:kms:*:*:key/<your-kms-key-id>"
    }
  ]
}
```

### 3. ECS Instance Setup

Purchase an Enclave ECS instance and initialize the Enclave environment:

1. Follow the [official documentation](https://www.alibabacloud.com/help/en/ecs/user-guide/build-a-confidential-computing-environment-by-using-enclave) to initialize the environment manually.
2. Configure the Enclave allocator according to the ECS instance size and the resources required by this example.

The example run script uses 2 vCPUs and 512 MiB Enclave memory by default. Make sure the Enclave allocator reserves at least enough resources for that configuration. For local validation, 2 vCPUs and 4096 MiB `memory_mib` can be used as a reference, but the final values should follow the ECS instance size and other Enclave workloads on the host.

## Run the Example

### Step 1: Configure the Application

Enter the example directory:

```bash
cd examples/enclave-kms
```

Set the KMS dedicated endpoint and KMS key ID:

```bash
export KMS_ENDPOINT="kst-xxx.cryptoservice.kms.aliyuncs.com"
export KMS_KEY_ID="key-xxxx"
```

### Step 2: Prepare the CA Certificate

Put the CA certificate of the dedicated KMS instance in the `enclave` directory:

```bash
cp /path/to/downloaded-ca.pem enclave/ca.pem
```

Make sure `enclave/Dockerfile` contains:

```dockerfile
COPY examples/enclave-kms/enclave/ca.pem /app/ca.pem
```

### Step 3: Start the Network Proxy

Start the `socat-vsock` proxy for the KMS dedicated endpoint on the parent instance:

```bash
socat-vsock vsock-listen:8000,fork,reuseaddr tcp-connect:${KMS_ENDPOINT}:443
```

Keep this process running. You can run it in the background or inside screen/tmux.

### Step 4: Build and Run the Enclave

```bash
cd enclave
sh build_enclave_and_run.sh
```

The script builds the Docker image and starts the Enclave. After the build, PCR values are written to `enclave_server.log`:

```bash
grep PCR enclave_server.log
```

You should see output similar to:

```text
    "PCR11": "c879b0a08cfc204f8ebd01d673aca94918387ebade25fe9ca1a2cb0f89f81742",
    "PCR8": "3deb708249668342e63be263f8aaa4dcf5a1542a2b011470a4dc319189fc560d",
    "PCR9": "b5753ad8242e1c3b8150caf7098f0aea082f64bcc49f04ae440bef5401e02575"
```

**Important**: Save PCR8, PCR9, PCR11, and PCR12 if image signing is enabled. These values are used for production RAM policy configuration.

### Step 5: Run the Parent-Side Client

Open another terminal and make sure `KMS_ENDPOINT` and `KMS_KEY_ID` are set. `appClient` writes encrypted signing key material to `/tmp/enclave-kms-accounts.json` by default; to use a different path, set `ACS_ACCOUNT_STORE` before running it:

```bash
export KMS_ENDPOINT="kst-xxx.cryptoservice.kms.aliyuncs.com"
export KMS_KEY_ID="key-xxxx"
# Optional: change the local path for encrypted signing key material
# export ACS_ACCOUNT_STORE=/var/lib/enclave-kms/signing-keys.json

cd examples/enclave-kms/parent
sh build_client.sh
./appClient
```

### Expected Output

```text
signing key store: /tmp/enclave-kms-accounts.json

========================================
Test 1: Encrypt/Decrypt
========================================
Encrypt/Decrypt Test Successful
========================================
Original Plaintext : SGVsbG8gV29ybGQh
Ciphertext         : MTIzNDU2Nzg5MA==...
Decrypted Plaintext: SGVsbG8gV29ybGQh
========================================

========================================
Test 2: Generate Signing Key
========================================
========================================
Signing Key Generated Successfully
========================================
Key Name           : audit-event-signer
Key Handle         : 0x092FE569c7732402a0f25c0F982ee5a1ad6Cc185
Encrypted Data Key : a2V5LXBoeno2OGY5...
Encrypted Sign Key : zRN6O9i2uBKSuvxCA/w27v...
========================================
signing key audit-event-signer saved to /tmp/enclave-kms-accounts.json

========================================
Test 3: Sign Business Payload
========================================
Key Name: audit-event-signer
========================================
Retrieved Signing Key
========================================
Key Handle         : 0x092FE569c7732402a0f25c0F982ee5a1ad6Cc185
Encrypted Data Key : a2V5LXBoeno2OGY5...
Encrypted Sign Key : zRN6O9i2uBKSuvxCA/w27v...
========================================
========================================
Payload Signed Successfully
========================================
Signature: 0xe19e7c7b0ad7dcad820e2137d95e8eec1ec1d3c87cfe55c1c15ef48acd554c2977b5ec166d36b56cc5fef880c370489d74c3aeee6ff16abd8eff6d47b2d3f30801
========================================
```

### Step 6: Configure a PCR-Based RAM Policy (Recommended)

For stronger security, use PCR values to restrict KMS key access to a specific Enclave image.

**Note**:

- PCR conditions apply only to KMS operations that use Recipient: `Decrypt` and `GenerateDataKey`.

After retrieving PCR values from `enclave_server.log`, update the RAM policy:

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "acs:kms:<region>:<account-id>:key/<key-id>",
      "Condition": {
        "StringEquals": {
          "kms:RecipientAttestation:PCR8": "<your-pcr8>",
          "kms:RecipientAttestation:PCR9": "<your-pcr9>",
          "kms:RecipientAttestation:PCR11": "<your-pcr11>",
          "kms:RecipientAttestation:PCR12": "<your-pcr12>"
        }
      }
    },
    {
      "Effect": "Allow",
      "Action": [
        "kms:Encrypt"
      ],
      "Resource": "acs:kms:<region>:<account-id>:key/<key-id>"
    }
  ]
}
```

Replace the placeholders with actual PCR values:

- Replace `<your-pcr8>` with the actual PCR8 value.
- Replace `<your-pcr9>` with the actual PCR9 value.
- Replace `<your-pcr11>` with the actual PCR11 value.
- Replace `<your-pcr12>` with the actual PCR12 value if image signing is enabled.

After this policy is configured, only code running in an Enclave whose PCR values match the policy can access the KMS key. If PCR values do not match, you should see an error similar to:

```text
========================================
Test 1: Encrypt/Decrypt
========================================
Error from enclave: KMS Decrypt failed: ...
Error from enclave: KMS GenerateDataKey failed: Error: GenerateDataKey failed: KMSAPIError: KMS API GenerateDataKey failed (SDKError:
   StatusCode: 403
   Code: Forbidden.NoPermission
   Message: code: 403, This operation for <your-keyid> is forbidden by permission system. request id: <request-id>
   Data: {"Code":"Forbidden.NoPermission","HttpStatus":403,"Message":"This operation for <your-keyid> is forbidden by permission system.","RequestId":"<request-id>"}
)
```

### Step 7: View Local Key Material

After `appClient` runs, encrypted signing key material is written to the local JSON file on the parent instance:

```bash
cat /tmp/enclave-kms-accounts.json
```

If `ACS_ACCOUNT_STORE` was set before running `appClient`, inspect that path instead.

Example output:

```json
[
  {
    "kmsKeyId": "key-phzz...",
    "name": "audit-event-signer",
    "keyHandle": "0x092FE569...",
    "encryptedDataKey": "a2V5LXBoeno2OGY5...",
    "encryptedSigningKey": "zRN6O9i2uBKSuvxCA/w27v..."
  }
]
```

The file only contains KMS-encrypted ciphertext. Plaintext can only be recovered through the Enclave + KMS Recipient flow.

## Troubleshooting

### Permission Issues

If you see `Forbidden.NoPermission`, check:

1. The RAM Role is attached to the ECS instance.
2. The RAM policy includes the required KMS permissions.
3. If PCR conditions are configured, the PCR values match the running Enclave image.

### Enclave Startup Failure

Check:

1. The Enclave allocator is configured and running.
2. The Docker image was built successfully.
3. Sufficient CPU and memory resources have been allocated.

### Vsock Connection Failure

Check:

1. The Enclave is running: `enclave-cli describe-enclaves`.
2. The `socat-vsock` proxy is still running.
3. The expected CID (`16`) and port (`5000`) are used.

## Cleanup

Terminate the Enclave:

```bash
enclave-cli terminate-enclave --enclave-id <ENCLAVE_ID>
```

Delete the Docker image:

```bash
docker rmi enclave-kms-example:latest
```
