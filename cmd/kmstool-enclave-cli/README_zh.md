# kmstool-enclave-cli 使用说明

[English](README.md)

`kmstool-enclave-cli` 是用于在阿里云 Enclave 环境中，基于 Enclave 远程证明机制访问 KMS 服务的命令行工具。

## 核心功能

- **genkey**：基于 Enclave 远程证明机制，调用 KMS GenerateDataKey API 生成数据密钥
- **decrypt**：基于 Enclave 远程证明机制，调用 KMS Decrypt API 解密 KMS 密文
- **encrypt**：调用 KMS Encrypt API 加密明文数据，不使用 Enclave 远程证明机制

**重要说明**：

- `genkey` 和 `decrypt` 使用 KMS Recipient 机制，通过 Enclave Quote 远程证明，确保 KMS 返回的明文只能在可信 Enclave 内解开
- `encrypt` 是普通 KMS 加密操作，不涉及 Enclave 远程证明；它保留在工具中主要用于链路测试或示例程序生成密文
- 当前工具默认通过父实例上的 vsock 代理访问 KMS 专属网关，代理端口默认 `8000`

## 命令用法

### 1. genkey - 生成数据密钥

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

**必需参数**：

- `--endpoint`：KMS 专属网关地址，不含 `https://` 前缀，如 `kst-xxx.cryptoservice.kms.aliyuncs.com`
- `--access-key-id`：访问密钥 ID
- `--access-key-secret`：访问密钥 Secret
- `--key-id`：KMS 主密钥 ID，格式如 `key-xxxx`

**可选参数**：

- `--key-spec`：数据密钥规格，支持 `AES_256` 和 `AES_128`，默认 `AES_256`
- `--security-token`：临时安全令牌，使用 RAM Role 获取 STS 凭据时需要
- `--ca-cert`：CA 证书文件路径，访问 KMS 专属网关时通常需要
- `--proxy-port`：父实例 vsock 代理端口，必须大于 `0`，默认 `8000`

**输出**：

```text
CIPHERTEXT: <base64-encoded-encrypted-data-key>
PLAINTEXT: <base64-encoded-plaintext-data-key>
```

**示例**：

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

**注意**：`genkey` 默认使用 Recipient 机制进行远程证明。

### 2. decrypt - 解密密文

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

**必需参数**：

- `--endpoint`：KMS 专属网关地址，不含 `https://` 前缀，如 `kst-xxx.cryptoservice.kms.aliyuncs.com`
- `--access-key-id`：访问密钥 ID
- `--access-key-secret`：访问密钥 Secret
- `--ciphertext`：Base64 编码的 KMS 密文

**可选参数**：

- `--security-token`：临时安全令牌，使用 RAM Role 获取 STS 凭据时需要
- `--ca-cert`：CA 证书文件路径，访问 KMS 专属网关时通常需要
- `--proxy-port`：父实例 vsock 代理端口，必须大于 `0`，默认 `8000`

**输出**：

```text
PLAINTEXT: <base64-encoded-plaintext>
```

**示例**：

```bash
kmstool-enclave-cli decrypt \
  --endpoint kst-xxx.cryptoservice.kms.aliyuncs.com \
  --access-key-id <your-ak> \
  --access-key-secret <your-sk> \
  --security-token <your-security-token> \
  --ca-cert /app/ca.pem \
  --ciphertext <your-kms-ciphertext>
```

### 3. encrypt - 加密明文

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

**必需参数**：

- `--endpoint`：KMS 专属网关地址，不含 `https://` 前缀，如 `kst-xxx.cryptoservice.kms.aliyuncs.com`
- `--access-key-id`：访问密钥 ID
- `--access-key-secret`：访问密钥 Secret
- `--key-id`：KMS 主密钥 ID，格式如 `key-xxxx`
- `--plaintext`：Base64 编码的明文

**可选参数**：

- `--security-token`：临时安全令牌，使用 RAM Role 获取 STS 凭据时需要
- `--ca-cert`：CA 证书文件路径，访问 KMS 专属网关时通常需要
- `--proxy-port`：父实例 vsock 代理端口，必须大于 `0`，默认 `8000`

**输出**：

```text
CIPHERTEXT: <base64-encoded-ciphertext>
```

**示例**：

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

**重要说明**：

- `encrypt` 不使用 Enclave 远程证明机制，这是普通 KMS Encrypt 调用
- 加密后的密文可以存储在父实例或外部存储中；后续在 Enclave 内使用 `decrypt` 时才会进行远程证明

## 远程证明机制

`genkey` 和 `decrypt` 默认启用 Enclave 远程证明机制（Recipient），确保 KMS 返回的明文只能在 Enclave 内解密：

1. 工具在 Enclave 内生成临时 RSA 密钥对，私钥仅保留在 Enclave 内存中。
2. 工具将临时公钥写入 `extendUserData`，并生成包含该摘要和 PCR 值的 Enclave Quote。
3. 工具将 Quote 和 `extendUserData` 作为 KMS Recipient 参数发送给 KMS。
4. KMS 验证 Quote、PCR 条件和调用方权限后，使用 Recipient 公钥加密明文。
5. 工具使用 Enclave 内的临时私钥解密响应，输出 Base64 明文。
6. 请求结束后，临时私钥不再保留。

如果 RAM 策略中配置了 `kms:RecipientAttestation:*` 条件，PCR 匹配由 KMS 在处理 Recipient 时完成。

## 环境配置

### 启动 Vsock 代理

在父实例上运行：

```bash
socat-vsock vsock-listen:8000,fork,reuseaddr \
  tcp-connect:kst-xxx.cryptoservice.kms.aliyuncs.com:443
```

`kmstool-enclave-cli` 默认连接父实例的 vsock 端口 `8000`。如需使用其他端口，通过 `--proxy-port` 指定。

### 准备 CA 证书

从 KMS 控制台下载专属实例的 CA 证书，放入 Enclave 镜像：

```dockerfile
COPY ca.pem /app/ca.pem
```

运行命令时通过 `--ca-cert /app/ca.pem` 指定证书路径。

## 在代码中使用

示例应用可以通过执行 `kmstool-enclave-cli` 并解析固定输出前缀来获取结果。

### Go 语言示例

#### 生成数据密钥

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

#### 解密数据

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

### Bash 脚本示例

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

echo "数据密钥密文: $DATA_KEY_CIPHERTEXT"
echo "数据密钥明文: $DATA_KEY_PLAINTEXT"

DECRYPT_OUTPUT=$(kmstool-enclave-cli decrypt \
  --endpoint kst-xxx.cryptoservice.kms.aliyuncs.com \
  --access-key-id "$ACCESS_KEY_ID" \
  --access-key-secret "$ACCESS_KEY_SECRET" \
  --security-token "$SECURITY_TOKEN" \
  --ca-cert /app/ca.pem \
  --ciphertext "$CIPHERTEXT")

PLAINTEXT=$(echo "$DECRYPT_OUTPUT" | awk -F': ' '/^PLAINTEXT:/{print $2}')
echo "明文: $PLAINTEXT"
```

### 其他说明

- 其他语言可使用类似方式调用 CLI 工具，并解析 `CIPHERTEXT:`、`PLAINTEXT:` 输出前缀
- 在研发阶段，可以通过 debug 模式启动 Enclave 观察 Enclave 内部输出
