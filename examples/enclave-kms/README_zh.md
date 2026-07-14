# 阿里云 Enclave KMS 应用示例

[English](README.md)

本示例展示如何使用阿里云 KMS 与 Enclave 保护区块链业务中的签名私钥。业务系统在提交存证记录、审计事件、流程审批结果或合约调用请求前，可以使用一把受保护的签名私钥对待提交 payload 进行签名。

示例中，签名私钥在 Enclave 内生成，并使用 KMS 数据密钥加密；父实例只保存加密后的密钥材料。业务发起签名时，父实例通过 vsock 将待签名 payload 发送给 Enclave，Enclave 通过 KMS Recipient 机制解密数据密钥和签名私钥，并在 Enclave 内完成签名。

**注意：**

- 本应用示例旨在演示如何在阿里云 Enclave 环境中，基于 Enclave 的远程证明机制与 KMS 保护签名密钥材料，仅供参考，不应直接用于生产环境
- 使用者应根据实际业务需求，在其 Enclave 应用中自行集成 `kmstool-enclave-cli` 工具实现实际业务逻辑
- 示例使用 Go 标准库 ECDSA P-256 + SHA-256 作为演示签名算法；实际接入具体区块链网络时，可按目标链的密钥算法、payload 编码和签名格式进行适配

`kmstool-enclave-cli` 工具使用说明详见 [cmd/kmstool-enclave-cli/README_zh.md](../../cmd/kmstool-enclave-cli/README_zh.md)。

## 安全特性

- 签名私钥在 Enclave 内部生成，永不以明文形式离开 Enclave
- KMS 基于 Enclave 的远程证明验证，并加密数据密钥
- 所有敏感数据在写入父实例磁盘之前都已加密
- 父实例与 Enclave 之间的通信使用 vsock，与普通网络隔离

## 架构

- **Enclave 服务端**：运行在 Enclave 内部，提供以下功能：
  - **Encrypt/Decrypt**：测试 KMS 加密和解密功能（Encrypt 不使用远程证明，Decrypt 使用远程证明）
  - **GenerateSigningKey**：生成 ECDSA 签名私钥，并使用 KMS 数据密钥加密私钥
  - **Sign**：使用 Enclave 内解密出的私钥完成 payload 签名
- **父实例客户端**：运行在父实例上，通过 vsock 与 Enclave 通信
- **KMS**：提供加密服务，Decrypt 和 GenerateDataKey 使用基于远程证明的访问控制
- **本地 JSON 文件**：父实例侧示例存储，用于保存加密后的签名密钥材料

**说明**：

- `Encrypt` 是普通的 KMS API 调用，不使用 Enclave 远程证明机制
- `Decrypt`、`GenerateDataKey` 使用 Recipient 机制，通过 Enclave Attestation Report 进行远程证明
- 父实例只保存 KMS 加密后的数据密钥和签名私钥密文，不能直接得到明文私钥

## 前置要求

### 1. KMS 配置

**注意：目前仅支持通过 KMS 专属网关访问。**

1. 在 KMS 控制台创建 KMS 实例
2. 在 KMS 实例中创建用户主密钥
3. 记录主密钥 ID，格式如 `key-xxxx`
4. 记录专属网关地址，格式如 `kst-xxxx.cryptoservice.kms.aliyuncs.com`
5. 下载专属实例的 CA 证书

### 2. RAM 角色配置

创建 RAM 策略并绑定到一个 RAM 角色，同时将 RAM 角色附加到 Enclave ECS 实例，配置以下权限策略：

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

### 3. ECS 实例设置

购买 Enclave ECS 并在 ECS 实例上初始化 Enclave 环境：

1. 参考 [官方文档](https://help.aliyun.com/zh/ecs/user-guide/build-a-confidential-computing-environment-by-using-enclave) 进行手动初始化
2. 根据 ECS 实例规格和本示例所需资源配置 Enclave allocator

本示例启动脚本默认使用 2 vCPU、512 MiB Enclave 内存。请确保 Enclave allocator 至少预留不小于该配置的资源；本地验证时可以参考预留 2 vCPU、4096 MiB `memory_mib`，但最终值应根据 ECS 实例规格和同机其他 Enclave 用量调整。

## 运行步骤

### 步骤 1：配置应用程序

进入示例目录：

```bash
cd examples/enclave-kms
```

设置 KMS 专属网关地址和 KMS 主密钥 ID：

```bash
export KMS_ENDPOINT="kst-xxx.cryptoservice.kms.aliyuncs.com"
export KMS_KEY_ID="key-xxxx"
```

### 步骤 2：准备 CA 证书

将专属 KMS 实例的 CA 证书放置在 `enclave` 目录：

```bash
cp /path/to/downloaded-ca.pem enclave/ca.pem
```

确保 `enclave/Dockerfile` 中包含此行：

```dockerfile
COPY examples/enclave-kms/enclave/ca.pem /app/ca.pem
```

### 步骤 3：启动网络代理

在父实例上启动 `socat-vsock` 代理专属 KMS 域名：

```bash
socat-vsock vsock-listen:8000,fork,reuseaddr tcp-connect:${KMS_ENDPOINT}:443
```

保持此进程运行（可在后台运行或使用 screen/tmux）。

### 步骤 4：构建并运行 Enclave

```bash
cd enclave
sh build_enclave_and_run.sh
```

该脚本会构建并启动 Enclave。构建完成后，PCR 值会保存在 `enclave_server.log` 文件中：

```bash
grep PCR enclave_server.log
```

你会看到类似以下的输出：

```text
    "PCR11": "c879b0a08cfc204f8ebd01d673aca94918387ebade25fe9ca1a2cb0f89f81742",
    "PCR8": "3deb708249668342e63be263f8aaa4dcf5a1542a2b011470a4dc319189fc560d",
    "PCR9": "b5753ad8242e1c3b8150caf7098f0aea082f64bcc49f04ae440bef5401e02575"
```

**重要**：保存 PCR8、PCR9、PCR11、PCR12（如启用镜像签名）的值，用于配置生产环境的 RAM 策略。

### 步骤 5：运行父实例客户端

打开另一个终端，确认该终端中已设置 `KMS_ENDPOINT` 和 `KMS_KEY_ID`。`appClient` 默认将加密后的签名密钥材料写入 `/tmp/enclave-kms-accounts.json`；如需修改路径，可在运行前设置 `ACS_ACCOUNT_STORE`：

```bash
export KMS_ENDPOINT="kst-xxx.cryptoservice.kms.aliyuncs.com"
export KMS_KEY_ID="key-xxxx"
# 可选：修改加密签名密钥材料的本地保存路径
# export ACS_ACCOUNT_STORE=/var/lib/enclave-kms/signing-keys.json

cd examples/enclave-kms/parent
sh build_client.sh
./appClient
```

### 预期输出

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

### 步骤 6：配置基于 PCR 的 RAM 策略（推荐）

为了增强安全性，建议使用 PCR 值来限制只有特定的 Enclave 镜像可以访问 KMS 密钥。

**注意**：

- PCR 条件仅应用于使用 Recipient 机制的 KMS 操作（`Decrypt`、`GenerateDataKey`）

从 `enclave_server.log` 获取 PCR 值后，更新 RAM 策略：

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

使用实际的 PCR 值替换策略中的占位符：

- 替换 `<your-pcr8>` 为实际的 PCR8 值
- 替换 `<your-pcr9>` 为实际的 PCR9 值
- 替换 `<your-pcr11>` 为实际的 PCR11 值
- 替换 `<your-pcr12>` 为实际的 PCR12 值（如果启用了镜像签名）

这样配置后，只有运行在 Enclave 中且 PCR 值匹配的代码才能访问 KMS 密钥，提供了基于远程证明的安全保障。当 PCR 不匹配时，预期会看到如下报错：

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

### 步骤 7：查看本地密钥材料

运行 `appClient` 后，加密后的签名密钥材料会写入父实例本地 JSON 文件：

```bash
cat /tmp/enclave-kms-accounts.json
```

如果运行前设置了 `ACS_ACCOUNT_STORE`，请查看对应路径。

输出形如：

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

文件中只有 KMS 加密后的密文，需要通过 Enclave + KMS Recipient 流程才能解出。

## 问题排查

### 权限问题

如果遇到 `Forbidden.NoPermission` 错误，请检查：

1. RAM 角色已附加到 ECS 实例
2. RAM 策略包含所需的 KMS 权限
3. 如果使用了 PCR 条件，确认 PCR 值正确匹配

### Enclave 启动失败

检查：

1. Enclave 分配器已配置并运行
2. Docker 镜像构建成功
3. 已分配足够的 CPU 和内存资源

### vsock 连接失败

验证：

1. Enclave 正在运行：`enclave-cli describe-enclaves`
2. `socat-vsock` 代理正在运行
3. 使用正确的 CID（16）和端口（5000）

## 清理

停止 Enclave：

```bash
enclave-cli terminate-enclave --enclave-id <ENCLAVE_ID>
```

删除 Docker 镜像：

```bash
docker rmi enclave-kms-example:latest
```
