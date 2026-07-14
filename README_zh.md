# ACS Apsara Enclave

[English](README.md)

ACS Apsara Enclave 提供面向阿里云 Enclave 的开源工具集，帮助开发者构建和运行基于阿里云 Enclave 的应用。

## 内容

- **阿里云 Enclave SDK**：提供 Enclave attestation 相关 SDK 组件，包括在阿里云 Enclave 内生成 attestation quote 等能力。
- **KMS 工具**：提供基于 Enclave attestation 的 KMS 访问工具，确保只有预期 Enclave 应用才能访问 KMS API，详情参考 [kmstool-enclave-cli 使用说明](cmd/kmstool-enclave-cli/README_zh.md)。
- **示例应用**：提供可运行示例，展示阿里云 Enclave 组件如何在端到端应用中组合使用。
    - 基于 Enclave 的 KMS 密钥保护：[Enclave KMS 应用示例](examples/enclave-kms/README_zh.md)。

## 许可证

Apache-2.0，见 [LICENSE](LICENSE)。
