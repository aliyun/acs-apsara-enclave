# ACS Apsara Enclave

[中文](README_zh.md)

ACS Apsara Enclave provides an open-source toolkit for Alibaba Cloud Enclave, helping developers build and run applications based on Alibaba Cloud Enclave.

## Contents

- **Alibaba Cloud Enclave SDK**: provides SDK components for Enclave attestation, including generating attestation quotes inside Alibaba Cloud Enclave.
- **KMS tools**: provide KMS access tools based on Enclave attestation, ensuring that only expected Enclave applications can access KMS APIs. For details, see the [kmstool-enclave-cli guide](cmd/kmstool-enclave-cli/README.md).
- **Example applications**: provide runnable examples that show how Alibaba Cloud Enclave components can be used together in an end-to-end application.
    - KMS key protection based on Enclave: [Enclave KMS application example](examples/enclave-kms/README.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
