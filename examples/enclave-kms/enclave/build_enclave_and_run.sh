#!/bin/bash
set -e

FILE=enclave-kms-example.eif
ENCLAVE_CPU_COUNT=2
ENCLAVE_MEMORY_SIZE=512
ENCLAVE_CLIENT_CID=16
if [ -f "$FILE" ]; then
    rm "$FILE"
fi

RunningEnclave=$(enclave-cli describe-enclaves | jq -r ".[0].EnclaveID")
if [ -n "$RunningEnclave" ] && [ "$RunningEnclave" != "null" ]; then
	enclave-cli terminate-enclave --enclave-id "$RunningEnclave"
fi

docker rmi -f enclave-kms-example:latest 2>/dev/null || true

# Docker build context is the repo root (three levels up from this script).
REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
docker build \
    -t enclave-kms-example:latest \
    -f "${REPO_ROOT}/examples/enclave-kms/enclave/Dockerfile" \
    --no-cache \
    "${REPO_ROOT}"
enclave-cli build-enclave --docker-uri enclave-kms-example:latest --output-file enclave-kms-example.eif > enclave_server.log

enclave-cli run-enclave --cpu-count "$ENCLAVE_CPU_COUNT" --memory "$ENCLAVE_MEMORY_SIZE" --enclave-cid "$ENCLAVE_CLIENT_CID" --eif-path "$FILE"
