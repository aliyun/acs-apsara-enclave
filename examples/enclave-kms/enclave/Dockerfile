# Multi-stage build for the enclave image.
#
# The build context MUST be the repository root. From the repo root, build with:
#
#   docker build \
#     -t enclave-kms-app:latest \
#     -f examples/enclave-kms/enclave/Dockerfile \
#     .

# ---- Stage 1: build ----
FROM golang:1.24-alpine AS builder

RUN apk add --no-cache git

ENV CGO_ENABLED=0 GOOS=linux

# Build kmstool-enclave-cli from its published module dependencies.
WORKDIR /src/cli

COPY cmd/kmstool-enclave-cli/go.mod \
     cmd/kmstool-enclave-cli/go.sum \
     ./

RUN go mod download

COPY cmd/kmstool-enclave-cli/*.go ./

RUN go build -a -installsuffix cgo -trimpath \
    -o /out/kmstool-enclave-cli \
    .

# Build the Enclave example server.
WORKDIR /src/enclave

COPY examples/enclave-kms/enclave/go.mod \
     examples/enclave-kms/enclave/go.sum \
     ./

RUN go mod download

COPY examples/enclave-kms/enclave/*.go ./

RUN go build -a -installsuffix cgo -trimpath \
    -o /out/enclaveServer \
    .

# ---- Stage 2: runtime ----
FROM alpine:latest

WORKDIR /app

COPY --from=builder /out/enclaveServer        /app/enclaveServer
COPY --from=builder /out/kmstool-enclave-cli  /app/kmstool-enclave-cli

# KMS CA certificate for dedicated KMS endpoint access.
COPY examples/enclave-kms/enclave/ca.pem /app/ca.pem

CMD ["/app/enclaveServer"]
