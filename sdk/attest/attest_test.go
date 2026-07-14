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

package attest

import (
	"errors"
	"fmt"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func TestIsNVDefinedErrorMatchesTypedRC(t *testing.T) {
	if !isNVDefinedError(tpm2.TPMRCNVDefined) {
		t.Fatal("typed TPMRCNVDefined was not recognized")
	}
	wrapped := fmt.Errorf("evict: %w", tpm2.TPMRCNVDefined)
	if !isNVDefinedError(wrapped) {
		t.Fatal("wrapped TPMRCNVDefined was not recognized")
	}
}

func TestIsNVDefinedErrorIgnoresOthers(t *testing.T) {
	if isNVDefinedError(nil) {
		t.Fatal("nil was treated as NV_DEFINED")
	}
	if isNVDefinedError(errors.New("connection lost")) {
		t.Fatal("plain error was treated as NV_DEFINED")
	}
	// String lookalikes must not match: the previous strings.Contains check
	// would have, the typed errors.Is check must not.
	if isNVDefinedError(fmt.Errorf("legacy: TPM_RC_NV_DEFINED")) {
		t.Fatal("plain string lookalike was treated as NV_DEFINED")
	}
	if isNVDefinedError(tpm2.TPMRCNVSpace) {
		t.Fatal("a different TPMRC was treated as NV_DEFINED")
	}
}

func TestChunkCountAlignedAndUnaligned(t *testing.T) {
	got, err := chunkCount(1024, 256)
	if err != nil || got != 4 {
		t.Fatalf("aligned: got=%d err=%v, want 4 nil", got, err)
	}
	got, err = chunkCount(1000, 256)
	if err != nil || got != 4 {
		t.Fatalf("unaligned: got=%d err=%v, want 4 nil", got, err)
	}
}

func TestChunkCountEmptyData(t *testing.T) {
	got, err := chunkCount(0, 1024)
	if err != nil || got != 0 {
		t.Fatalf("empty: got=%d err=%v, want 0 nil", got, err)
	}
}

func TestChunkCountOverflowSafe(t *testing.T) {
	// 65535 + 65534 would overflow uint16; uint32 math must not.
	got, err := chunkCount(65535, 65535)
	if err != nil || got != 1 {
		t.Fatalf("overflow: got=%d err=%v, want 1 nil", got, err)
	}
}

func TestChunkCountRejectsZeroBufMax(t *testing.T) {
	if _, err := chunkCount(100, 0); err == nil {
		t.Fatal("expected error for bufMax=0, got nil")
	}
}
