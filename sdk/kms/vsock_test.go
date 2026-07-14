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

package kms

import (
	"net/http"
	"reflect"
	"testing"
)

func TestVsockHttpClientLeavesSharedTransportUntouched(t *testing.T) {
	client := NewVsockHttpClient(8000)
	shared := &http.Transport{}
	beforePtr := reflect.ValueOf(shared.DialContext).Pointer()

	req, _ := http.NewRequest("GET", "http://example.invalid/", nil)
	_, _ = client.Call(req, shared)

	if shared.DialContext != nil && reflect.ValueOf(shared.DialContext).Pointer() != beforePtr {
		t.Fatal("shared transport.DialContext was mutated by Call")
	}
}

func TestVsockHttpClientReusesClonedTransport(t *testing.T) {
	c := NewVsockHttpClient(8000)
	shared := &http.Transport{}

	a := c.transportFor(shared)
	b := c.transportFor(shared)
	if a != b {
		t.Fatalf("clone not reused: a=%p b=%p", a, b)
	}
	if a == shared {
		t.Fatal("clone must not be the shared instance itself")
	}
	if d := c.transportFor(&http.Transport{}); d == a {
		t.Fatal("different shared instance should yield a fresh clone")
	}
}
