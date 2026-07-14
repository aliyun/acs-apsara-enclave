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
	"context"
	"net"
	"net/http"
	"sync"

	"github.com/mdlayher/vsock"
)

const (
	ParentCID = 3 // ParentCID is the fixed CID of parent VM in Enclave
)

// VsockHttpClient implements dara.HttpClient by tunneling each request over
// a vsock connection to the parent VM. The first call clones the supplied
// http.Transport and installs a vsock dialer; subsequent calls reuse the
// clone so its connection pool stays intact.
type VsockHttpClient struct {
	proxyPort uint32

	mu      sync.Mutex
	cloneOf *http.Transport // last shared transport observed
	clone   *http.Transport // cached vsock-bound clone
}

// Call implements dara.HttpClient.
func (c *VsockHttpClient) Call(request *http.Request, shared *http.Transport) (*http.Response, error) {
	t := c.transportFor(shared)
	return (&http.Client{Transport: t}).Do(request)
}

// transportFor returns a vsock-bound transport. It clones shared on first
// use, then reuses the clone for subsequent calls keyed on the same shared
// instance, so connection pools (and TLS session caches) are preserved.
func (c *VsockHttpClient) transportFor(shared *http.Transport) *http.Transport {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.clone != nil && c.cloneOf == shared {
		return c.clone
	}
	var base *http.Transport
	if shared != nil {
		base = shared.Clone()
	} else {
		base = &http.Transport{}
	}
	dialer := &VsockDialer{ProxyPort: c.proxyPort}
	base.DialContext = dialer.DialContext
	c.cloneOf = shared
	c.clone = base
	return base
}

// VsockDialer creates network connections through vsock
type VsockDialer struct {
	ProxyPort uint32
}

// DialContext implements net.Dialer interface, connects to parent VM proxy through vsock
func (d *VsockDialer) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	return vsock.Dial(ParentCID, d.ProxyPort, nil)
}

// NewVsockHttpClient creates vsock HTTP client
func NewVsockHttpClient(proxyPort uint32) *VsockHttpClient {
	return &VsockHttpClient{proxyPort: proxyPort}
}
