// Copyright 2026 The Kubernetes Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build unix

package auth

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestPodCertLoaderRejectsFIFOWithoutBlocking(t *testing.T) {
	fifoPath := filepath.Join(t.TempDir(), "credential-bundle.pem")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	loader := &rotatingBundleLoader{bundlePath: fifoPath}
	done := make(chan error, 1)
	go func() {
		_, err := loader.GetClientCertificate(nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected rotatingBundleLoader to reject FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("rotatingBundleLoader blocked on FIFO")
	}
}
