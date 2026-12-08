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

package catrust

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/aojea/agents.net/pkg/apis"
)

func TestHostPathAndMaterializeRejectFIFO(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	// 1. FIFO as HostPath input must fail promptly without blocking (O_NONBLOCK).
	fifoIn := filepath.Join(tmp, "ca.fifo")
	if err := syscall.Mkfifo(fifoIn, 0o600); err != nil {
		t.Fatalf("mkfifo input: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := LoadSourcesPEM(ctx, nil, []apis.CASource{
			{Type: apis.CASourceTypeHostPath, HostPath: fifoIn},
		}, "agents")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected LoadSourcesPEM to reject FIFO HostPath")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("LoadSourcesPEM blocked on FIFO HostPath")
	}

	// 2. FIFO as Materialize output target must fail promptly without blocking.
	validCA := filepath.Join(tmp, "valid.pem")
	if err := os.WriteFile(validCA, makeSelfSignedCAPEM(t, "fifo-test-ca"), 0o600); err != nil {
		t.Fatalf("write validCA: %v", err)
	}
	outDir := filepath.Join(tmp, "out-fifo")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatalf("mkdir outDir: %v", err)
	}
	fifoOut := filepath.Join(outDir, mergedBundleFilename)
	if err := syscall.Mkfifo(fifoOut, 0o600); err != nil {
		t.Fatalf("mkfifo output: %v", err)
	}

	mat := NewMaterializer(nil, "")
	doneOut := make(chan error, 1)
	go func() {
		_, err := mat.Materialize(ctx, &apis.CATrustConfig{
			Mode:       apis.CATrustModeInjectEnv,
			BundleMode: apis.CABundleModeReplace,
			Sources:    []apis.CASource{{Type: apis.CASourceTypeHostPath, HostPath: validCA}},
		}, "agents", outDir)
		doneOut <- err
	}()
	select {
	case err := <-doneOut:
		if err == nil {
			t.Fatal("expected Materialize to reject FIFO output path")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Materialize blocked on FIFO output path")
	}
}
