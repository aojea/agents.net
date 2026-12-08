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

package catrust

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	certificatesv1beta1 "k8s.io/api/certificates/v1beta1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"github.com/aojea/agents.net/pkg/apis"
)

func makeSelfSignedCAPEM(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestMaterializeAllSourcesAppendAndReplace(t *testing.T) {
	ctx := t.Context()
	sysCA := makeSelfSignedCAPEM(t, "system-root-ca")
	cmCA := makeSelfSignedCAPEM(t, "configmap-ca")
	ctbCA := makeSelfSignedCAPEM(t, "ctb-ca")
	hostCA := makeSelfSignedCAPEM(t, "host-ca")

	// Include a stray PRIVATE KEY block alongside a ConfigMap CA cert to verify
	// Materialize extracts only valid CERTIFICATE PEM blocks.
	cmDataWithKey := append([]byte("-----BEGIN PRIVATE KEY-----\nZmFrZS1rZXk=\n-----END PRIVATE KEY-----\n"), cmCA...)

	tmp := t.TempDir()
	sysPath := filepath.Join(tmp, "sys-roots.pem")
	hostPath := filepath.Join(tmp, "host-ca.pem")
	_ = os.WriteFile(sysPath, sysCA, 0o600)
	_ = os.WriteFile(hostPath, hostCA, 0o600)

	fakeKube := k8sfake.NewClientset(
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "corp-ca", Namespace: "agents"},
			Data:       map[string]string{"ca.crt": string(cmDataWithKey)},
		},
		&certificatesv1beta1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{Name: "egress-ctb", Labels: map[string]string{"env": "prod"}},
			Spec: certificatesv1beta1.ClusterTrustBundleSpec{
				SignerName:  "example.com/egress-ca",
				TrustBundle: string(ctbCA),
			},
		},
	)

	mat := NewMaterializer(fakeKube, sysPath)
	spec := &apis.CATrustConfig{
		Mode:       apis.CATrustModeInjectEnv,
		BundleMode: apis.CABundleModeAppendSystemRoots,
		Sources: []apis.CASource{
			{
				Type:         apis.CASourceTypeConfigMap,
				ConfigMapRef: &apis.ConfigMapKeyRef{Name: "corp-ca"},
			},
			{
				Type: apis.CASourceTypeClusterTrustBundle,
				ClusterTrustBundle: &apis.ClusterTrustBundleRef{
					SignerName:    "example.com/egress-ca",
					LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
				},
			},
			{
				Type:     apis.CASourceTypeHostPath,
				HostPath: hostPath,
			},
		},
	}

	outDir := filepath.Join(tmp, "out-append")
	bundle, err := mat.Materialize(ctx, spec, "agents", outDir)
	if err != nil {
		t.Fatalf("Materialize AppendSystemRoots: %v", err)
	}

	merged, err := os.ReadFile(bundle.MergedHostPath)
	if err != nil {
		t.Fatalf("read merged: %v", err)
	}
	extra, err := os.ReadFile(bundle.ExtraHostPath)
	if err != nil {
		t.Fatalf("read extra: %v", err)
	}

	if strings.Contains(string(merged), "PRIVATE KEY") || strings.Contains(string(extra), "PRIVATE KEY") {
		t.Fatalf("private key leaked into materialized CA bundle")
	}

	// Merged bundle has system root + 3 custom CAs = 4 certs.
	if got := strings.Count(string(merged), "BEGIN CERTIFICATE"); got != 4 {
		t.Fatalf("merged cert count = %d, want 4", got)
	}
	// Extra bundle (for NODE_EXTRA_CA_CERTS) has only the 3 custom CAs.
	if got := strings.Count(string(extra), "BEGIN CERTIFICATE"); got != 3 {
		t.Fatalf("extra cert count = %d, want 3", got)
	}

	// Replace mode must NOT include system root CA.
	spec.BundleMode = apis.CABundleModeReplace
	bundleRep, err := mat.Materialize(ctx, spec, "agents", filepath.Join(tmp, "out-replace"))
	if err != nil {
		t.Fatalf("Materialize Replace: %v", err)
	}
	repBytes, _ := os.ReadFile(bundleRep.MergedHostPath)
	if got := strings.Count(string(repBytes), "BEGIN CERTIFICATE"); got != 3 {
		t.Fatalf("replace cert count = %d, want 3", got)
	}

	// Verify env var mapping covers agents.net + all major runtimes.
	envs := EnvVars("", "")
	for _, key := range []string{
		"AGENT_CA_CERT", "AGENTS_NET_CA_BUNDLE", "SSL_CERT_FILE",
		"REQUESTS_CA_BUNDLE", "PIP_CERT", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO",
		"NODE_EXTRA_CA_CERTS", "NPM_CONFIG_CAFILE", "DENO_CERT",
		"CARGO_HTTP_CAINFO", "AWS_CA_BUNDLE", "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE",
	} {
		if envs[key] == "" {
			t.Fatalf("missing CA env var %q", key)
		}
	}
	if envs["NODE_EXTRA_CA_CERTS"] != ContainerExtraCAPath {
		t.Fatalf("NODE_EXTRA_CA_CERTS = %q, want %q", envs["NODE_EXTRA_CA_CERTS"], ContainerExtraCAPath)
	}
}

func TestCATrustValidationAndRegularFileEnforcement(t *testing.T) {
	ctx := t.Context()
	mat := NewMaterializer(nil, "")
	outDir := filepath.Join(t.TempDir(), "out")

	// Reject special device files like /dev/null (non-regular).
	if _, err := mat.Materialize(ctx, &apis.CATrustConfig{
		Mode: apis.CATrustModeInjectEnv,
		Sources: []apis.CASource{
			{Type: apis.CASourceTypeHostPath, HostPath: "/dev/null"},
		},
	}, "default", outDir); err == nil {
		t.Fatal("expected Materialize to reject non-regular file /dev/null")
	}

	// Reject unknown Mode and BundleMode enums.
	if _, err := mat.Materialize(ctx, &apis.CATrustConfig{
		Mode: apis.CATrustMode("InvalidMode"),
	}, "default", outDir); err == nil {
		t.Fatal("expected Materialize to reject unknown Mode")
	}
	if _, err := mat.Materialize(ctx, &apis.CATrustConfig{
		Mode:       apis.CATrustModeInjectEnv,
		BundleMode: apis.CABundleMode("InvalidBundleMode"),
		Sources: []apis.CASource{
			{Type: apis.CASourceTypeHostPath, HostPath: "/dev/null"},
		},
	}, "default", outDir); err == nil {
		t.Fatal("expected Materialize to reject unknown BundleMode")
	}
}

func TestLoadSourcesPEMDeduplicatesCerts(t *testing.T) {
	ctx := t.Context()
	certA := makeSelfSignedCAPEM(t, "dup-ca-a")
	certB := makeSelfSignedCAPEM(t, "dup-ca-b")

	// ConfigMap repeats certA three times; sources repeats the ConfigMap three times
	// alongside another ConfigMap with certA + certB.
	repeatedA := strings.Repeat(string(certA), 3)
	fakeKube := k8sfake.NewClientset(
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "cm-a", Namespace: "agents"},
			Data:       map[string]string{"ca.crt": repeatedA},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "cm-ab", Namespace: "agents"},
			Data:       map[string]string{"ca.crt": string(certA) + string(certB)},
		},
	)

	sources := []apis.CASource{
		{Type: apis.CASourceTypeConfigMap, ConfigMapRef: &apis.ConfigMapKeyRef{Name: "cm-a"}},
		{Type: apis.CASourceTypeConfigMap, ConfigMapRef: &apis.ConfigMapKeyRef{Name: "cm-a"}},
		{Type: apis.CASourceTypeConfigMap, ConfigMapRef: &apis.ConfigMapKeyRef{Name: "cm-a"}},
		{Type: apis.CASourceTypeConfigMap, ConfigMapRef: &apis.ConfigMapKeyRef{Name: "cm-ab"}},
	}

	got, err := LoadSourcesPEM(ctx, fakeKube, sources, "agents")
	if err != nil {
		t.Fatalf("LoadSourcesPEM: %v", err)
	}
	if count := strings.Count(string(got), "BEGIN CERTIFICATE"); count != 2 {
		t.Fatalf("deduplicated cert count = %d, want 2", count)
	}
}

func TestLoadSourcesPEMCapsCumulativeSize(t *testing.T) {
	ctx := t.Context()
	certA := makeSelfSignedCAPEM(t, "cap-ca")

	// Build a ~900 KiB valid PEM payload (well under 4 MiB individually, > 4 MiB across 5 sources).
	repeats := (900 * 1024) / len(certA)
	chunk900K := strings.Repeat(string(certA), repeats)
	if len(chunk900K)*5 <= maxTotalCABundleBytes {
		chunk900K += strings.Repeat(string(certA), 50)
	}

	fakeKube := k8sfake.NewClientset(
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "big-cm", Namespace: "agents"},
			Data:       map[string]string{"ca.crt": chunk900K},
		},
		&certificatesv1beta1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{Name: "ctb-1"},
			Spec: certificatesv1beta1.ClusterTrustBundleSpec{
				SignerName:  "example.com/big",
				TrustBundle: chunk900K,
			},
		},
		&certificatesv1beta1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{Name: "ctb-2"},
			Spec: certificatesv1beta1.ClusterTrustBundleSpec{
				SignerName:  "example.com/big",
				TrustBundle: chunk900K,
			},
		},
		&certificatesv1beta1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{Name: "ctb-3"},
			Spec: certificatesv1beta1.ClusterTrustBundleSpec{
				SignerName:  "example.com/big",
				TrustBundle: chunk900K,
			},
		},
		&certificatesv1beta1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{Name: "ctb-4"},
			Spec: certificatesv1beta1.ClusterTrustBundleSpec{
				SignerName:  "example.com/big",
				TrustBundle: chunk900K,
			},
		},
		&certificatesv1beta1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{Name: "ctb-5"},
			Spec: certificatesv1beta1.ClusterTrustBundleSpec{
				SignerName:  "example.com/big",
				TrustBundle: chunk900K,
			},
		},
	)

	// 1. Cumulative ConfigMap sources > 4 MiB must fail closed.
	var fiveCMs []apis.CASource
	for range 5 {
		fiveCMs = append(fiveCMs, apis.CASource{
			Type:         apis.CASourceTypeConfigMap,
			ConfigMapRef: &apis.ConfigMapKeyRef{Name: "big-cm"},
		})
	}
	if _, err := LoadSourcesPEM(ctx, fakeKube, fiveCMs, "agents"); err == nil {
		t.Fatal("expected cumulative ConfigMap CA sources > 4 MiB to fail closed")
	}

	// 2. Cumulative ClusterTrustBundle list > 4 MiB must fail closed.
	if _, err := LoadSourcesPEM(ctx, fakeKube, []apis.CASource{
		{
			Type:               apis.CASourceTypeClusterTrustBundle,
			ClusterTrustBundle: &apis.ClusterTrustBundleRef{SignerName: "example.com/big"},
		},
	}, "agents"); err == nil {
		t.Fatal("expected cumulative ClusterTrustBundle list > 4 MiB to fail closed")
	}

	// 3. Single oversized HostPath > 4 MiB must fail closed.
	oversizedPath := filepath.Join(t.TempDir(), "huge.pem")
	oversizedData := make([]byte, maxTotalCABundleBytes+1)
	if err := os.WriteFile(oversizedPath, oversizedData, 0o600); err != nil {
		t.Fatalf("write oversized host file: %v", err)
	}
	if _, err := LoadSourcesPEM(ctx, nil, []apis.CASource{
		{Type: apis.CASourceTypeHostPath, HostPath: oversizedPath},
	}, "agents"); err == nil {
		t.Fatal("expected HostPath file > 4 MiB to fail closed")
	}
}

func TestMaterializeIdempotentNoRewriteAndNoFollow(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()
	certA := makeSelfSignedCAPEM(t, "ca-a")
	certB := makeSelfSignedCAPEM(t, "ca-b")

	hostCA := filepath.Join(tmp, "host-ca.pem")
	if err := os.WriteFile(hostCA, append(append([]byte(nil), certA...), certB...), 0o600); err != nil {
		t.Fatalf("write hostCA: %v", err)
	}

	// 1. HostPath reading accepts Kubernetes ConfigMap/Secret ..data atomic symlinks.
	dataDir := filepath.Join(tmp, "..2026_12_08_00_00_00.1")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "ca.crt"), certA, 0o600); err != nil {
		t.Fatalf("write dataDir ca.crt: %v", err)
	}
	if err := os.Symlink(filepath.Base(dataDir), filepath.Join(tmp, "..data")); err != nil {
		t.Fatalf("symlink ..data: %v", err)
	}
	hostLink := filepath.Join(tmp, "ca.crt")
	if err := os.Symlink(filepath.Join("..data", "ca.crt"), hostLink); err != nil {
		t.Fatalf("symlink ca.crt: %v", err)
	}
	if got, err := LoadSourcesPEM(ctx, nil, []apis.CASource{
		{Type: apis.CASourceTypeHostPath, HostPath: hostLink},
	}, "agents"); err != nil || len(got) == 0 {
		t.Fatalf("expected LoadSourcesPEM to read Kubernetes ..data symlink HostPath, got len=%d err=%v", len(got), err)
	}

	// 2. Materialize idempotent retry skips rewriting when bytes already match.
	mat := NewMaterializer(nil, "")
	spec := &apis.CATrustConfig{
		Mode:       apis.CATrustModeInjectEnv,
		BundleMode: apis.CABundleModeReplace,
		Sources:    []apis.CASource{{Type: apis.CASourceTypeHostPath, HostPath: hostCA}},
	}
	outDir := filepath.Join(tmp, "out")
	bundle, err := mat.Materialize(ctx, spec, "agents", outDir)
	if err != nil {
		t.Fatalf("first Materialize: %v", err)
	}

	past := time.Now().Add(-10 * time.Second).Truncate(time.Second)
	if err := os.Chtimes(bundle.MergedHostPath, past, past); err != nil {
		t.Fatalf("chtimes merged: %v", err)
	}
	if err := os.Chtimes(bundle.ExtraHostPath, past, past); err != nil {
		t.Fatalf("chtimes extra: %v", err)
	}

	if _, err := mat.Materialize(ctx, spec, "agents", outDir); err != nil {
		t.Fatalf("second Materialize (idempotent): %v", err)
	}
	mergedInfo, err := os.Stat(bundle.MergedHostPath)
	if err != nil {
		t.Fatalf("stat merged: %v", err)
	}
	extraInfo, err := os.Stat(bundle.ExtraHostPath)
	if err != nil {
		t.Fatalf("stat extra: %v", err)
	}
	if !mergedInfo.ModTime().Equal(past) {
		t.Fatalf("idempotent Materialize rewrote merged bundle: mtime=%v, want %v", mergedInfo.ModTime(), past)
	}
	if !extraInfo.ModTime().Equal(past) {
		t.Fatalf("idempotent Materialize rewrote extra bundle: mtime=%v, want %v", extraInfo.ModTime(), past)
	}

	// 3. Updating source to shorter content overwrites and truncates cleanly.
	if err := os.WriteFile(hostCA, certA, 0o600); err != nil {
		t.Fatalf("shrink hostCA: %v", err)
	}
	if _, err := mat.Materialize(ctx, spec, "agents", outDir); err != nil {
		t.Fatalf("third Materialize (shrunk): %v", err)
	}
	updated, err := os.ReadFile(bundle.MergedHostPath)
	if err != nil {
		t.Fatalf("read updated merged: %v", err)
	}
	if count := strings.Count(string(updated), "BEGIN CERTIFICATE"); count != 1 {
		t.Fatalf("shrunk bundle cert count = %d, want 1", count)
	}

	// 4. Materialize refuses to write through a symlink at output paths (O_NOFOLLOW).
	sentinel := filepath.Join(tmp, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("untouched"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	symlinkDir := filepath.Join(tmp, "out-symlink")
	if err := os.MkdirAll(symlinkDir, 0o755); err != nil {
		t.Fatalf("mkdir symlinkDir: %v", err)
	}
	if err := os.Symlink(sentinel, filepath.Join(symlinkDir, mergedBundleFilename)); err != nil {
		t.Fatalf("symlink merged output: %v", err)
	}
	if _, err := mat.Materialize(ctx, spec, "agents", symlinkDir); err == nil {
		t.Fatal("expected Materialize to reject symlink output file")
	}
	gotSentinel, err := os.ReadFile(sentinel)
	if err != nil {
		t.Fatalf("read sentinel: %v", err)
	}
	if string(gotSentinel) != "untouched" {
		t.Fatalf("symlink target was modified: got %q, want untouched", string(gotSentinel))
	}
}
