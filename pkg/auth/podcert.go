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

package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/aojea/agents.net/pkg/apis"
)

// maxPodCertBundleBytes caps KEP-4317 credential bundle reads to prevent OOM
// DoS from oversized files or special devices.
const maxPodCertBundleBytes = 1 << 20

// ValidatePodCertificateVolume verifies that pod.Spec.Volumes contains a Projected
// volume named volumeName whose sources contain only a single PodCertificate
// source matching expectedSignerName and apis.PodCertBundleFile. It rejects any
// Secret, ConfigMap, DownwardAPI, ServiceAccountToken, ClusterTrustBundle, or
// mismatched signerName so an untrusted Pod spec cannot spoof the host-read
// credential bundle path.
func ValidatePodCertificateVolume(pod *corev1.Pod, volumeName, expectedSignerName string) error {
	if pod == nil {
		return errors.New("pod is required to validate PodCertificate volume")
	}
	if volumeName == "" {
		volumeName = apis.PodCertVolumeName
	}
	if err := validateVolumeName(volumeName); err != nil {
		return err
	}
	if expectedSignerName == "" {
		return errors.New("expectedSignerName is required to validate PodCertificate volume")
	}

	var matched *corev1.Volume
	for i := range pod.Spec.Volumes {
		if pod.Spec.Volumes[i].Name == volumeName {
			if matched != nil {
				return fmt.Errorf("pod %s/%s has duplicate volume %q", pod.Namespace, pod.Name, volumeName)
			}
			matched = &pod.Spec.Volumes[i]
		}
	}
	if matched == nil {
		return fmt.Errorf("pod %s/%s missing required projected volume %q", pod.Namespace, pod.Name, volumeName)
	}
	if matched.Projected == nil || matched.VolumeSource != (corev1.VolumeSource{Projected: matched.Projected}) {
		return fmt.Errorf("volume %q must be exclusively a Projected volume", volumeName)
	}
	if len(matched.Projected.Sources) != 1 {
		return fmt.Errorf("projected volume %q must contain exactly one PodCertificate source, found %d", volumeName, len(matched.Projected.Sources))
	}
	src := matched.Projected.Sources[0]
	if src.PodCertificate == nil || src != (corev1.VolumeProjection{PodCertificate: src.PodCertificate}) {
		return fmt.Errorf("projected volume %q must contain only a PodCertificate source", volumeName)
	}
	if src.PodCertificate.SignerName != expectedSignerName {
		return fmt.Errorf("projected volume %q PodCertificate signerName %q does not match expected %q", volumeName, src.PodCertificate.SignerName, expectedSignerName)
	}
	if src.PodCertificate.CredentialBundlePath != apis.PodCertBundleFile {
		return fmt.Errorf("projected volume %q PodCertificate credentialBundlePath %q does not match expected %q", volumeName, src.PodCertificate.CredentialBundlePath, apis.PodCertBundleFile)
	}
	return nil
}

// ParseCredentialBundlePEM parses a KEP-4317 single-file PEM credential bundle
// (a PRIVATE KEY PEM block followed by one or more CERTIFICATE PEM blocks) into a
// tls.Certificate with its parsed leaf certificate populated.
func ParseCredentialBundlePEM(bundle []byte) (*tls.Certificate, error) {
	var keyPEM []byte
	var certPEM []byte
	rest := bundle
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		switch {
		case strings.Contains(block.Type, "PRIVATE KEY"):
			if len(keyPEM) > 0 {
				return nil, errors.New("credential bundle contains multiple private keys")
			}
			keyPEM = pem.EncodeToMemory(block)
		case block.Type == "CERTIFICATE":
			certPEM = append(certPEM, pem.EncodeToMemory(block)...)
		}
	}
	if len(keyPEM) == 0 {
		return nil, errors.New("credential bundle missing PRIVATE KEY block")
	}
	if len(certPEM) == 0 {
		return nil, errors.New("credential bundle missing CERTIFICATE blocks")
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse PodCertificate keypair: %w", err)
	}
	if len(pair.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse PodCertificate leaf: %w", err)
		}
		pair.Leaf = leaf
	}
	return &pair, nil
}

// PodCertificateBundlePath returns the host kubelet projected volume path for a Pod's
// KEP-4317 credential bundle file.
func PodCertificateBundlePath(kubeletRoot string, podUID types.UID, volumeName string) string {
	if volumeName == "" {
		volumeName = apis.PodCertVolumeName
	}
	return filepath.Join(
		kubeletRoot,
		"pods",
		string(podUID),
		"volumes",
		"kubernetes.io~projected",
		volumeName,
		apis.PodCertBundleFile,
	)
}

// rotatingBundleLoader reads a single-file KEP-4317 credential bundle atomically and
// reloads whenever kubelet rotates the projected volume file.
type rotatingBundleLoader struct {
	bundlePath string

	mu    sync.Mutex
	cert  *tls.Certificate
	stamp fileStamp
}

func (l *rotatingBundleLoader) GetClientCertificate(_ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Kubelet projected volumes rotate credential bundles via atomic ..data
	// symlinks inside the volume directory. Resolve symlinks and require the
	// target to remain strictly inside the projected volume root before opening
	// with O_NOFOLLOW|O_NONBLOCK.
	volRoot, err := filepath.EvalSymlinks(filepath.Dir(l.bundlePath))
	if err != nil {
		return nil, fmt.Errorf("resolve PodCertificate volume dir %q: %w", filepath.Dir(l.bundlePath), err)
	}
	resolved, err := filepath.EvalSymlinks(l.bundlePath)
	if err != nil {
		return nil, fmt.Errorf("resolve PodCertificate bundle %q: %w", l.bundlePath, err)
	}
	rel, err := filepath.Rel(volRoot, resolved)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, fmt.Errorf("PodCertificate bundle %q resolves outside volume root %q", l.bundlePath, volRoot)
	}

	f, err := openReadNoFollow(resolved)
	if err != nil {
		return nil, fmt.Errorf("open PodCertificate bundle %q: %w", l.bundlePath, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat PodCertificate bundle %q: %w", l.bundlePath, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("PodCertificate bundle %q is not a regular file", l.bundlePath)
	}
	st := stampFromFileInfo(info)
	if l.cert != nil && st == l.stamp {
		return l.cert, nil
	}
	if info.Size() > maxPodCertBundleBytes {
		return nil, fmt.Errorf("PodCertificate bundle %q exceeds maximum allowed size of %d bytes", l.bundlePath, maxPodCertBundleBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxPodCertBundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read PodCertificate bundle %q: %w", l.bundlePath, err)
	}
	if int64(len(raw)) > maxPodCertBundleBytes {
		return nil, fmt.Errorf("PodCertificate bundle %q exceeds maximum allowed size of %d bytes", l.bundlePath, maxPodCertBundleBytes)
	}
	cert, err := ParseCredentialBundlePEM(raw)
	if err != nil {
		return nil, err
	}
	l.cert = cert
	l.stamp = st
	return l.cert, nil
}

func (r *Resolver) resolvePodCertificate(ctx context.Context, req ResolveRequest) (*ClientConfig, error) {
	pcSpec := req.PolicyEnforcementPoint.Auth.PodCertificate
	if pcSpec == nil || pcSpec.SignerName == "" {
		return nil, errors.New("podCertificate.signerName is required when auth.type is PodCertificate")
	}
	bundlePath, err := safePodProjectedFilePath(r.kubeletRootDir, req.PodUID, req.PodCertVolumeName, apis.PodCertVolumeName, apis.PodCertBundleFile)
	if err != nil {
		return nil, fmt.Errorf("invalid PodCertificate volume path: %w", err)
	}

	tlsCfg, err := r.buildServerTLSConfig(ctx, req.PolicyEnforcementPoint.TLS, req.PodNamespace)
	if err != nil {
		return nil, err
	}

	// Note: during DRA PrepareResourceClaims, kubelet may not have mounted the Pod's
	// projected volume yet (that runs after PrepareResourceClaims, before containers start).
	// GetClientCertificate loads lazily on the first handshake and reloads on every rotation.
	loader := &rotatingBundleLoader{
		bundlePath: bundlePath,
	}
	tlsCfg.GetClientCertificate = loader.GetClientCertificate

	return &ClientConfig{
		AuthMode:  AuthModePodCertificate,
		TLSConfig: tlsCfg,
	}, nil
}
