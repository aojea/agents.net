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

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	resourceapi "k8s.io/api/resource/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"

	"github.com/aojea/agents.net/pkg/apis"
	"github.com/aojea/agents.net/pkg/gateway"
)

func makeTestClaim(ns, claimName, podName, podUID, endpoint string) *resourceapi.ResourceClaim {
	ds := apis.DeviceStatus{
		APIVersion: apis.DeviceStatusAPIVersion,
		Kind:       apis.DeviceStatusKind,
		NodeName:   "worker-1",
		PodUID:     podUID,
		SandboxID:  "sb-1",
		Ingress: &apis.IngressStatus{
			Endpoint: endpoint,
			Protocol: apis.IngressTunnelProtocolHTTPConnect,
			Target:   podUID,
			TLS:      true,
			Ports:    []apis.IngressPort{{Port: 8080, Protocol: apis.IngressProtocolTCP}},
		},
	}
	raw, _ := json.Marshal(ds)
	return &resourceapi.ResourceClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      claimName,
		},
		Status: resourceapi.ResourceClaimStatus{
			Allocation: &resourceapi.AllocationResult{
				Devices: resourceapi.DeviceAllocationResult{
					Results: []resourceapi.DeviceRequestAllocationResult{
						{
							Request: apis.PodClaimName,
							Driver:  apis.DriverName,
							Pool:    "worker-1",
							Device:  "agents-net",
						},
					},
				},
			},
			ReservedFor: []resourceapi.ResourceClaimConsumerReference{
				{
					Resource: "pods",
					Name:     podName,
					UID:      types.UID(podUID),
				},
			},
			Devices: []resourceapi.AllocatedDeviceStatus{
				{
					Driver: apis.DriverName,
					Pool:   "worker-1",
					Device: "agents-net",
					Conditions: []metav1.Condition{
						{Type: "Ready", Status: metav1.ConditionTrue},
					},
					Data: &runtime.RawExtension{Raw: raw},
				},
			},
		},
	}
}

func TestNamespaceScopedClaimInformer(t *testing.T) {
	claimA := makeTestClaim("team-a", "claim-a", "pod-a", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "10.0.0.1:15080")
	claimB := makeTestClaim("team-b", "claim-b", "pod-b", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "10.0.0.2:15080")

	client := fake.NewClientset(claimA, claimB)
	reg := gateway.NewRegistry(apis.DriverName)
	factory := newClaimInformerFactory(client, "team-a")
	inf := factory.Resource().V1().ResourceClaims().Informer()
	if err := attachClaimHandlers(inf, reg, "team-a"); err != nil {
		t.Fatalf("attachClaimHandlers: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), inf.HasSynced) {
		t.Fatal("ResourceClaim informer cache failed to sync")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := reg.LookupByPod("team-a", "pod-a"); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if _, ok := reg.LookupByPod("team-a", "pod-a"); !ok {
		t.Fatal("expected team-a/pod-a to be indexed by namespace-scoped informer")
	}
	if _, ok := reg.LookupByPod("team-b", "pod-b"); ok {
		t.Fatal("team-b/pod-b must not be indexed when --namespace=team-a")
	}
	if _, ok := reg.LookupByUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"); ok {
		t.Fatal("team-b PodUID must not be indexed when --namespace=team-a")
	}
}

func TestNodeIPTrackerAndEndpointValidator(t *testing.T) {
	node1 := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
		Status: corev1.NodeStatus{
			Addresses: []corev1.NodeAddress{
				{Type: corev1.NodeInternalIP, Address: "10.0.0.5"},
				{Type: corev1.NodeExternalIP, Address: "fd00::5"},
				{Type: corev1.NodeHostName, Address: "worker-1.local"},
			},
		},
	}
	client := fake.NewClientset(node1)
	tracker := newNodeIPTracker()
	factory := informers.NewSharedInformerFactory(client, 0)
	nodeInf := factory.Core().V1().Nodes().Informer()
	if err := attachNodeHandlers(nodeInf, tracker); err != nil {
		t.Fatalf("attachNodeHandlers: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), nodeInf.HasSynced) {
		t.Fatal("Node informer cache failed to sync")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if tracker.HasIP(netip.MustParseAddr("10.0.0.5")) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	validator, err := buildEndpointValidator(15080, tracker)
	if err != nil {
		t.Fatalf("buildEndpointValidator: %v", err)
	}

	// Allowed Node IPv4, IPv6, and IPv4-mapped IPv6 on allowed port pass.
	for _, ep := range []string{"10.0.0.5:15080", "[fd00::5]:15080", "[::ffff:10.0.0.5]:15080"} {
		if err := validator(ep); err != nil {
			t.Fatalf("expected endpoint %q to pass, got error: %v", ep, err)
		}
	}

	// Disallowed ports, non-Node IPs, and hostnames are blocked.
	for _, ep := range []string{
		"10.0.0.5:8080",
		"10.0.0.5:015080",
		"169.254.169.254:15080",
		"127.0.0.1:15080",
		"worker-1.local:15080",
		"metadata.google.internal:15080",
	} {
		if err := validator(ep); err == nil {
			t.Fatalf("expected endpoint %q to be rejected", ep)
		}
	}

	// Deleting the Node evicts its IPs immediately.
	tracker.DeleteNode("worker-1")
	if err := validator("10.0.0.5:15080"); err == nil {
		t.Fatal("expected deleted Node IP 10.0.0.5 to be rejected")
	}

	// Port-only validator (without Node IP tracker) works without Node RBAC.
	portOnly, err := buildEndpointValidator(15080, nil)
	if err != nil {
		t.Fatalf("buildEndpointValidator(port-only): %v", err)
	}
	if err := portOnly("10.0.0.99:15080"); err != nil {
		t.Fatalf("port-only validator rejected valid port: %v", err)
	}
	if err := portOnly("10.0.0.99:9999"); err == nil {
		t.Fatal("port-only validator allowed wrong port")
	}

	// No validator configured returns nil cleanly.
	noop, err := buildEndpointValidator(0, nil)
	if err != nil || noop != nil {
		t.Fatalf("buildEndpointValidator(0, nil) returned non-nil validator=%v err=%v, want (false, nil)", noop != nil, err)
	}

	// Out-of-range allowed port returns an error.
	if _, err := buildEndpointValidator(-1, nil); err == nil {
		t.Fatal("expected error for negative allowedBridgePort")
	}
	if _, err := buildEndpointValidator(70000, nil); err == nil {
		t.Fatal("expected error for allowedBridgePort > 65535")
	}
}

func TestBuildBridgeMTLSConfigPinnedServerName(t *testing.T) {
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}

	issue := func(cn string, eku x509.ExtKeyUsage) (certPEM, keyPEM []byte, tlsCert tls.Certificate) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("gen leaf key: %v", err)
		}
		serial, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
		tmpl := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     []string{cn},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create leaf cert: %v", err)
		}
		keyDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatalf("marshal leaf key: %v", err)
		}
		certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		return certPEM, keyPEM, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}

	_, _, srvCert := issue("dra-agents-net.local", x509.ExtKeyUsageServerAuth)
	cliCertPEM, cliKeyPEM, _ := issue("kube-inbound", x509.ExtKeyUsageClientAuth)
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, cliCertPEM, 0o600); err != nil {
		t.Fatalf("write tls.crt: %v", err)
	}
	if err := os.WriteFile(keyPath, cliKeyPEM, 0o600); err != nil {
		t.Fatalf("write tls.key: %v", err)
	}

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()

	// Matching pinned ServerName succeeds.
	okCfg, err := buildBridgeMTLSConfig(caPath, certPath, keyPath, "dra-agents-net.local")
	if err != nil {
		t.Fatalf("buildBridgeMTLSConfig(ok): %v", err)
	}
	c, err := tls.Dial("tcp", ln.Addr().String(), okCfg)
	if err != nil {
		t.Fatalf("tls.Dial with matching pinned ServerName failed: %v", err)
	}
	_ = c.Close()

	// Mismatched pinned ServerName fails certificate verification.
	badCfg, err := buildBridgeMTLSConfig(caPath, certPath, keyPath, "wrong-server.local")
	if err != nil {
		t.Fatalf("buildBridgeMTLSConfig(bad): %v", err)
	}
	if c, err := tls.Dial("tcp", ln.Addr().String(), badCfg); err == nil {
		_ = c.Close()
		t.Fatal("expected tls.Dial with mismatched pinned ServerName to fail")
	}

	// Unpinned ServerName against IP-literal listener where server cert lacks IP SAN
	// MUST fail closed (crypto/tls strips IP literals from cs.ServerName).
	unpinnedCfg, verifyWithHost, err := buildBridgeMTLSConfigWithVerifier(caPath, certPath, keyPath, "")
	if err != nil {
		t.Fatalf("buildBridgeMTLSConfigWithVerifier(unpinned): %v", err)
	}
	unpinnedCfg.ServerName = "127.0.0.1"
	if c, err := tls.Dial("tcp", ln.Addr().String(), unpinnedCfg); err == nil {
		_ = c.Close()
		t.Fatal("expected unpinned tls.Dial with IP ServerName to fail closed")
	}
	// Passing explicit expected IP host into verifyWithHost also rejects cert without IP SAN.
	ipCfg := unpinnedCfg.Clone()
	ipCfg.VerifyConnection = func(cs tls.ConnectionState) error {
		return verifyWithHost(cs, "127.0.0.1")
	}
	if c, err := tls.Dial("tcp", ln.Addr().String(), ipCfg); err == nil {
		_ = c.Close()
		t.Fatal("expected verifyWithHost(127.0.0.1) to reject cert without 127.0.0.1 IP SAN")
	}
	// Passing matching DNS name succeeds via verifyWithHost.
	dnsCfg := unpinnedCfg.Clone()
	dnsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
		return verifyWithHost(cs, "dra-agents-net.local")
	}
	c2, err := tls.Dial("tcp", ln.Addr().String(), dnsCfg)
	if err != nil {
		t.Fatalf("verifyWithHost(dra-agents-net.local) failed: %v", err)
	}
	_ = c2.Close()
}
