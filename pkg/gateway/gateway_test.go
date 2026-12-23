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

package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	resourceapi "k8s.io/api/resource/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	"github.com/aojea/agents.net/pkg/apis"
	"github.com/aojea/agents.net/pkg/ingress"
	"github.com/aojea/agents.net/pkg/params"
	"github.com/aojea/agents.net/pkg/store"
)

func makeBridgeMTLSConfigs(t *testing.T) (serverTLS, clientTLS *tls.Config) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-bridge-ca"},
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
	caCert, _ := x509.ParseCertificate(caDER)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	issue := func(cn string, isServer bool) tls.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		serial, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
		tmpl := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			DNSNames:     []string{cn},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create leaf cert: %v", err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}

	srvCert := issue("dra-agents-net.local", true)
	cliCert := issue("agents-net-ingress-gateway", false)

	serverTLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	clientTLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cliCert},
		RootCAs:      caPool,
		ServerName:   "dra-agents-net.local",
	}
	return serverTLS, clientTLS
}

func makeStatusClaim(ns, claimName, podName, podUID, endpoint string, useTLS bool, ready metav1.ConditionStatus, ports []apis.IngressPort) *resourceapi.ResourceClaim {
	devStatus := apis.DeviceStatus{
		APIVersion: apis.DeviceStatusAPIVersion,
		Kind:       apis.DeviceStatusKind,
		NodeName:   "worker-1",
		PodUID:     podUID,
		SandboxID:  "sb-1",
	}
	if len(ports) > 0 && endpoint != "" {
		devStatus.Ingress = &apis.IngressStatus{
			Endpoint:   endpoint,
			Protocol:   apis.IngressTunnelProtocolHTTPConnect,
			Target:     podUID,
			TLS:        useTLS,
			ServerName: "dra-agents-net.local",
			Ports:      ports,
		}
	}
	raw, _ := json.Marshal(devStatus)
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
						{Type: "Ready", Status: ready},
					},
					Data: &runtime.RawExtension{Raw: raw},
				},
			},
		},
	}
}

func TestGatewayDiscoversFromResourceClaimAndProxiesThroughMTLSBridge(t *testing.T) {
	srvTLS, cliTLS := makeBridgeMTLSConfigs(t)

	// 1. Start a local HTTP server standing in for the isolated Pod's loopback service.
	podApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderPod) != "" {
			t.Errorf("routing header %s leaked upstream", HeaderPod)
		}
		_, _ = io.WriteString(w, "pod-reply:"+r.URL.Path)
	}))
	defer podApp.Close()
	podAppAddr := strings.TrimPrefix(podApp.URL, "http://")

	// 2. Start a real mTLS dra-agents-net ingress.Server whose dialNetNS connects to podApp.
	st, err := store.New(nil)
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	const podUID = "11111111-1111-1111-1111-111111111111"
	if err := st.Upsert(store.PodConfig{
		PodUID:       podUID,
		PodName:      "web-agent",
		PodNamespace: "demo",
		NetNS:        "/proc/self/ns/net",
		Parameters: params.NetworkParameters{
			IngressPorts: []apis.IngressPort{
				{Port: 8080, Protocol: apis.IngressProtocolTCP},
				{Port: 9000, EndPort: 9005, Protocol: apis.IngressProtocolTCP},
			},
		},
	}); err != nil {
		t.Fatalf("store.Upsert: %v", err)
	}

	bridgeSrv, err := ingress.NewServer(ingress.Config{
		ListenAddr: "127.0.0.1:0",
		Store:      st,
		TLSConfig:  srvTLS,
		DialNetNS: func(_, _, _ string, timeout time.Duration) (net.Conn, error) {
			return net.DialTimeout("tcp", podAppAddr, timeout)
		},
	})
	if err != nil {
		t.Fatalf("ingress.NewServer: %v", err)
	}
	bridgeAddr, err := bridgeSrv.Start()
	if err != nil {
		t.Fatalf("bridgeSrv.Start: %v", err)
	}
	defer func() { _ = bridgeSrv.Close() }()

	// 3. Verify NewHandler requires mTLS by default.
	reg := NewRegistry(apis.DriverName)
	if _, err := NewHandler(Config{Registry: reg, AuditWriter: io.Discard}); err == nil {
		t.Fatal("expected NewHandler without TLSConfig to fail closed")
	}

	claim := makeStatusClaim("demo", "web-agent-agents-net", "web-agent", podUID, bridgeAddr.String(), true, metav1.ConditionTrue, []apis.IngressPort{
		{Port: 8080, Protocol: apis.IngressProtocolTCP},
		{Port: 9000, EndPort: 9005, Protocol: apis.IngressProtocolTCP},
	})
	reg.SyncClaim(claim)

	h, err := NewHandler(Config{
		Registry:    reg,
		TLSConfig:   cliTLS,
		RoutingMode: RoutingModeBoth,
		AuditWriter: io.Discard,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	defer h.Close()
	gwSrv := httptest.NewServer(h)
	defer gwSrv.Close()

	// 4. Path-routed request reaches the Pod via mTLS CONNECT <podUID>:8080.
	resp, err := http.Get(gwSrv.URL + "/agents/demo/web-agent/hello/world")
	if err != nil {
		t.Fatalf("GET path route: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "pod-reply:/hello/world" {
		t.Fatalf("path route = %d %q, want 200 pod-reply:/hello/world", resp.StatusCode, string(body))
	}

	// 5. Header-routed request reaches the Pod without leaking X-Agents-Net-* headers.
	req, _ := http.NewRequest(http.MethodGet, gwSrv.URL+"/from-headers", nil)
	req.Header.Set(HeaderNamespace, "demo")
	req.Header.Set(HeaderPod, "web-agent")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET header route: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "pod-reply:/from-headers" {
		t.Fatalf("header route = %d %q, want 200 pod-reply:/from-headers", resp.StatusCode, string(body))
	}

	// 5b. Port within an inclusive ingressPort range succeeds.
	resp, err = http.Get(gwSrv.URL + "/agents/demo/web-agent:9003/range-ok")
	if err != nil {
		t.Fatalf("GET range port: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "pod-reply:/range-ok" {
		t.Fatalf("range port = %d %q, want 200 pod-reply:/range-ok", resp.StatusCode, string(body))
	}

	// 6. Unpinned port returns 403 with RFC 9209 Proxy-Status.
	resp, err = http.Get(gwSrv.URL + "/agents/demo/web-agent:9999/secret")
	if err != nil {
		t.Fatalf("GET unpinned port: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(resp.Header.Get("Proxy-Status"), "error=http_request_denied; reason=port-not-permitted") {
		t.Fatalf("unpinned port status = %d Proxy-Status=%q, want 403 port-not-permitted", resp.StatusCode, resp.Header.Get("Proxy-Status"))
	}

	// 6b. Plaintext downgrade attempt (tls: false in ResourceClaim status) MUST be rejected.
	downgraded := makeStatusClaim("demo", "plain-claim", "plain-agent", "22222222-2222-2222-2222-222222222222", bridgeAddr.String(), false, metav1.ConditionTrue, []apis.IngressPort{
		{Port: 8080, Protocol: apis.IngressProtocolTCP},
	})
	reg.SyncClaim(downgraded)
	resp, err = http.Get(gwSrv.URL + "/agents/demo/plain-agent/nope")
	if err != nil {
		t.Fatalf("GET downgraded claim: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(resp.Header.Get("Proxy-Status"), "reason=bridge-tls-required") {
		t.Fatalf("downgraded claim status = %d Proxy-Status=%q, want 502 bridge-tls-required", resp.StatusCode, resp.Header.Get("Proxy-Status"))
	}

	// 7. Revoking Ready=False on the ResourceClaim immediately evicts the route (404 + Proxy-Status).
	revoked := makeStatusClaim("demo", "web-agent-agents-net", "web-agent", podUID, "", true, metav1.ConditionFalse, nil)
	reg.SyncClaim(revoked)

	resp, err = http.Get(gwSrv.URL + "/agents/demo/web-agent/after-revoke")
	if err != nil {
		t.Fatalf("GET after revoke: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(resp.Header.Get("Proxy-Status"), "error=destination_not_found; reason=unknown-sandbox") {
		t.Fatalf("after revoke status = %d Proxy-Status=%q, want 404 unknown-sandbox", resp.StatusCode, resp.Header.Get("Proxy-Status"))
	}
}

func startTestBridgeAndPod(t *testing.T, srvTLS *tls.Config, pods []store.PodConfig) (bridgeAddr string, cleanup func()) {
	t.Helper()
	podApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, hdr := range []string{HeaderNamespace, HeaderPod, HeaderPodUID, HeaderPort} {
			if r.Header.Get(hdr) != "" {
				t.Errorf("routing header %s leaked upstream", hdr)
			}
		}
		_, _ = io.WriteString(w, "pod-reply:"+r.URL.Path)
	}))
	podAppAddr := strings.TrimPrefix(podApp.URL, "http://")

	st, err := store.New(nil)
	if err != nil {
		podApp.Close()
		t.Fatalf("store.New: %v", err)
	}
	for _, p := range pods {
		if err := st.Upsert(p); err != nil {
			podApp.Close()
			t.Fatalf("store.Upsert(%s): %v", p.PodUID, err)
		}
	}

	bridgeSrv, err := ingress.NewServer(ingress.Config{
		ListenAddr: "127.0.0.1:0",
		Store:      st,
		TLSConfig:  srvTLS,
		DialNetNS: func(_, _, _ string, timeout time.Duration) (net.Conn, error) {
			return net.DialTimeout("tcp", podAppAddr, timeout)
		},
	})
	if err != nil {
		podApp.Close()
		t.Fatalf("ingress.NewServer: %v", err)
	}
	addr, err := bridgeSrv.Start()
	if err != nil {
		podApp.Close()
		t.Fatalf("bridgeSrv.Start: %v", err)
	}
	return addr.String(), func() {
		_ = bridgeSrv.Close()
		podApp.Close()
	}
}

func TestExtractRouteStrictValidation(t *testing.T) {
	const (
		podUID   = "11111111-1111-1111-1111-111111111111"
		otherUID = "22222222-2222-2222-2222-222222222222"
	)
	ports := []apis.IngressPort{{Port: 8080, Protocol: apis.IngressProtocolTCP}}

	mustMarshal := func(ds apis.DeviceStatus) []byte {
		t.Helper()
		b, err := json.Marshal(ds)
		if err != nil {
			t.Fatalf("marshal DeviceStatus: %v", err)
		}
		return b
	}

	shareA := types.UID("share-aaaa")
	shareAStr := string(shareA)
	shareBStr := "share-bbbb"

	cases := []struct {
		name      string
		mutate    func(c *resourceapi.ResourceClaim)
		wantFound bool
	}{
		{
			name:      "valid IPv4 endpoint with matching allocation",
			mutate:    func(_ *resourceapi.ResourceClaim) {},
			wantFound: true,
		},
		{
			name: "valid IPv6 endpoint",
			mutate: func(c *resourceapi.ResourceClaim) {
				var ds apis.DeviceStatus
				_ = json.Unmarshal(c.Status.Devices[0].Data.Raw, &ds)
				ds.Ingress.Endpoint = "[fd00::1]:15080"
				c.Status.Devices[0].Data.Raw = mustMarshal(ds)
			},
			wantFound: true,
		},
		{
			name: "valid hostname endpoint",
			mutate: func(c *resourceapi.ResourceClaim) {
				var ds apis.DeviceStatus
				_ = json.Unmarshal(c.Status.Devices[0].Data.Raw, &ds)
				ds.Ingress.Endpoint = "worker-1.cluster.local:15080"
				c.Status.Devices[0].Data.Raw = mustMarshal(ds)
			},
			wantFound: true,
		},
		{
			name: "valid matching ShareID",
			mutate: func(c *resourceapi.ResourceClaim) {
				c.Status.Allocation.Devices.Results[0].ShareID = &shareA
				c.Status.Devices[0].ShareID = &shareAStr
			},
			wantFound: true,
		},
		{
			name: "forged status without Allocation",
			mutate: func(c *resourceapi.ResourceClaim) {
				c.Status.Allocation = nil
			},
			wantFound: false,
		},
		{
			name: "forged status with empty Allocation results",
			mutate: func(c *resourceapi.ResourceClaim) {
				c.Status.Allocation.Devices.Results = nil
			},
			wantFound: false,
		},
		{
			name: "forged status with mismatched Pool",
			mutate: func(c *resourceapi.ResourceClaim) {
				c.Status.Devices[0].Pool = "evil-pool"
			},
			wantFound: false,
		},
		{
			name: "forged status with mismatched Device",
			mutate: func(c *resourceapi.ResourceClaim) {
				c.Status.Devices[0].Device = "other-device"
			},
			wantFound: false,
		},
		{
			name: "forged status with mismatched ShareID",
			mutate: func(c *resourceapi.ResourceClaim) {
				c.Status.Allocation.Devices.Results[0].ShareID = &shareA
				c.Status.Devices[0].ShareID = &shareBStr
			},
			wantFound: false,
		},
		{
			name: "forged status missing ShareID when allocated with ShareID",
			mutate: func(c *resourceapi.ResourceClaim) {
				c.Status.Allocation.Devices.Results[0].ShareID = &shareA
				c.Status.Devices[0].ShareID = nil
			},
			wantFound: false,
		},
		{
			name: "forged status adds ShareID when allocated without ShareID",
			mutate: func(c *resourceapi.ResourceClaim) {
				c.Status.Allocation.Devices.Results[0].ShareID = nil
				c.Status.Devices[0].ShareID = &shareAStr
			},
			wantFound: false,
		},
		{
			name: "empty status PodUID rejected",
			mutate: func(c *resourceapi.ResourceClaim) {
				var ds apis.DeviceStatus
				_ = json.Unmarshal(c.Status.Devices[0].Data.Raw, &ds)
				ds.PodUID = ""
				c.Status.Devices[0].Data.Raw = mustMarshal(ds)
			},
			wantFound: false,
		},
		{
			name: "mismatched status PodUID rejected",
			mutate: func(c *resourceapi.ResourceClaim) {
				var ds apis.DeviceStatus
				_ = json.Unmarshal(c.Status.Devices[0].Data.Raw, &ds)
				ds.PodUID = otherUID
				c.Status.Devices[0].Data.Raw = mustMarshal(ds)
			},
			wantFound: false,
		},
		{
			name: "cross-Pod Target forgery rejected",
			mutate: func(c *resourceapi.ResourceClaim) {
				var ds apis.DeviceStatus
				_ = json.Unmarshal(c.Status.Devices[0].Data.Raw, &ds)
				ds.Ingress.Target = otherUID
				c.Status.Devices[0].Data.Raw = mustMarshal(ds)
			},
			wantFound: false,
		},
		{
			name: "CRLF injection in Target rejected",
			mutate: func(c *resourceapi.ResourceClaim) {
				crlfUID := podUID + "\r\nX-Injected: yes"
				c.Status.ReservedFor[0].UID = types.UID(crlfUID)
				var ds apis.DeviceStatus
				_ = json.Unmarshal(c.Status.Devices[0].Data.Raw, &ds)
				ds.PodUID = crlfUID
				ds.Ingress.Target = crlfUID
				c.Status.Devices[0].Data.Raw = mustMarshal(ds)
			},
			wantFound: false,
		},
		{
			name: "endpoint missing port rejected",
			mutate: func(c *resourceapi.ResourceClaim) {
				var ds apis.DeviceStatus
				_ = json.Unmarshal(c.Status.Devices[0].Data.Raw, &ds)
				ds.Ingress.Endpoint = "10.0.0.5"
				c.Status.Devices[0].Data.Raw = mustMarshal(ds)
			},
			wantFound: false,
		},
		{
			name: "endpoint with CRLF rejected",
			mutate: func(c *resourceapi.ResourceClaim) {
				var ds apis.DeviceStatus
				_ = json.Unmarshal(c.Status.Devices[0].Data.Raw, &ds)
				ds.Ingress.Endpoint = "10.0.0.5:15080\r\n"
				c.Status.Devices[0].Data.Raw = mustMarshal(ds)
			},
			wantFound: false,
		},
		{
			name: "endpoint with whitespace rejected",
			mutate: func(c *resourceapi.ResourceClaim) {
				var ds apis.DeviceStatus
				_ = json.Unmarshal(c.Status.Devices[0].Data.Raw, &ds)
				ds.Ingress.Endpoint = "10.0.0.5 :15080"
				c.Status.Devices[0].Data.Raw = mustMarshal(ds)
			},
			wantFound: false,
		},
		{
			name: "endpoint port 0 rejected",
			mutate: func(c *resourceapi.ResourceClaim) {
				var ds apis.DeviceStatus
				_ = json.Unmarshal(c.Status.Devices[0].Data.Raw, &ds)
				ds.Ingress.Endpoint = "10.0.0.5:0"
				c.Status.Devices[0].Data.Raw = mustMarshal(ds)
			},
			wantFound: false,
		},
		{
			name: "endpoint port out of range rejected",
			mutate: func(c *resourceapi.ResourceClaim) {
				var ds apis.DeviceStatus
				_ = json.Unmarshal(c.Status.Devices[0].Data.Raw, &ds)
				ds.Ingress.Endpoint = "10.0.0.5:70000"
				c.Status.Devices[0].Data.Raw = mustMarshal(ds)
			},
			wantFound: false,
		},
		{
			name: "endpoint with scheme rejected",
			mutate: func(c *resourceapi.ResourceClaim) {
				var ds apis.DeviceStatus
				_ = json.Unmarshal(c.Status.Devices[0].Data.Raw, &ds)
				ds.Ingress.Endpoint = "http://10.0.0.5:15080"
				c.Status.Devices[0].Data.Raw = mustMarshal(ds)
			},
			wantFound: false,
		},
		{
			name: "endpoint empty host rejected",
			mutate: func(c *resourceapi.ResourceClaim) {
				var ds apis.DeviceStatus
				_ = json.Unmarshal(c.Status.Devices[0].Data.Raw, &ds)
				ds.Ingress.Endpoint = ":15080"
				c.Status.Devices[0].Data.Raw = mustMarshal(ds)
			},
			wantFound: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := NewRegistry(apis.DriverName)
			claim := makeStatusClaim("demo", "test-claim", "web-agent", podUID, "10.0.0.5:15080", true, metav1.ConditionTrue, ports)
			tc.mutate(claim)
			reg.SyncClaim(claim)

			_, got := reg.LookupByPod("demo", "web-agent")
			if got != tc.wantFound {
				t.Fatalf("LookupByPod found = %v, want %v", got, tc.wantFound)
			}
			_, gotUID := reg.LookupByUID(string(claim.Status.ReservedFor[0].UID))
			if gotUID != tc.wantFound {
				t.Fatalf("LookupByUID found = %v, want %v", gotUID, tc.wantFound)
			}
		})
	}
}

func TestRegistryPreventsCrossClaimPodUIDHijack(t *testing.T) {
	const victimUID = "11111111-1111-1111-1111-111111111111"
	ports := []apis.IngressPort{{Port: 8080, Protocol: apis.IngressProtocolTCP}}

	reg := NewRegistry(apis.DriverName)
	victimClaim := makeStatusClaim("team-a", "victim-claim", "victim-pod", victimUID, "10.0.0.1:15080", true, metav1.ConditionTrue, ports)
	reg.SyncClaim(victimClaim)

	// Attacker in another namespace tries to claim the same PodUID.
	attackerClaim := makeStatusClaim("team-b", "evil-claim", "evil-pod", victimUID, "10.0.0.99:15080", true, metav1.ConditionTrue, ports)
	reg.SyncClaim(attackerClaim)

	got, ok := reg.LookupByUID(victimUID)
	if !ok {
		t.Fatal("victim route vanished after conflicting claim sync")
	}
	if got.ClaimNamespace != "team-a" || got.ClaimName != "victim-claim" || got.Ingress.Endpoint != "10.0.0.1:15080" {
		t.Fatalf("byPodUID was hijacked: got %+v", got)
	}
	if _, leaked := reg.LookupByPod("team-b", "evil-pod"); leaked {
		t.Fatal("conflicting claim must not be indexed under byPod either")
	}

	// Deleting the attacker's claim must not evict the victim's route.
	reg.DeleteClaim("team-b", "evil-claim")
	got, ok = reg.LookupByUID(victimUID)
	if !ok || got.ClaimNamespace != "team-a" || got.ClaimName != "victim-claim" {
		t.Fatalf("deleting attacker claim disrupted victim route: ok=%v got=%+v", ok, got)
	}

	// Even if byClaim somehow held another claim referencing victimUID, deleteLocked
	// must only delete byPodUID when (ClaimNamespace, ClaimName) match.
	reg.mu.Lock()
	reg.byClaim["team-b/stale-claim"] = RouteEntry{
		ClaimKey:       "team-b/stale-claim",
		ClaimNamespace: "team-b",
		ClaimName:      "stale-claim",
		PodNamespace:   "team-b",
		PodName:        "stale-pod",
		PodUID:         victimUID,
	}
	reg.mu.Unlock()
	reg.DeleteClaim("team-b", "stale-claim")

	got, ok = reg.LookupByUID(victimUID)
	if !ok || got.ClaimNamespace != "team-a" || got.ClaimName != "victim-claim" {
		t.Fatalf("deleting mismatched claim evicted victim byPodUID: ok=%v got=%+v", ok, got)
	}

	// Legitimate owner can still update its own route.
	updatedVictim := makeStatusClaim("team-a", "victim-claim", "victim-pod", victimUID, "10.0.0.2:15080", true, metav1.ConditionTrue, ports)
	reg.SyncClaim(updatedVictim)
	got, ok = reg.LookupByUID(victimUID)
	if !ok || got.Ingress.Endpoint != "10.0.0.2:15080" {
		t.Fatalf("owner update failed: ok=%v got=%+v", ok, got)
	}

	// Legitimate owner deletion evicts the route cleanly.
	reg.DeleteClaim("team-a", "victim-claim")
	if _, exists := reg.LookupByUID(victimUID); exists {
		t.Fatal("expected victim route to be removed after owner DeleteClaim")
	}
}

func TestRoutingModesAndHeaderSmugglingDefenses(t *testing.T) {
	srvTLS, cliTLS := makeBridgeMTLSConfigs(t)
	const (
		uidA = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		uidB = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	)
	ports := []apis.IngressPort{{Port: 8080, Protocol: apis.IngressProtocolTCP}}
	bridgeAddr, cleanup := startTestBridgeAndPod(t, srvTLS, []store.PodConfig{
		{
			PodUID:       uidA,
			PodName:      "pod-a",
			PodNamespace: "team-a",
			NetNS:        "/proc/self/ns/net",
			Parameters:   params.NetworkParameters{IngressPorts: ports},
		},
		{
			PodUID:       uidB,
			PodName:      "pod-b",
			PodNamespace: "team-b",
			NetNS:        "/proc/self/ns/net",
			Parameters:   params.NetworkParameters{IngressPorts: ports},
		},
	})
	defer cleanup()

	reg := NewRegistry(apis.DriverName)
	reg.SyncClaim(makeStatusClaim("team-a", "claim-a", "pod-a", uidA, bridgeAddr, true, metav1.ConditionTrue, ports))
	reg.SyncClaim(makeStatusClaim("team-b", "claim-b", "pod-b", uidB, bridgeAddr, true, metav1.ConditionTrue, ports))

	// Invalid RoutingMode fails closed in NewHandler.
	if _, err := NewHandler(Config{Registry: reg, TLSConfig: cliTLS, RoutingMode: "invalid", AuditWriter: io.Discard}); err == nil {
		t.Fatal("expected NewHandler to reject invalid RoutingMode")
	}

	t.Run("default path mode rejects header fallback", func(t *testing.T) {
		h, err := NewHandler(Config{Registry: reg, TLSConfig: cliTLS, AuditWriter: io.Discard})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		defer h.Close()
		srv := httptest.NewServer(h)
		defer srv.Close()

		// Path route succeeds.
		resp, err := http.Get(srv.URL + "/agents/team-a/pod-a/ok")
		if err != nil {
			t.Fatalf("GET path: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "pod-reply:/ok" {
			t.Fatalf("path route = %d %q, want 200 pod-reply:/ok", resp.StatusCode, string(body))
		}

		// Non-/agents/ request with headers MUST be rejected (no fallback to headers).
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/smuggled", nil)
		req.Header.Set(HeaderNamespace, "team-a")
		req.Header.Set(HeaderPod, "pod-a")
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET header fallback: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("path mode header fallback status = %d, want 400", resp.StatusCode)
		}

		// Non-/agents/ request with Pod UID header MUST also be rejected.
		req, _ = http.NewRequest(http.MethodGet, srv.URL+"/smuggled-uid", nil)
		req.Header.Set(HeaderPodUID, uidA)
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET uid header fallback: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("path mode uid fallback status = %d, want 400", resp.StatusCode)
		}
	})

	t.Run("headers mode and header smuggling checks", func(t *testing.T) {
		h, err := NewHandler(Config{
			Registry:    reg,
			TLSConfig:   cliTLS,
			RoutingMode: RoutingModeHeaders,
			AuditWriter: io.Discard,
		})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		defer h.Close()
		srv := httptest.NewServer(h)
		defer srv.Close()

		// Path route without headers is rejected in headers mode.
		resp, err := http.Get(srv.URL + "/agents/team-a/pod-a/no-headers")
		if err != nil {
			t.Fatalf("GET path in headers mode: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("headers mode without headers = %d, want 400", resp.StatusCode)
		}

		// Cross-namespace Pod-Uid bypass: upstream proxy stamps team-a namespace,
		// attacker supplies team-b's Pod UID -> DENIED with 403!
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/secret", nil)
		req.Header.Set(HeaderNamespace, "team-a")
		req.Header.Set(HeaderPodUID, uidB)
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET cross-ns uid bypass: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(resp.Header.Get("Proxy-Status"), "reason=namespace-mismatch") {
			t.Fatalf("cross-ns uid bypass = %d Proxy-Status=%q, want 403 namespace-mismatch", resp.StatusCode, resp.Header.Get("Proxy-Status"))
		}
		if strings.Contains(string(body), "team-b") || strings.Contains(string(body), "pod-b") {
			t.Fatalf("response leaked target namespace/pod name: %q", string(body))
		}

		// Same-namespace Pod-Uid + Namespace matches -> 200 OK.
		req, _ = http.NewRequest(http.MethodGet, srv.URL+"/same-ns-uid", nil)
		req.Header.Set(HeaderNamespace, "team-a")
		req.Header.Set(HeaderPodUID, uidA)
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET same-ns uid: %v", err)
		}
		body, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "pod-reply:/same-ns-uid" {
			t.Fatalf("same-ns uid = %d %q, want 200 pod-reply:/same-ns-uid", resp.StatusCode, string(body))
		}

		// Standalone Pod-Uid without Namespace header -> 200 OK.
		req, _ = http.NewRequest(http.MethodGet, srv.URL+"/standalone-uid", nil)
		req.Header.Set(HeaderPodUID, uidA)
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET standalone uid: %v", err)
		}
		body, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "pod-reply:/standalone-uid" {
			t.Fatalf("standalone uid = %d %q, want 200 pod-reply:/standalone-uid", resp.StatusCode, string(body))
		}

		// Combining X-Agents-Net-Pod-Uid with X-Agents-Net-Pod -> 400 Bad Request.
		req, _ = http.NewRequest(http.MethodGet, srv.URL+"/mixed-uid-pod", nil)
		req.Header.Set(HeaderNamespace, "team-a")
		req.Header.Set(HeaderPod, "pod-a")
		req.Header.Set(HeaderPodUID, uidB)
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET mixed uid+pod: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("mixed uid+pod = %d, want 400", resp.StatusCode)
		}

		// Multi-valued routing headers MUST be rejected with 400 Bad Request.
		multiHeaderCases := []struct {
			name    string
			headers func(h http.Header)
		}{
			{
				name: "duplicate Namespace",
				headers: func(h http.Header) {
					h.Add(HeaderNamespace, "team-a")
					h.Add(HeaderNamespace, "team-b")
					h.Set(HeaderPod, "pod-a")
				},
			},
			{
				name: "duplicate Pod",
				headers: func(h http.Header) {
					h.Set(HeaderNamespace, "team-a")
					h.Add(HeaderPod, "pod-a")
					h.Add(HeaderPod, "pod-b")
				},
			},
			{
				name: "duplicate Pod-Uid",
				headers: func(h http.Header) {
					h.Add(HeaderPodUID, uidA)
					h.Add(HeaderPodUID, uidB)
				},
			},
			{
				name: "duplicate Port",
				headers: func(h http.Header) {
					h.Set(HeaderNamespace, "team-a")
					h.Set(HeaderPod, "pod-a")
					h.Add(HeaderPort, "8080")
					h.Add(HeaderPort, "9090")
				},
			},
			{
				name: "empty Namespace with Pod-Uid",
				headers: func(h http.Header) {
					h.Set(HeaderNamespace, "   ")
					h.Set(HeaderPodUID, uidA)
				},
			},
		}
		for _, tc := range multiHeaderCases {
			t.Run(tc.name, func(t *testing.T) {
				r, _ := http.NewRequest(http.MethodGet, srv.URL+"/multi", nil)
				tc.headers(r.Header)
				res, err := http.DefaultClient.Do(r)
				if err != nil {
					t.Fatalf("GET %s: %v", tc.name, err)
				}
				_ = res.Body.Close()
				if res.StatusCode != http.StatusBadRequest {
					t.Fatalf("%s status = %d, want 400", tc.name, res.StatusCode)
				}
			})
		}
	})
}

func TestBridgeServerNamePinningAndEndpointValidation(t *testing.T) {
	srvTLS, cliTLS := makeBridgeMTLSConfigs(t)
	// Clear ServerName on base TLSConfig so BridgeServerName controls pinning.
	cliTLSNoServerName := cliTLS.Clone()
	cliTLSNoServerName.ServerName = ""

	const podUID = "33333333-3333-3333-3333-333333333333"
	ports := []apis.IngressPort{{Port: 8080, Protocol: apis.IngressProtocolTCP}}
	bridgeAddr, cleanup := startTestBridgeAndPod(t, srvTLS, []store.PodConfig{
		{
			PodUID:       podUID,
			PodName:      "pinned-pod",
			PodNamespace: "demo",
			NetNS:        "/proc/self/ns/net",
			Parameters:   params.NetworkParameters{IngressPorts: ports},
		},
	})
	defer cleanup()

	t.Run("BridgeServerName overrides untrusted claim ServerName", func(t *testing.T) {
		reg := NewRegistry(apis.DriverName)
		claim := makeStatusClaim("demo", "pinned-claim", "pinned-pod", podUID, bridgeAddr, true, metav1.ConditionTrue, ports)
		// Forge a bogus ServerName in ResourceClaim status.
		var ds apis.DeviceStatus
		_ = json.Unmarshal(claim.Status.Devices[0].Data.Raw, &ds)
		ds.Ingress.ServerName = "evil.attacker.invalid"
		claim.Status.Devices[0].Data.Raw, _ = json.Marshal(ds)
		reg.SyncClaim(claim)

		// Pinning BridgeServerName to the real bridge cert SAN succeeds despite forged status ServerName.
		h, err := NewHandler(Config{
			Registry:         reg,
			TLSConfig:        cliTLSNoServerName,
			BridgeServerName: "dra-agents-net.local",
			AuditWriter:      io.Discard,
		})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		defer h.Close()
		srv := httptest.NewServer(h)
		defer srv.Close()

		resp, err := http.Get(srv.URL + "/agents/demo/pinned-pod/pinned-ok")
		if err != nil {
			t.Fatalf("GET pinned server name: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "pod-reply:/pinned-ok" {
			t.Fatalf("pinned serverName = %d %q, want 200 pod-reply:/pinned-ok", resp.StatusCode, string(body))
		}

		// Pinning BridgeServerName to a different name rejects even if claim status advertises the cert SAN.
		validSNClaim := makeStatusClaim("demo", "pinned-claim", "pinned-pod", podUID, bridgeAddr, true, metav1.ConditionTrue, ports)
		reg.SyncClaim(validSNClaim)
		hMismatch, err := NewHandler(Config{
			Registry:         reg,
			TLSConfig:        cliTLSNoServerName,
			BridgeServerName: "expected-other-bridge.local",
			AuditWriter:      io.Discard,
		})
		if err != nil {
			t.Fatalf("NewHandler mismatch: %v", err)
		}
		defer hMismatch.Close()
		srvMismatch := httptest.NewServer(hMismatch)
		defer srvMismatch.Close()

		resp, err = http.Get(srvMismatch.URL + "/agents/demo/pinned-pod/should-fail")
		if err != nil {
			t.Fatalf("GET mismatched pinned serverName: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("mismatched BridgeServerName = %d, want 502", resp.StatusCode)
		}
	})

	t.Run("ValidateEndpoint blocks SSRF before dialing", func(t *testing.T) {
		victimLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen ssrf victim: %v", err)
		}
		defer func() { _ = victimLn.Close() }()

		var dialed atomic.Int32
		go func() {
			for {
				c, err := victimLn.Accept()
				if err != nil {
					return
				}
				dialed.Add(1)
				_ = c.Close()
			}
		}()

		victimAddr := victimLn.Addr().String()
		reg := NewRegistry(apis.DriverName)
		reg.SyncClaim(makeStatusClaim("demo", "ssrf-claim", "ssrf-pod", podUID, victimAddr, true, metav1.ConditionTrue, ports))

		h, err := NewHandler(Config{
			Registry:         reg,
			TLSConfig:        cliTLS,
			BridgeServerName: "dra-agents-net.local",
			ValidateEndpoint: func(endpoint string) error {
				if endpoint != bridgeAddr {
					return errors.New("endpoint is not an allowed cluster node bridge")
				}
				return nil
			},
			AuditWriter: io.Discard,
		})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		defer h.Close()
		srv := httptest.NewServer(h)
		defer srv.Close()

		resp, err := http.Get(srv.URL + "/agents/demo/ssrf-pod/metadata")
		if err != nil {
			t.Fatalf("GET ssrf endpoint: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(resp.Header.Get("Proxy-Status"), "reason=endpoint-not-allowed") {
			t.Fatalf("ssrf response = %d Proxy-Status=%q, want 502 endpoint-not-allowed", resp.StatusCode, resp.Header.Get("Proxy-Status"))
		}

		// Defense-in-depth: direct dialConnectBridge also blocks SSRF and CRLF targets before dialing.
		if _, err := h.dialConnectBridge(context.Background(), apis.IngressStatus{
			Endpoint: victimAddr,
			Target:   podUID,
			TLS:      true,
		}, 8080); err == nil {
			t.Fatal("expected dialConnectBridge to reject disallowed endpoint")
		}
		if _, err := h.dialConnectBridge(context.Background(), apis.IngressStatus{
			Endpoint: bridgeAddr,
			Target:   podUID + "\r\nX-Injected: 1",
			TLS:      true,
		}, 8080); err == nil {
			t.Fatal("expected dialConnectBridge to reject CRLF target")
		}
		if got := dialed.Load(); got != 0 {
			t.Fatalf("SSRF victim received %d TCP connections, want 0", got)
		}
	})
}

func TestRegistryRefusesConflictingByPodOverwrite(t *testing.T) {
	reg := NewRegistry(apis.DriverName)
	ports := []apis.IngressPort{{Port: 8080, Protocol: apis.IngressProtocolTCP}}

	claimA := makeStatusClaim("demo", "claim-a", "shared-name", "11111111-1111-1111-1111-111111111111", "10.0.0.1:15080", true, metav1.ConditionTrue, ports)
	claimB := makeStatusClaim("demo", "claim-b", "shared-name", "22222222-2222-2222-2222-222222222222", "10.0.0.2:15080", true, metav1.ConditionTrue, ports)

	reg.SyncClaim(claimA)
	reg.SyncClaim(claimB)

	got, ok := reg.LookupByPod("demo", "shared-name")
	if !ok {
		t.Fatal("expected original route for demo/shared-name to remain indexed")
	}
	if got.ClaimName != "claim-a" || got.PodUID != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("byPod overwritten by conflicting claim: got %+v, want claim-a", got)
	}
	if _, ok := reg.LookupByUID("22222222-2222-2222-2222-222222222222"); ok {
		t.Fatal("conflicting claimB unexpectedly indexed in byPodUID")
	}
}
