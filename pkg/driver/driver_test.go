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

package driver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	nriapi "github.com/containerd/nri/pkg/api"
	corev1 "k8s.io/api/core/v1"
	resourceapi "k8s.io/api/resource/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/record"
	"k8s.io/dynamic-resource-allocation/kubeletplugin"

	"github.com/aojea/agents.net/pkg/apis"
	"github.com/aojea/agents.net/pkg/auth"
	"github.com/aojea/agents.net/pkg/catrust"
	"github.com/aojea/agents.net/pkg/params"
	"github.com/aojea/agents.net/pkg/store"
	"github.com/aojea/agents.net/pkg/tunnel"
)

type fakeNetNS struct {
	verifiedPaths      []string
	flushedPaths       []string
	blockedPaths       []string
	hostTunPaths       []string
	hostTunRuntimes    []string
	hostTunPreserveNIC []bool
	hostTunReqs        []HostTunRequest
	hostTunCleaned     []string
	hostTunClosed      int
	hostTunGuestIP     string
	flushedDNSPods     []types.UID
	verifyErr          error
	flushErr           error
	blockErr           error
	hasRoutes          bool
	hasRoutesErr       error
	nicsUnblocked      bool
	nicsCheckErr       error
	hostTunErr         error
	flushDNSErr        error
}

type fakeCloser struct {
	onClose func()
}

func (f fakeCloser) Close() error {
	if f.onClose != nil {
		f.onClose()
	}
	return nil
}

func (f *fakeNetNS) VerifyLoopbackOnly(path string, _ bool) error {
	f.verifiedPaths = append(f.verifiedPaths, path)
	return f.verifyErr
}

func (f *fakeNetNS) FlushNonLoopbackRoutes(path string) error {
	f.flushedPaths = append(f.flushedPaths, path)
	return f.flushErr
}

func (f *fakeNetNS) HasNonLoopbackRoutes(_ string) (bool, error) {
	return f.hasRoutes, f.hasRoutesErr
}

func (f *fakeNetNS) BlockNonLoopbackNICs(path string, _ bool) error {
	f.blockedPaths = append(f.blockedPaths, path)
	return f.blockErr
}

func (f *fakeNetNS) VerifyNonLoopbackNICsBlocked(_ string, _ bool) (bool, error) {
	return !f.nicsUnblocked, f.nicsCheckErr
}

func (f *fakeNetNS) StartHostTun(req HostTunRequest) (io.Closer, string, error) {
	f.hostTunReqs = append(f.hostTunReqs, req)
	f.hostTunPaths = append(f.hostTunPaths, req.NetNSPath)
	f.hostTunRuntimes = append(f.hostTunRuntimes, req.RuntimeHandler)
	f.hostTunPreserveNIC = append(f.hostTunPreserveNIC, req.PreserveNICReturn)
	if f.hostTunErr != nil {
		return nil, "", f.hostTunErr
	}
	guestIP := ""
	if isL2VethRuntime(req.RuntimeHandler) {
		guestIP = f.hostTunGuestIP
		if guestIP == "" {
			guestIP = "10.244.0.8"
		}
	}
	return fakeCloser{onClose: func() { f.hostTunClosed++ }}, guestIP, nil
}

func (f *fakeNetNS) CleanupHostTun(path, _ string) error {
	f.hostTunCleaned = append(f.hostTunCleaned, path)
	return nil
}

func (f *fakeNetNS) FlushDNS(podUID types.UID) error {
	f.flushedDNSPods = append(f.flushedDNSPods, podUID)
	return f.flushDNSErr
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "anet-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func writeTestCAPEM(t *testing.T, path, cn string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write CA cert: %v", err)
	}
}

func makeTestClaim(podUID, claimUID types.UID, p params.NetworkParameters) *resourceapi.ResourceClaim {
	raw, _ := json.Marshal(p)
	return &resourceapi.ResourceClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "claim-1",
			Namespace: "agents",
			UID:       claimUID,
		},
		Status: resourceapi.ResourceClaimStatus{
			ReservedFor: []resourceapi.ResourceClaimConsumerReference{
				{Resource: "pods", Name: "sb-1", UID: podUID},
			},
			Allocation: &resourceapi.AllocationResult{
				Devices: resourceapi.DeviceAllocationResult{
					Results: []resourceapi.DeviceRequestAllocationResult{
						{
							Request: apis.PodClaimName,
							Driver:  apis.DriverName,
							Pool:    "worker-1",
							Device:  DefaultDeviceName,
							ShareID: new(types.UID("11111111-1111-1111-1111-111111111111")),
						},
					},
					Config: []resourceapi.DeviceAllocationConfiguration{
						{
							Source: resourceapi.AllocationConfigSourceClass,
							DeviceConfiguration: resourceapi.DeviceConfiguration{
								Opaque: &resourceapi.OpaqueDeviceConfiguration{
									Driver:     apis.DriverName,
									Parameters: runtime.RawExtension{Raw: raw},
								},
							},
						},
					},
				},
			},
		},
	}
}

func envMap(kvList []*nriapi.KeyValue) map[string]string {
	out := make(map[string]string, len(kvList))
	for _, kv := range kvList {
		out[kv.Key] = kv.Value
	}
	return out
}

func TestBuildResourceSliceConsumableCapacityAndHealth(t *testing.T) {
	ctx := t.Context()
	st, _ := store.New(nil)
	tm, _ := tunnel.NewManager(shortTempDir(t), nil, tunnel.WithAuditWriter(io.Discard))
	defer tm.Close()

	// Auto-detect consumable sandbox capacity from Node.Status.Allocatable.Pods() (> 128
	// to verify DRAConsumableCapacity still fits in a single ResourceSlice with 1 device).
	fakeClient := fake.NewClientset(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
		Status: corev1.NodeStatus{
			Addresses: []corev1.NodeAddress{
				{Type: corev1.NodeInternalIP, Address: "10.0.0.42"},
			},
			Allocatable: corev1.ResourceList{
				corev1.ResourcePods: resource.MustParse("200"),
			},
		},
	})

	drv, err := New(Config{
		NodeName:   "worker-1",
		KubeClient: fakeClient,
		Store:      st,
		Tunnel:     tm,
		NetNS:      &fakeNetNS{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.resolveNodeInfo(ctx)
	if drv.nodeIP != "10.0.0.42" {
		t.Fatalf("resolved nodeIP = %q, want 10.0.0.42", drv.nodeIP)
	}

	res := drv.BuildResourceSlice()
	pool := res.Pools["worker-1"]
	if len(pool.Slices) != 1 {
		t.Fatalf("expected 1 ResourceSlice for DRAConsumableCapacity, got %d", len(pool.Slices))
	}
	if len(pool.Slices[0].Devices) != 1 {
		t.Fatalf("slice[0] devices = %d, want 1", len(pool.Slices[0].Devices))
	}

	dev := pool.Slices[0].Devices[0]
	if dev.Name != DefaultDeviceName {
		t.Fatalf("device name = %q, want %q", dev.Name, DefaultDeviceName)
	}
	if dev.AllowMultipleAllocations == nil || !*dev.AllowMultipleAllocations {
		t.Fatalf("expected AllowMultipleAllocations=true, got %+v", dev.AllowMultipleAllocations)
	}
	capEntry, ok := dev.Capacity[CapacitySandboxes]
	if !ok {
		t.Fatalf("expected %q capacity on device, got %+v", CapacitySandboxes, dev.Capacity)
	}
	if got := capEntry.Value.Value(); got != 200 {
		t.Fatalf("sandboxes capacity = %d, want 200", got)
	}
	if capEntry.RequestPolicy == nil || capEntry.RequestPolicy.Default == nil || capEntry.RequestPolicy.Default.Value() != 1 {
		t.Fatalf("expected RequestPolicy.Default=1, got %+v", capEntry.RequestPolicy)
	}
	if len(capEntry.RequestPolicy.ValidValues) != 1 || capEntry.RequestPolicy.ValidValues[0].Value() != 1 {
		t.Fatalf("expected RequestPolicy.ValidValues=[1], got %+v", capEntry.RequestPolicy.ValidValues)
	}
	if len(dev.Taints) != 0 {
		t.Fatalf("expected no DRADeviceTaints, got %+v", dev.Taints)
	}

	// Marking unhealthy withdraws the slice cleanly without DRADeviceTaints.
	if err := drv.SetHealthy(ctx, false); err != nil {
		t.Fatalf("SetHealthy(false): %v", err)
	}
	if got := len(drv.BuildResourceSlice().Pools["worker-1"].Slices); got != 0 {
		t.Fatalf("expected 0 slices when unhealthy, got %d", got)
	}
}

func TestReportResourceClaimDeviceStatusPropagatesShareID(t *testing.T) {
	ctx := t.Context()
	st, _ := store.New(nil)
	tm, _ := tunnel.NewManager(shortTempDir(t), nil, tunnel.WithAuditWriter(io.Discard))
	defer tm.Close()

	shareID := types.UID("22222222-2222-2222-2222-222222222222")
	claim := makeTestClaim("pod-uid-share", "claim-uid-share", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	claim.Status.Allocation.Devices.Results[0].ShareID = &shareID

	sharePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "sb-1", Namespace: "agents", UID: "pod-uid-share"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: "agent",
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
		},
	}
	fakeClient := fake.NewClientset(claim, sharePod)
	drv, err := New(Config{
		NodeName:          "worker-1",
		KubeClient:        fakeClient,
		Store:             st,
		Tunnel:            tm,
		NetNS:             &fakeNetNS{},
		IngressBridgeAddr: ":15080",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.nriConnected.Store(true)

	results, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim})
	if err != nil {
		t.Fatalf("PrepareResourceClaims: %v", err)
	}
	if res := results[claim.UID]; res.Err != nil {
		t.Fatalf("prepare result err: %v", res.Err)
	}
	if err := drv.RunPodSandbox(ctx, &nriapi.PodSandbox{
		Id:        "sandbox-share",
		Uid:       "pod-uid-share",
		Name:      "sb-1",
		Namespace: "agents",
		Linux: &nriapi.LinuxPodSandbox{
			Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/proc/self/ns/net"}},
		},
	}); err != nil {
		t.Fatalf("RunPodSandbox: %v", err)
	}
	drv.statusWG.Wait()

	updated, err := fakeClient.ResourceV1().ResourceClaims(claim.Namespace).Get(ctx, claim.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get updated ResourceClaim: %v", err)
	}
	if len(updated.Status.Devices) != 1 {
		t.Fatalf("expected 1 AllocatedDeviceStatus, got %d", len(updated.Status.Devices))
	}
	got := updated.Status.Devices[0]
	if got.Device != DefaultDeviceName || got.ShareID == nil || *got.ShareID != string(shareID) {
		t.Fatalf("unexpected AllocatedDeviceStatus: device=%q shareID=%v (want %q / %q)", got.Device, got.ShareID, DefaultDeviceName, shareID)
	}
	if got.NetworkData != nil {
		t.Fatalf("expected nil NetworkData, got %+v", got.NetworkData)
	}
	if got.Data == nil || len(got.Data.Raw) == 0 {
		t.Fatalf("expected structured DeviceStatus in AllocatedDeviceStatus.Data")
	}
	var devStatus apis.DeviceStatus
	if err := json.Unmarshal(got.Data.Raw, &devStatus); err != nil {
		t.Fatalf("unmarshal DeviceStatus: %v", err)
	}
	if devStatus.APIVersion != apis.DeviceStatusAPIVersion || devStatus.Kind != apis.DeviceStatusKind {
		t.Fatalf("unexpected DeviceStatus type meta: %+v", devStatus)
	}
	if devStatus.NodeName != "worker-1" || devStatus.PodUID != "pod-uid-share" || devStatus.SandboxID != "sandbox-share" {
		t.Fatalf("unexpected DeviceStatus identity: %+v", devStatus)
	}
	if devStatus.Ingress != nil {
		t.Fatalf("egress-only claim must not publish IngressStatus, got %+v", devStatus.Ingress)
	}
}

func TestReportResourceClaimIngressDiscoveryAndRevocation(t *testing.T) {
	ctx := t.Context()
	st, _ := store.New(nil)
	tm, _ := tunnel.NewManager(shortTempDir(t), nil, tunnel.WithAuditWriter(io.Discard))
	defer tm.Close()

	shareID := types.UID("33333333-3333-3333-3333-333333333333")
	claim := makeTestClaim("pod-uid-ingress", "claim-uid-ingress", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
		IngressPorts: []apis.IngressPort{
			{Port: 8080},
			{Port: 9000, EndPort: 9005, Protocol: apis.IngressProtocolTCP},
		},
	})
	claim.Status.Allocation.Devices.Results[0].ShareID = &shareID
	claim.Status.ReservedFor[0].Name = "web-agent"

	ingressPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-agent", Namespace: "agents", UID: "pod-uid-ingress"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: "agent",
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
		},
	}
	fakeClient := fake.NewClientset(
		claim,
		ingressPod,
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "worker-2"},
			Status: corev1.NodeStatus{
				Addresses: []corev1.NodeAddress{
					{Type: corev1.NodeInternalIP, Address: "192.168.8.10"},
				},
			},
		},
	)
	drv, err := New(Config{
		NodeName:          "worker-2",
		KubeClient:        fakeClient,
		Store:             st,
		Tunnel:            tm,
		NetNS:             &fakeNetNS{},
		IngressBridgeAddr: ":15080",
		IngressTLS:        true,
		IngressServerName: "dra-agents-net.kube-system.svc",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.resolveNodeInfo(ctx)
	drv.nriConnected.Store(true)

	results, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim})
	if err != nil || results[claim.UID].Err != nil {
		t.Fatalf("PrepareResourceClaims: err=%v res=%v", err, results[claim.UID].Err)
	}
	podSandbox := &nriapi.PodSandbox{
		Id:        "sandbox-ingress-1",
		Uid:       "pod-uid-ingress",
		Name:      "web-agent",
		Namespace: "agents",
		Linux: &nriapi.LinuxPodSandbox{
			Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/proc/self/ns/net"}},
		},
	}
	if err := drv.RunPodSandbox(ctx, podSandbox); err != nil {
		t.Fatalf("RunPodSandbox: %v", err)
	}
	drv.statusWG.Wait()

	// CreateContainer must advertise AGENT_INGRESS_PORT per agents.net ingress.md §1.
	adj, _, err := drv.CreateContainer(ctx, podSandbox, &nriapi.Container{Name: "agent"})
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	if gotPort := envMap(adj.Env)["AGENT_INGRESS_PORT"]; gotPort != "8080" {
		t.Fatalf("AGENT_INGRESS_PORT = %q, want 8080", gotPort)
	}

	// ResourceClaim.status.devices[0].data must publish typed IngressStatus with routable nodeIP:port.
	updated, err := fakeClient.ResourceV1().ResourceClaims(claim.Namespace).Get(ctx, claim.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get ResourceClaim: %v", err)
	}
	if len(updated.Status.Devices) != 1 || updated.Status.Devices[0].Data == nil {
		t.Fatalf("expected 1 AllocatedDeviceStatus with Data, got %+v", updated.Status.Devices)
	}
	if updated.Status.Devices[0].Conditions[0].Status != metav1.ConditionTrue {
		t.Fatalf("expected Ready=True, got %+v", updated.Status.Devices[0].Conditions)
	}
	var devStatus apis.DeviceStatus
	if err := json.Unmarshal(updated.Status.Devices[0].Data.Raw, &devStatus); err != nil {
		t.Fatalf("unmarshal DeviceStatus: %v", err)
	}
	if devStatus.Ingress == nil {
		t.Fatalf("expected non-nil IngressStatus, got %+v", devStatus)
	}
	if devStatus.Ingress.Endpoint != "192.168.8.10:15080" {
		t.Fatalf("ingress.endpoint = %q, want 192.168.8.10:15080", devStatus.Ingress.Endpoint)
	}
	if devStatus.Ingress.Protocol != apis.IngressTunnelProtocolHTTPConnect {
		t.Fatalf("ingress.protocol = %q, want %q", devStatus.Ingress.Protocol, apis.IngressTunnelProtocolHTTPConnect)
	}
	if devStatus.Ingress.Target != "pod-uid-ingress" {
		t.Fatalf("ingress.target = %q, want pod-uid-ingress", devStatus.Ingress.Target)
	}
	if !devStatus.Ingress.TLS || devStatus.Ingress.ServerName != "dra-agents-net.kube-system.svc" {
		t.Fatalf("unexpected TLS metadata: %+v", devStatus.Ingress)
	}
	if len(devStatus.Ingress.Ports) != 2 ||
		devStatus.Ingress.Ports[0].Port != 8080 || devStatus.Ingress.Ports[0].Protocol != apis.IngressProtocolTCP ||
		devStatus.Ingress.Ports[1].Port != 9000 || devStatus.Ingress.Ports[1].EndPort != 9005 {
		t.Fatalf("unexpected ingress ports: %+v", devStatus.Ingress.Ports)
	}

	// StopPodSandbox must revoke IngressStatus and mark Ready=False.
	if err := drv.StopPodSandbox(ctx, podSandbox); err != nil {
		t.Fatalf("StopPodSandbox: %v", err)
	}
	drv.statusWG.Wait()

	revoked, err := fakeClient.ResourceV1().ResourceClaims(claim.Namespace).Get(ctx, claim.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get revoked ResourceClaim: %v", err)
	}
	if revoked.Status.Devices[0].Conditions[0].Status != metav1.ConditionFalse || revoked.Status.Devices[0].Conditions[0].Reason != "AgentsNetRevoked" {
		t.Fatalf("expected Ready=False AgentsNetRevoked, got %+v", revoked.Status.Devices[0].Conditions)
	}
	var revokedStatus apis.DeviceStatus
	if err := json.Unmarshal(revoked.Status.Devices[0].Data.Raw, &revokedStatus); err != nil {
		t.Fatalf("unmarshal revoked DeviceStatus: %v", err)
	}
	if revokedStatus.Ingress != nil {
		t.Fatalf("expected nil IngressStatus after StopPodSandbox, got %+v", revokedStatus.Ingress)
	}
}

func TestPrepareRunCreateStopRemoveCATrustAndPodSync(t *testing.T) {
	ctx := t.Context()
	tmp := shortTempDir(t)
	sysCAPath := filepath.Join(tmp, "sys-ca.pem")
	customCAPath := filepath.Join(tmp, "custom-ca.pem")
	writeTestCAPEM(t, sysCAPath, "sys-root")
	writeTestCAPEM(t, customCAPath, "corp-proxy-ca")

	st, _ := store.New(nil)
	tm, err := tunnel.NewManager(filepath.Join(tmp, "s"), auth.NewResolver(auth.ResolverConfig{KubeletRootDir: tmp}), tunnel.WithAuditWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tm.Close()

	netns := &fakeNetNS{}
	drv, err := New(Config{
		NodeName:       "worker-1",
		Store:          st,
		Tunnel:         tm,
		CAMaterializer: catrust.NewMaterializer(nil, sysCAPath),
		NetNS:          netns,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.nriConnected.Store(true)

	podUID := types.UID("pod-uid-abc")
	claimUID := types.UID("claim-uid-abc")
	claim := makeTestClaim(podUID, claimUID, params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
		CATrust: &apis.CATrustConfig{
			Mode:       apis.CATrustModeInjectEnv,
			BundleMode: apis.CABundleModeAppendSystemRoots,
			Sources: []apis.CASource{
				{Type: apis.CASourceTypeHostPath, HostPath: customCAPath},
			},
		},
		IngressPorts: []apis.IngressPort{{Port: 8080}},
		PolicyEnforcementPoint: &apis.PolicyEnforcementPointConfig{
			URL: "unix:///run/pep/egress.sock",
		},
		Custom: map[string]string{"tenant": "team-a"},
	})

	// 1. DRA PrepareResourceClaims returns zero CDI devices, opens egress.sock, and materializes Pod CAs.
	prepRes, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim})
	if err != nil {
		t.Fatalf("PrepareResourceClaims: %v", err)
	}
	if res := prepRes[claimUID]; res.Err != nil || len(res.Devices) != 0 {
		t.Fatalf("PrepareResult = %+v, want Err=nil and 0 CDI devices", res)
	}

	// 2. NRI RunPodSandbox verifies loopback-only netns and attaches kube-netstack before any container starts.
	pod := &nriapi.PodSandbox{
		Id:        "sb-id-abc",
		Uid:       string(podUID),
		Name:      "sb-1",
		Namespace: "agents",
		Linux: &nriapi.LinuxPodSandbox{
			Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/sb-1"}},
		},
	}
	if err := drv.RunPodSandbox(ctx, pod); err != nil {
		t.Fatalf("RunPodSandbox: %v", err)
	}
	if len(netns.verifiedPaths) != 1 || netns.verifiedPaths[0] != "/var/run/netns/sb-1" {
		t.Fatalf("expected VerifyLoopbackOnly called once, got %v", netns.verifiedPaths)
	}

	// 3. Workload container gets /etc/resolv.conf + CA mounts + non-clobbering env vars — zero /dev/net/tun, zero proxy env!
	adjAgent, _, err := drv.CreateContainer(ctx, pod, &nriapi.Container{
		Name: "agent",
		Env:  []string{"AGENT_INGRESS_PORT=9999"},
	})
	if err != nil || adjAgent == nil {
		t.Fatalf("CreateContainer agent: adj=%v err=%v", adjAgent, err)
	}
	if adjAgent.Linux != nil && len(adjAgent.Linux.Devices) > 0 {
		t.Fatalf("agent container must NOT receive /dev/net/tun, got %+v", adjAgent.Linux.Devices)
	}
	var sawResolv, sawMergedCA, sawExtraCA bool
	for _, m := range adjAgent.Mounts {
		switch m.Destination {
		case containerResolvConfPath:
			if m.Source != "" {
				sawResolv = true
			}
		case catrust.ContainerCABundlePath:
			sawMergedCA = true
		case catrust.ContainerExtraCAPath:
			sawExtraCA = true
		}
	}
	if !sawResolv || !sawMergedCA || !sawExtraCA {
		t.Fatalf("agent container mounts = %+v, want resolv.conf + merged CA + extra CA", adjAgent.Mounts)
	}
	agentEnv := envMap(adjAgent.Env)
	if agentEnv["AGENT_CA_CERT"] != catrust.ContainerCABundlePath || agentEnv["NODE_EXTRA_CA_CERTS"] != catrust.ContainerExtraCAPath || agentEnv["REQUESTS_CA_BUNDLE"] != catrust.ContainerCABundlePath {
		t.Fatalf("missing expected CA trust env vars: %+v", agentEnv)
	}
	if _, clobbered := agentEnv["AGENT_INGRESS_PORT"]; clobbered {
		t.Fatalf("must not clobber user-defined AGENT_INGRESS_PORT: %+v", agentEnv)
	}

	// 4. SyncPod captures attested ServiceAccount metadata from the Pod informer.
	drv.SyncPod(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "sb-1",
			Namespace: "agents",
			UID:       podUID,
		},
		Spec: corev1.PodSpec{ServiceAccountName: "agent-sa"},
	})
	updatedCfg, ok := st.Get(podUID)
	if !ok || updatedCfg.ServiceAccount != "agent-sa" {
		t.Fatalf("SyncPod did not update identity: %+v", updatedCfg)
	}

	// 5. StopPodSandbox + RemovePodSandbox + UnprepareResourceClaims clean up cleanly.
	if err := drv.StopPodSandbox(ctx, pod); err != nil {
		t.Fatalf("StopPodSandbox: %v", err)
	}
	if err := drv.RemovePodSandbox(ctx, pod); err != nil {
		t.Fatalf("RemovePodSandbox: %v", err)
	}
	unprep, err := drv.UnprepareResourceClaims(ctx, []kubeletplugin.NamespacedObject{
		{NamespacedName: types.NamespacedName{Namespace: "agents", Name: "claim-1"}, UID: claimUID},
	})
	if err != nil || unprep[claimUID] != nil {
		t.Fatalf("UnprepareResourceClaims: err=%v res=%+v", err, unprep)
	}
}

func TestConfinementModesAndGVisorL2VethLifecycle(t *testing.T) {
	ctx := t.Context()
	st, _ := store.New(nil)
	tm, err := tunnel.NewManager(shortTempDir(t), nil, tunnel.WithAuditWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tm.Close()

	netns := &fakeNetNS{}
	drv, err := New(Config{NodeName: "worker-1", Store: st, Tunnel: tm, NetNS: netns})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.nriConnected.Store(true)

	podUID := types.UID("pod-compat")
	claimUID := types.UID("claim-compat")
	claim := makeTestClaim(podUID, claimUID, params.NetworkParameters{
		ConfinementMode: apis.ConfinementModeNetworkPolicyDenyAll,
	})
	prepRes, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim})
	if err != nil || prepRes[claimUID].Err != nil {
		t.Fatalf("PrepareResourceClaims: err=%v res=%+v", err, prepRes[claimUID])
	}

	// HostNetwork pod (no network namespace path) must be rejected.
	if err := drv.RunPodSandbox(ctx, &nriapi.PodSandbox{Uid: string(podUID), Name: "sb", Namespace: "agents"}); err == nil {
		t.Fatalf("expected error for hostNetwork pod")
	}

	pod := &nriapi.PodSandbox{
		Uid:       string(podUID),
		Name:      "sb",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/compat"}}},
	}
	if err := drv.RunPodSandbox(ctx, pod); err != nil {
		t.Fatalf("RunPodSandbox compat: %v", err)
	}
	if len(netns.flushedPaths) != 1 || netns.flushedPaths[0] != "/var/run/netns/compat" {
		t.Fatalf("expected FlushNonLoopbackRoutes called once, got %v", netns.flushedPaths)
	}
	if len(netns.blockedPaths) != 1 || netns.blockedPaths[0] != "/var/run/netns/compat" {
		t.Fatalf("expected BlockNonLoopbackNICs called once by default (DropAll), got %v", netns.blockedPaths)
	}

	// Verify nicBlockMode=Disabled (DeviceClass opt-out) skips both FlushNonLoopbackRoutes
	// and BlockNonLoopbackNICs so CNI NetworkPolicy and kubelet probes keep working.
	podUIDOptOut := types.UID("pod-nic-disabled")
	claimUIDOptOut := types.UID("claim-nic-disabled")
	claimOptOut := makeTestClaim(podUIDOptOut, claimUIDOptOut, params.NetworkParameters{
		ConfinementMode: apis.ConfinementModeNetworkPolicyDenyAll,
		NICBlockMode:    apis.NICBlockModeDisabled,
	})
	if res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claimOptOut}); err != nil || res[claimUIDOptOut].Err != nil {
		t.Fatalf("PrepareResourceClaims opt-out: err=%v res=%+v", err, res[claimUIDOptOut])
	}
	if err := drv.RunPodSandbox(ctx, &nriapi.PodSandbox{
		Uid:       string(podUIDOptOut),
		Name:      "sb-optout",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/optout"}}},
	}); err != nil {
		t.Fatalf("RunPodSandbox opt-out: %v", err)
	}
	if len(netns.flushedPaths) != 1 || len(netns.blockedPaths) != 1 {
		t.Fatalf("expected FlushNonLoopbackRoutes and BlockNonLoopbackNICs skipped when nicBlockMode=Disabled, got flushed=%v blocked=%v", netns.flushedPaths, netns.blockedPaths)
	}

	// Verify BlockNonLoopbackNICs failure fails closed under default DropAll.
	netns.blockErr = errors.New("tc clsact unavailable")
	podUIDFail := types.UID("pod-nic-fail")
	claimUIDFail := types.UID("claim-nic-fail")
	claimFail := makeTestClaim(podUIDFail, claimUIDFail, params.NetworkParameters{
		ConfinementMode: apis.ConfinementModeNetworkPolicyDenyAll,
	})
	if res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claimFail}); err != nil || res[claimUIDFail].Err != nil {
		t.Fatalf("PrepareResourceClaims fail: err=%v res=%+v", err, res[claimUIDFail])
	}
	if err := drv.RunPodSandbox(ctx, &nriapi.PodSandbox{
		Uid:       string(podUIDFail),
		Name:      "sb-tc-fail",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/tcfail"}}},
	}); err == nil {
		t.Fatalf("expected RunPodSandbox to fail closed when BlockNonLoopbackNICs fails")
	}
	netns.blockErr = nil

	// Verify gVisor (RuntimeHandler="runsc") skips eth0 route flush / tc drop
	// (host veth moves to an isolated netns) and checkpoints GuestIP for L2 ingress.
	podUIDGV := types.UID("pod-gvisor-l2")
	claimUIDGV := types.UID("claim-gvisor-l2")
	claimGV := makeTestClaim(podUIDGV, claimUIDGV, params.NetworkParameters{
		ConfinementMode: apis.ConfinementModeNetworkPolicyDenyAll,
		IngressPorts:    []apis.IngressPort{{Port: 8080}},
	})
	if res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claimGV}); err != nil || res[claimUIDGV].Err != nil {
		t.Fatalf("PrepareResourceClaims gvisor: err=%v res=%+v", err, res[claimUIDGV])
	}
	flushedBeforeGV := len(netns.flushedPaths)
	blockedBeforeGV := len(netns.blockedPaths)
	netns.hostTunGuestIP = "10.244.0.42"
	gvPod := &nriapi.PodSandbox{
		Id:             "sb-gvisor-1",
		Uid:            string(podUIDGV),
		Name:           "gvisor-agent",
		Namespace:      "agents",
		RuntimeHandler: "runsc",
		Linux:          &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/gvisor"}}},
	}
	if err := drv.RunPodSandbox(ctx, gvPod); err != nil {
		t.Fatalf("RunPodSandbox gvisor: %v", err)
	}
	if len(netns.flushedPaths) != flushedBeforeGV || len(netns.blockedPaths) != blockedBeforeGV {
		t.Fatalf("gVisor L2 veth capture must not flush or tc-drop eth0, got flushed=%v blocked=%v", netns.flushedPaths, netns.blockedPaths)
	}
	if gotCfg, ok := st.Get(podUIDGV); !ok || gotCfg.GuestIP != "10.244.0.42" {
		t.Fatalf("gVisor PodConfig GuestIP = %q (ok=%v), want 10.244.0.42", gotCfg.GuestIP, ok)
	}

	// Verify loopback check failure aborts RunPodSandbox.
	netns.verifyErr = errors.New("non-loopback eth0 present")
	podUID2 := types.UID("pod-bad-netns")
	claimUID2 := types.UID("claim-bad-netns")
	claim2 := makeTestClaim(podUID2, claimUID2, params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	prepRes2, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim2})
	if err != nil || prepRes2[claimUID2].Err != nil {
		t.Fatalf("PrepareResourceClaims 2: err=%v res=%+v", err, prepRes2[claimUID2])
	}
	if err := drv.RunPodSandbox(ctx, &nriapi.PodSandbox{
		Uid:       string(podUID2),
		Name:      "sb2",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/bad"}}},
	}); err == nil {
		t.Fatalf("expected RunPodSandbox to fail when non-loopback interface exists under PodNetworkIsolated")
	}
}

func TestPodSandboxRecreationStaleGCAndIdempotentPrepare(t *testing.T) {
	ctx := t.Context()
	tmp := shortTempDir(t)
	st, _ := store.New(nil)
	tm, err := tunnel.NewManager(filepath.Join(tmp, "s"), nil, tunnel.WithAuditWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tm.Close()

	netns := &fakeNetNS{}
	drv, err := New(Config{NodeName: "worker-1", Store: st, Tunnel: tm, NetNS: netns})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.nriConnected.Store(true)

	// 1. Empty ReservedFor must fail closed.
	emptyClaim := makeTestClaim("pod-empty", "claim-empty", params.NetworkParameters{})
	emptyClaim.Status.ReservedFor = nil
	resEmpty, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{emptyClaim})
	if err != nil || resEmpty[emptyClaim.UID].Err == nil {
		t.Fatalf("expected PrepareResourceClaims to reject empty ReservedFor, got err=%v res=%+v", err, resEmpty)
	}

	// 2. Prepare -> RunPodSandbox(sb-1) -> Stop(sb-1) -> Remove(sb-1) -> RunPodSandbox(sb-2).
	podUID := types.UID("pod-recreate-1")
	claimUID := types.UID("claim-recreate-1")
	claim := makeTestClaim(podUID, claimUID, params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	if res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim}); err != nil || res[claimUID].Err != nil {
		t.Fatalf("PrepareResourceClaims: err=%v res=%+v", err, res)
	}

	sb1 := &nriapi.PodSandbox{
		Id: "sb-id-1", Uid: string(podUID), Name: "sb", Namespace: "agents",
		Linux: &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/sb1"}}},
	}
	if err := drv.RunPodSandbox(ctx, sb1); err != nil {
		t.Fatalf("RunPodSandbox(sb1): %v", err)
	}
	if err := drv.StopPodSandbox(ctx, sb1); err != nil {
		t.Fatalf("StopPodSandbox(sb1): %v", err)
	}
	if err := drv.RemovePodSandbox(ctx, sb1); err != nil {
		t.Fatalf("RemovePodSandbox(sb1): %v", err)
	}
	// DRA-owned store entry must survive RemovePodSandbox so kubelet retry stays confined.
	if _, ok := st.Get(podUID); !ok {
		t.Fatal("RemovePodSandbox erroneously deleted DRA-owned store entry")
	}

	sb2 := &nriapi.PodSandbox{
		Id: "sb-id-2", Uid: string(podUID), Name: "sb", Namespace: "agents",
		Linux: &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/sb2"}}},
	}
	if err := drv.RunPodSandbox(ctx, sb2); err != nil {
		t.Fatalf("RunPodSandbox(sb2) after retry: %v", err)
	}
	if !drv.hasHostTun(podUID) {
		t.Fatal("expected re-attached HostTun on recreated sandbox sb2")
	}

	// Stale StopPodSandbox/RemovePodSandbox for sb1 must NOT disrupt live sb2.
	if err := drv.StopPodSandbox(ctx, sb1); err != nil {
		t.Fatalf("stale StopPodSandbox(sb1): %v", err)
	}
	if err := drv.RemovePodSandbox(ctx, sb1); err != nil {
		t.Fatalf("stale RemovePodSandbox(sb1): %v", err)
	}
	if !drv.hasHostTun(podUID) {
		t.Fatal("stale sb1 teardown disrupted live replacement sandbox sb2")
	}
	cfg, ok := st.Get(podUID)
	if !ok || cfg.SandboxID != "sb-id-2" || cfg.NetNS != "/var/run/netns/sb2" {
		t.Fatalf("live sb2 state corrupted by stale sb1 GC: %+v", cfg)
	}

	// 3. Idempotent re-invocation of PrepareResourceClaims preserves live NetNS, SandboxID, and ServiceAccount.
	_ = st.UpdateIdentity(podUID, "sb", "agents", "my-sa")
	if res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim}); err != nil || res[claimUID].Err != nil {
		t.Fatalf("idempotent PrepareResourceClaims: err=%v res=%+v", err, res)
	}
	cfgAfter, ok := st.Get(podUID)
	if !ok || cfgAfter.NetNS != "/var/run/netns/sb2" || cfgAfter.SandboxID != "sb-id-2" || cfgAfter.ServiceAccount != "my-sa" {
		t.Fatalf("idempotent PrepareResourceClaims wiped live state: %+v", cfgAfter)
	}
}

func TestHostTunZeroSidecarLifecycle(t *testing.T) {
	ctx := t.Context()
	tmp := shortTempDir(t)
	st, _ := store.New(nil)
	tm, err := tunnel.NewManager(filepath.Join(tmp, "s"), nil, tunnel.WithAuditWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tm.Close()

	netns := &fakeNetNS{}
	drv, err := New(Config{NodeName: "worker-1", Store: st, Tunnel: tm, NetNS: netns})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.nriConnected.Store(true)

	podUID := types.UID("pod-hosttun-1")
	claimUID := types.UID("claim-hosttun-1")
	claim := makeTestClaim(podUID, claimUID, params.NetworkParameters{
		ConfinementMode: apis.ConfinementModeNetworkPolicyDenyAll,
		IngressPorts:    []apis.IngressPort{{Port: 8080}},
	})
	prepRes, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim})
	if err != nil || prepRes[claimUID].Err != nil {
		t.Fatalf("PrepareResourceClaims: err=%v res=%+v", err, prepRes[claimUID])
	}
	cfg, ok := st.Get(podUID)
	if !ok {
		t.Fatal("missing PodConfig in store")
	}
	if cfg.SocketPaths.ResolvConfPath == "" {
		t.Fatal("expected ResolvConfPath written for HostTun")
	}
	resolvBytes, err := os.ReadFile(cfg.SocketPaths.ResolvConfPath)
	if err != nil {
		t.Fatalf("read HostTun resolv.conf: %v", err)
	}
	if got := string(resolvBytes); got != "nameserver 198.19.255.253\n" {
		t.Fatalf("resolv.conf = %q, want %q", got, "nameserver 198.19.255.253\n")
	}

	pod := &nriapi.PodSandbox{
		Id:        "sb-hosttun-1",
		Uid:       string(podUID),
		Name:      "agent",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/ht1"}}},
	}
	if err := drv.RunPodSandbox(ctx, pod); err != nil {
		t.Fatalf("RunPodSandbox: %v", err)
	}
	if len(netns.hostTunPaths) != 1 || netns.hostTunPaths[0] != "/var/run/netns/ht1" || netns.hostTunPreserveNIC[0] {
		t.Fatalf("unexpected HostTun start: paths=%v preserveNIC=%v", netns.hostTunPaths, netns.hostTunPreserveNIC)
	}

	// CreateContainer replaces /etc/resolv.conf without mounting egress.sock or injecting HTTP_PROXY or /dev/net/tun.
	adj, _, err := drv.CreateContainer(ctx, pod, &nriapi.Container{Name: "agent"})
	if err != nil || adj == nil {
		t.Fatalf("CreateContainer: adj=%+v err=%v", adj, err)
	}
	if adj.Linux != nil && len(adj.Linux.Devices) > 0 {
		t.Fatalf("HostTun must not expose /dev/net/tun to container: %+v", adj.Linux.Devices)
	}
	var sawRemoveResolv, sawAddResolv bool
	for _, m := range adj.Mounts {
		if strings.HasSuffix(m.Destination, containerResolvConfPath) && m.Source == "" {
			sawRemoveResolv = true
		}
		if m.Destination == containerResolvConfPath && m.Source == cfg.SocketPaths.ResolvConfPath {
			sawAddResolv = true
		}
	}
	if !sawRemoveResolv || !sawAddResolv {
		t.Fatalf("expected RemoveMount + AddMount for /etc/resolv.conf, got %+v", adj.Mounts)
	}
	envs := envMap(adj.Env)
	if envs["HTTP_PROXY"] != "" || envs["HTTPS_PROXY"] != "" {
		t.Fatalf("HostTun must not inject HTTP_PROXY/HTTPS_PROXY: %+v", envs)
	}
	if envs["AGENT_INGRESS_PORT"] != "8080" {
		t.Fatalf("AGENT_INGRESS_PORT = %q, want 8080", envs["AGENT_INGRESS_PORT"])
	}

	// nicBlockMode=Disabled under NetworkPolicyDenyAll enables preserveNICReturn.
	podUID2 := types.UID("pod-hosttun-disabled")
	claimUID2 := types.UID("claim-hosttun-disabled")
	claim2 := makeTestClaim(podUID2, claimUID2, params.NetworkParameters{
		ConfinementMode: apis.ConfinementModeNetworkPolicyDenyAll,
		NICBlockMode:    apis.NICBlockModeDisabled,
	})
	if res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim2}); err != nil || res[claimUID2].Err != nil {
		t.Fatalf("PrepareResourceClaims 2: err=%v res=%+v", err, res)
	}
	pod2 := &nriapi.PodSandbox{
		Id: "sb-hosttun-2", Uid: string(podUID2), Name: "agent2", Namespace: "agents",
		Linux: &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/ht2"}}},
	}
	if err := drv.RunPodSandbox(ctx, pod2); err != nil {
		t.Fatalf("RunPodSandbox 2: %v", err)
	}
	if len(netns.hostTunPreserveNIC) != 2 || !netns.hostTunPreserveNIC[1] {
		t.Fatalf("expected preserveNICReturn=true for nicBlockMode=Disabled, got %v", netns.hostTunPreserveNIC)
	}

	// StopPodSandbox closes handle without deleting persistent tun0; RemovePodSandbox cleans up tun0.
	if err := drv.StopPodSandbox(ctx, pod); err != nil {
		t.Fatalf("StopPodSandbox: %v", err)
	}
	if netns.hostTunClosed != 1 || len(netns.hostTunCleaned) != 0 {
		t.Fatalf("after StopPodSandbox: closed=%d cleaned=%v, want 1 / []", netns.hostTunClosed, netns.hostTunCleaned)
	}
	// Re-start and test RemovePodSandbox cleanup.
	if err := drv.RunPodSandbox(ctx, pod); err != nil {
		t.Fatalf("RunPodSandbox restart: %v", err)
	}
	if err := drv.RemovePodSandbox(ctx, pod); err != nil {
		t.Fatalf("RemovePodSandbox: %v", err)
	}
	if netns.hostTunClosed != 2 || len(netns.hostTunCleaned) != 1 || netns.hostTunCleaned[0] != "/var/run/netns/ht1" {
		t.Fatalf("after RemovePodSandbox: closed=%d cleaned=%v", netns.hostTunClosed, netns.hostTunCleaned)
	}
}

func TestPrepareResourceClaimHardening(t *testing.T) {
	ctx := t.Context()
	tmp := shortTempDir(t)
	caPath := filepath.Join(tmp, "pep-ca.pem")
	writeTestCAPEM(t, caPath, "pep-ca")

	const signerName = "agents.net/pod-cert"
	validPodUID := types.UID("pod-uid-valid-cert")
	secretPodUID := types.UID("pod-uid-secret-vol")
	wrongSignerPodUID := types.UID("pod-uid-wrong-signer")
	hostNetPodUID := types.UID("pod-uid-hostnet")
	netAdminPodUID := types.UID("pod-uid-netadmin")

	fakeClient := fake.NewClientset(
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "sb-1", Namespace: "allowed-ns", UID: "pod-uid-ns-allow"},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name: "agent",
					SecurityContext: &corev1.SecurityContext{
						Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
					},
				}},
			},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "valid-cert-pod", Namespace: "agents", UID: validPodUID},
			Spec: corev1.PodSpec{
				ServiceAccountName: "attested-sa",
				Volumes: []corev1.Volume{{
					Name: apis.PodCertVolumeName,
					VolumeSource: corev1.VolumeSource{
						Projected: &corev1.ProjectedVolumeSource{
							Sources: []corev1.VolumeProjection{{
								PodCertificate: &corev1.PodCertificateProjection{
									SignerName:           signerName,
									KeyType:              "ECDSAP256",
									CredentialBundlePath: apis.PodCertBundleFile,
								},
							}},
						},
					},
				}},
			},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "secret-vol-pod", Namespace: "agents", UID: secretPodUID},
			Spec: corev1.PodSpec{
				Volumes: []corev1.Volume{{
					Name: apis.PodCertVolumeName,
					VolumeSource: corev1.VolumeSource{
						Projected: &corev1.ProjectedVolumeSource{
							Sources: []corev1.VolumeProjection{{
								Secret: &corev1.SecretProjection{
									LocalObjectReference: corev1.LocalObjectReference{Name: "forged-cert"},
								},
							}},
						},
					},
				}},
			},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "wrong-signer-pod", Namespace: "agents", UID: wrongSignerPodUID},
			Spec: corev1.PodSpec{
				Volumes: []corev1.Volume{{
					Name: apis.PodCertVolumeName,
					VolumeSource: corev1.VolumeSource{
						Projected: &corev1.ProjectedVolumeSource{
							Sources: []corev1.VolumeProjection{{
								PodCertificate: &corev1.PodCertificateProjection{
									SignerName:           "other.example/signer",
									KeyType:              "ECDSAP256",
									CredentialBundlePath: apis.PodCertBundleFile,
								},
							}},
						},
					},
				}},
			},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "hostnet-pod", Namespace: "agents", UID: hostNetPodUID},
			Spec: corev1.PodSpec{
				HostNetwork: true,
			},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "netadmin-pod", Namespace: "agents", UID: netAdminPodUID},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name: "evil",
					SecurityContext: &corev1.SecurityContext{
						Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"NET_ADMIN"}},
					},
				}},
			},
		},
	)

	st, _ := store.New(nil)
	tm, err := tunnel.NewManager(filepath.Join(tmp, "s"), auth.NewResolver(auth.ResolverConfig{KubeletRootDir: tmp}), tunnel.WithAuditWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tm.Close()

	netns := &fakeNetNS{}
	recorder := record.NewFakeRecorder(32)
	drv, err := New(Config{
		NodeName:      "worker-1",
		KubeClient:    fakeClient,
		Store:         st,
		Tunnel:        tm,
		NetNS:         netns,
		EventRecorder: recorder,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if drv.nriPluginIdx != "99" {
		t.Fatalf("default nriPluginIdx = %q, want 99", drv.nriPluginIdx)
	}
	drv.nriConnected.Store(true)

	// 1. AllowedNamespaces denies namespaces outside the allowlist and permits listed ones.
	deniedNSClaim := makeTestClaim("pod-uid-ns-deny", "claim-uid-ns-deny", params.NetworkParameters{
		ConfinementMode:   apis.ConfinementModePodNetworkIsolated,
		AllowedNamespaces: []string{"allowed-ns"},
	})
	deniedNSClaim.Namespace = "rogue-ns"
	deniedNSClaim.Spec.Devices.Requests = []resourceapi.DeviceRequest{{
		Name:    apis.PodClaimName,
		Exactly: &resourceapi.ExactDeviceRequest{DeviceClassName: "team-a-class"},
	}}
	res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{deniedNSClaim})
	if err != nil || res[deniedNSClaim.UID].Err == nil || !strings.Contains(res[deniedNSClaim.UID].Err.Error(), `not allowed by DeviceClass "team-a-class"`) {
		t.Fatalf("AllowedNamespaces deny = (%+v, %v), want not allowed by DeviceClass error", res, err)
	}
	select {
	case ev := <-recorder.Events:
		if !strings.Contains(ev, "not allowed by DeviceClass") {
			t.Fatalf("Warning Event = %q, want preserved 'not allowed by DeviceClass'", ev)
		}
	default:
		t.Fatal("expected Warning Event for denied namespace")
	}

	idleSecs := int32(45)
	allowedNSClaim := makeTestClaim("pod-uid-ns-allow", "claim-uid-ns-allow", params.NetworkParameters{
		ConfinementMode:    apis.ConfinementModePodNetworkIsolated,
		AllowedNamespaces:  []string{"allowed-ns"},
		AllowLiteralIPs:    true,
		IdleTimeoutSeconds: &idleSecs,
	})
	allowedNSClaim.Namespace = "allowed-ns"
	res, err = drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{allowedNSClaim})
	if err != nil || res[allowedNSClaim.UID].Err != nil {
		t.Fatalf("AllowedNamespaces allow = (%+v, %v), want success", res, err)
	}
	// Verify AllowLiteralIPs and IdleTimeoutSeconds propagate to HostTunRequest.
	if err := drv.RunPodSandbox(ctx, &nriapi.PodSandbox{
		Id:        "sb-ns-allow",
		Uid:       "pod-uid-ns-allow",
		Name:      "sb-1",
		Namespace: "allowed-ns",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/allow"}}},
	}); err != nil {
		t.Fatalf("RunPodSandbox allowed-ns: %v", err)
	}
	if len(netns.hostTunReqs) != 1 || !netns.hostTunReqs[0].AllowLiteralIPs || netns.hostTunReqs[0].IdleTimeoutSeconds != 45 {
		t.Fatalf("HostTunRequest = %+v, want AllowLiteralIPs=true IdleTimeoutSeconds=45", netns.hostTunReqs)
	}

	// 2. hostNetwork: true Pod is rejected on API fallback even without informer cache.
	hostNetClaim := makeTestClaim(hostNetPodUID, "claim-uid-hostnet", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	hostNetClaim.Status.ReservedFor[0].Name = "hostnet-pod"
	res, err = drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{hostNetClaim})
	if err != nil || res[hostNetClaim.UID].Err == nil || !strings.Contains(res[hostNetClaim.UID].Err.Error(), "hostNetwork") {
		t.Fatalf("hostNetwork pod prepare = (%+v, %v), want hostNetwork error", res, err)
	}

	// 3. Container requesting NET_ADMIN is rejected in prepareResourceClaim.
	netAdminClaim := makeTestClaim(netAdminPodUID, "claim-uid-netadmin", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	netAdminClaim.Status.ReservedFor[0].Name = "netadmin-pod"
	res, err = drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{netAdminClaim})
	if err != nil || res[netAdminClaim.UID].Err == nil || !strings.Contains(res[netAdminClaim.UID].Err.Error(), "forbidden capability") {
		t.Fatalf("NET_ADMIN pod prepare = (%+v, %v), want forbidden capability error", res, err)
	}

	// 4. Multi-claim per Pod is rejected without disrupting the original claim.
	secondClaimSamePod := makeTestClaim("pod-uid-ns-allow", "claim-uid-second-conflict", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	res, err = drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{secondClaimSamePod})
	if err != nil || res[secondClaimSamePod.UID].Err == nil || !strings.Contains(res[secondClaimSamePod.UID].Err.Error(), "multiple") {
		t.Fatalf("multi-claim prepare = (%+v, %v), want multi-claim rejection", res, err)
	}
	if cfg, ok := st.Get("pod-uid-ns-allow"); !ok || cfg.ClaimUID != "claim-uid-ns-allow" {
		t.Fatalf("original claim was corrupted after rejected second claim: %+v (ok=%v)", cfg, ok)
	}

	// 5. AdminAccess=true is rejected.
	adminClaim := makeTestClaim("pod-uid-admin", "claim-uid-admin", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	adminClaim.Status.Allocation.Devices.Results[0].AdminAccess = new(true)
	res, err = drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{adminClaim})
	if err != nil || res[adminClaim.UID].Err == nil || !strings.Contains(res[adminClaim.UID].Err.Error(), "adminAccess") {
		t.Fatalf("adminAccess claim = (%+v, %v), want adminAccess rejection", res, err)
	}

	// 6. >1 matching driver Results entry in a single claim is rejected.
	multiResClaim := makeTestClaim("pod-uid-multires", "claim-uid-multires", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	multiResClaim.Status.Allocation.Devices.Results = append(multiResClaim.Status.Allocation.Devices.Results,
		resourceapi.DeviceRequestAllocationResult{
			Request: "second-req",
			Driver:  apis.DriverName,
			Pool:    "worker-1",
			Device:  DefaultDeviceName,
		})
	res, err = drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{multiResClaim})
	if err != nil || res[multiResClaim.UID].Err == nil || !strings.Contains(res[multiResClaim.UID].Err.Error(), "multiple") {
		t.Fatalf("multi-result claim = (%+v, %v), want multiple allocations rejection", res, err)
	}

	// 7. PodCertificate volume validation on primary PEP and DNS.EnforcementPoint.
	podCertPEP := &apis.PolicyEnforcementPointConfig{
		URL: "https://pep.example.com:8443",
		TLS: &apis.PEPTLS{
			ServerName:        "pep.example.com",
			CACertificateRefs: []apis.CASource{{Type: apis.CASourceTypeHostPath, HostPath: caPath}},
		},
		Auth: &apis.PEPAuth{
			Type:           apis.PEPAuthTypePodCertificate,
			PodCertificate: &apis.PodCertificateAuth{SignerName: signerName},
		},
	}

	validCertClaim := makeTestClaim(validPodUID, "claim-uid-valid-cert", params.NetworkParameters{
		ConfinementMode:        apis.ConfinementModePodNetworkIsolated,
		PolicyEnforcementPoint: podCertPEP,
	})
	validCertClaim.Status.ReservedFor[0].Name = "valid-cert-pod"
	res, err = drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{validCertClaim})
	if err != nil || res[validCertClaim.UID].Err != nil {
		t.Fatalf("valid PodCertificate prepare = (%+v, %v), want success", res, err)
	}
	if cfg, ok := st.Get(validPodUID); !ok || cfg.ServiceAccount != "attested-sa" {
		t.Fatalf("expected ServiceAccount from API fallback = attested-sa, got %+v (ok=%v)", cfg, ok)
	}

	secretVolClaim := makeTestClaim(secretPodUID, "claim-uid-secret-vol", params.NetworkParameters{
		ConfinementMode:        apis.ConfinementModePodNetworkIsolated,
		PolicyEnforcementPoint: podCertPEP,
	})
	secretVolClaim.Status.ReservedFor[0].Name = "secret-vol-pod"
	res, err = drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{secretVolClaim})
	if err != nil || res[secretVolClaim.UID].Err == nil || !strings.Contains(res[secretVolClaim.UID].Err.Error(), "PodCertificate") {
		t.Fatalf("Secret-backed projected volume = (%+v, %v), want PodCertificate rejection", res, err)
	}

	wrongSignerClaim := makeTestClaim(wrongSignerPodUID, "claim-uid-wrong-signer", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
		DNS: &apis.DNSConfig{
			Mode:             apis.DNSModeDoH,
			EnforcementPoint: podCertPEP,
		},
	})
	wrongSignerClaim.Status.ReservedFor[0].Name = "wrong-signer-pod"
	res, err = drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{wrongSignerClaim})
	if err != nil || res[wrongSignerClaim.UID].Err == nil || !strings.Contains(res[wrongSignerClaim.UID].Err.Error(), "signerName") {
		t.Fatalf("wrong signerName on DNS.EnforcementPoint = (%+v, %v), want signerName rejection", res, err)
	}

	missingPodClaim := makeTestClaim("pod-uid-missing-cert", "claim-uid-missing-cert", params.NetworkParameters{
		ConfinementMode:        apis.ConfinementModePodNetworkIsolated,
		PolicyEnforcementPoint: podCertPEP,
	})
	missingPodClaim.Status.ReservedFor[0].Name = "does-not-exist"
	res, err = drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{missingPodClaim})
	if err != nil || res[missingPodClaim.UID].Err == nil {
		t.Fatalf("missing Pod for PodCertificate = (%+v, %v), want fail-closed error", res, err)
	}
}

func TestSynchronizeConfinementAndCreateContainerHardening(t *testing.T) {
	ctx := t.Context()
	tmp := shortTempDir(t)
	sysCAPath := filepath.Join(tmp, "sys-ca.pem")
	customCAPath := filepath.Join(tmp, "custom-ca.pem")
	writeTestCAPEM(t, sysCAPath, "sys-root")
	writeTestCAPEM(t, customCAPath, "corp-ca")

	const podUID = types.UID("pod-uid-confine-1")
	const claimUID = types.UID("claim-uid-confine-1")
	k8sPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "sb-confine", Namespace: "agents", UID: podUID},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: "agent",
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
		},
	}
	fakeClient := fake.NewClientset(k8sPod)

	st, _ := store.New(nil)
	tm, err := tunnel.NewManager(filepath.Join(tmp, "s"), nil, tunnel.WithAuditWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tm.Close()

	netns := &fakeNetNS{}
	drv, err := New(Config{
		NodeName:       "worker-1",
		KubeClient:     fakeClient,
		Store:          st,
		Tunnel:         tm,
		CAMaterializer: catrust.NewMaterializer(nil, sysCAPath),
		NetNS:          netns,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.nriConnected.Store(true)

	claim := makeTestClaim(podUID, claimUID, params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
		CATrust: &apis.CATrustConfig{
			Mode:       apis.CATrustModeInjectEnv,
			BundleMode: apis.CABundleModeAppendSystemRoots,
			Sources:    []apis.CASource{{Type: apis.CASourceTypeHostPath, HostPath: customCAPath}},
		},
	})
	claim.Status.ReservedFor[0].Name = "sb-confine"
	if res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim}); err != nil || res[claimUID].Err != nil {
		t.Fatalf("PrepareResourceClaims: err=%v res=%+v", err, res)
	}

	nriPod := &nriapi.PodSandbox{
		Id:        "sb-confine-1",
		Uid:       string(podUID),
		Name:      "sb-confine",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/confine"}}},
	}

	// 1. CreateContainer MUST reject an unconfined sandbox (RunPodSandbox has not succeeded).
	if _, _, err := drv.CreateContainer(ctx, nriPod, &nriapi.Container{Name: "agent"}); err == nil || !strings.Contains(err.Error(), "unconfined") {
		t.Fatalf("CreateContainer on unconfined sandbox = %v, want unconfined error", err)
	}

	// 2. Synchronize MUST enforce confinement BEFORE startHostTun; on confinement failure,
	// startHostTun is NOT called, ConfinedSandboxID stays empty, and CreateContainer still fails.
	netns.verifyErr = errors.New("unexpected eth0")
	if _, err := drv.Synchronize(ctx, []*nriapi.PodSandbox{nriPod}, nil); err != nil {
		t.Fatalf("Synchronize(confinement fail): %v", err)
	}
	if len(netns.hostTunPaths) != 0 {
		t.Fatalf("startHostTun called despite confinement failure: %v", netns.hostTunPaths)
	}
	if cfg, _ := st.Get(podUID); cfg.ConfinedSandboxID != "" {
		t.Fatalf("ConfinedSandboxID = %q after failed confinement, want empty", cfg.ConfinedSandboxID)
	}
	if _, _, err := drv.CreateContainer(ctx, nriPod, &nriapi.Container{Name: "agent"}); err == nil {
		t.Fatal("CreateContainer succeeded after Synchronize confinement failure")
	}

	// 3. Synchronize with confinement passing but startHostTun failing MUST NOT mark confined.
	netns.verifyErr = nil
	netns.hostTunErr = errors.New("worker unavailable")
	if _, err := drv.Synchronize(ctx, []*nriapi.PodSandbox{nriPod}, nil); err != nil {
		t.Fatalf("Synchronize(hostTun fail): %v", err)
	}
	if cfg, _ := st.Get(podUID); cfg.ConfinedSandboxID != "" {
		t.Fatalf("ConfinedSandboxID = %q after failed startHostTun, want empty", cfg.ConfinedSandboxID)
	}

	// 4. Synchronize with BOTH confinement and startHostTun succeeding marks ConfinedSandboxID
	// and allows CreateContainer with hardened mount options and RemoveMount for CA paths.
	netns.hostTunErr = nil
	if _, err := drv.Synchronize(ctx, []*nriapi.PodSandbox{nriPod}, nil); err != nil {
		t.Fatalf("Synchronize(success): %v", err)
	}
	if cfg, _ := st.Get(podUID); cfg.ConfinedSandboxID != nriPod.Id {
		t.Fatalf("ConfinedSandboxID = %q, want %q", cfg.ConfinedSandboxID, nriPod.Id)
	}
	adj, _, err := drv.CreateContainer(ctx, nriPod, &nriapi.Container{Name: "agent"})
	if err != nil || adj == nil {
		t.Fatalf("CreateContainer on confined sandbox: adj=%+v err=%v", adj, err)
	}
	wantMounts := map[string]struct{ removed, added, hardened bool }{
		containerResolvConfPath:       {},
		catrust.ContainerCABundlePath: {},
		catrust.ContainerExtraCAPath:  {},
	}
	for _, m := range adj.Mounts {
		for dest, st := range wantMounts {
			if m.Source == "" && strings.HasSuffix(m.Destination, dest) {
				st.removed = true
			}
			if m.Destination == dest && m.Source != "" {
				st.added = true
				st.hardened = slices.Contains(m.Options, "rbind") &&
					slices.Contains(m.Options, "ro") &&
					slices.Contains(m.Options, "nosuid") &&
					slices.Contains(m.Options, "nodev") &&
					slices.Contains(m.Options, "noexec")
			}
			wantMounts[dest] = st
		}
	}
	for dest, st := range wantMounts {
		if !st.removed || !st.added || !st.hardened {
			t.Fatalf("mount %s status = %+v (all mounts: %+v), want removed+added+hardened", dest, st, adj.Mounts)
		}
	}

	// 5. CreateContainer rejects an ephemeral container requesting CAP_NET_RAW or CAP_NET_ADMIN or Privileged.
	updatedPod := k8sPod.DeepCopy()
	updatedPod.Spec.EphemeralContainers = []corev1.EphemeralContainer{
		{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Name: "dbg-netraw",
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"CAP_NET_RAW"}},
				},
			},
		},
		{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Name: "dbg-netadmin",
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"CAP_NET_ADMIN"}},
				},
			},
		},
		{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Name: "dbg-priv",
				SecurityContext: &corev1.SecurityContext{
					Privileged: new(true),
				},
			},
		},
	}
	if _, err := fakeClient.CoreV1().Pods("agents").Update(ctx, updatedPod, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update Pod with ephemeral containers: %v", err)
	}
	for _, ctrName := range []string{"dbg-netraw", "dbg-netadmin", "dbg-priv"} {
		if _, _, err := drv.CreateContainer(ctx, nriPod, &nriapi.Container{Name: ctrName}); err == nil {
			t.Fatalf("CreateContainer unexpectedly allowed privileged/net-cap container %q", ctrName)
		}
	}

	// 6. Synchronize reaping an orphaned Pod calls CleanupHostTun (deleteDevice=true).
	cleanedBefore := len(netns.hostTunCleaned)
	if _, err := drv.Synchronize(ctx, nil, nil); err != nil {
		t.Fatalf("Synchronize reap: %v", err)
	}
	if len(netns.hostTunCleaned) != cleanedBefore+1 {
		t.Fatalf("Synchronize orphan reap did not call CleanupHostTun(deleteDevice=true): cleaned=%v", netns.hostTunCleaned)
	}
}

func TestSyncPodServiceAccountTransitionRevokesAndFlushesDNS(t *testing.T) {
	ctx := t.Context()
	st, _ := store.New(nil)
	tm, err := tunnel.NewManager(shortTempDir(t), nil, tunnel.WithAuditWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tm.Close()

	netns := &fakeNetNS{}
	drv, err := New(Config{NodeName: "worker-1", Store: st, Tunnel: tm, NetNS: netns})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.nriConnected.Store(true)

	const podUID = types.UID("pod-uid-sa-sync")
	claim := makeTestClaim(podUID, "claim-uid-sa-sync", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	if res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim}); err != nil || res[claim.UID].Err != nil {
		t.Fatalf("PrepareResourceClaims: err=%v res=%+v", err, res)
	}
	if err := drv.RunPodSandbox(ctx, &nriapi.PodSandbox{
		Id:        "sb-sa-sync",
		Uid:       string(podUID),
		Name:      "sb-1",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/sa"}}},
	}); err != nil {
		t.Fatalf("RunPodSandbox: %v", err)
	}

	// Hold an active connection inside the tunnel listener so we can verify revokeActive closes it.
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	if err := tm.ServeConn(podUID, c1); err != nil {
		t.Fatalf("ServeConn: %v", err)
	}

	// Transition ServiceAccount "" -> "agent-sa": must close active tunnel and call FlushDNS.
	drv.SyncPod(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "sb-1", Namespace: "agents", UID: podUID},
		Spec:       corev1.PodSpec{ServiceAccountName: "agent-sa"},
	})
	if len(netns.flushedDNSPods) != 1 || netns.flushedDNSPods[0] != podUID {
		t.Fatalf("flushedDNSPods = %v, want [%s]", netns.flushedDNSPods, podUID)
	}
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := c2.Read(buf); err == nil {
		t.Fatal("expected active tunnel connection to close on ServiceAccount transition")
	}

	// Non-SA metadata change must NOT flush DNS.
	drv.SyncPod(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "sb-1-renamed", Namespace: "agents", UID: podUID},
		Spec:       corev1.PodSpec{ServiceAccountName: "agent-sa"},
	})
	if len(netns.flushedDNSPods) != 1 {
		t.Fatalf("unexpected FlushDNS on non-SA update: %v", netns.flushedDNSPods)
	}
}

func TestReportResourceClaimDeviceStatusSkipsStaleClaimUID(t *testing.T) {
	ctx := t.Context()
	st, _ := store.New(nil)
	tm, _ := tunnel.NewManager(shortTempDir(t), nil, tunnel.WithAuditWriter(io.Discard))
	defer tm.Close()

	// Seed a recreated ResourceClaim with the same Namespace/Name but a NEW UID.
	recreatedClaim := makeTestClaim("pod-uid-new", "claim-uid-new", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	fakeClient := fake.NewClientset(recreatedClaim)
	drv, err := New(Config{
		NodeName:   "worker-1",
		KubeClient: fakeClient,
		Store:      st,
		Tunnel:     tm,
		NetNS:      &fakeNetNS{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	drv.reportResourceClaimDeviceStatusAsync(store.PodConfig{
		PodUID:         "pod-uid-old",
		ClaimUID:       "claim-uid-old",
		ClaimNamespace: recreatedClaim.Namespace,
		ClaimName:      recreatedClaim.Name,
		PoolName:       "worker-1",
		DeviceName:     DefaultDeviceName,
		SandboxID:      "sb-old",
	}, true)
	drv.statusWG.Wait()

	got, err := fakeClient.ResourceV1().ResourceClaims(recreatedClaim.Namespace).Get(ctx, recreatedClaim.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get recreated claim: %v", err)
	}
	if len(got.Status.Devices) != 0 {
		t.Fatalf("stale ClaimUID unexpectedly patched recreated claim status: %+v", got.Status.Devices)
	}
}

func TestPrepareEventSanitizesHostPathsAndPreservesPolicyMessages(t *testing.T) {
	ctx := t.Context()
	st, _ := store.New(nil)
	tm, err := tunnel.NewManager(shortTempDir(t), nil, tunnel.WithAuditWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tm.Close()

	recorder := record.NewFakeRecorder(10)
	drv, err := New(Config{
		NodeName:      "worker-1",
		Store:         st,
		Tunnel:        tm,
		NetNS:         &fakeNetNS{},
		EventRecorder: recorder,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.nriConnected.Store(true)

	// 1. HostPath failure must NOT leak host filesystem path in namespace Warning Event.
	badCAClaim := makeTestClaim("pod-uid-bad-ca", "claim-uid-bad-ca", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
		CATrust: &apis.CATrustConfig{
			Mode:       apis.CATrustModeInjectEnv,
			BundleMode: apis.CABundleModeReplace,
			Sources:    []apis.CASource{{Type: apis.CASourceTypeHostPath, HostPath: "/etc/secret-host-dir/nonexistent-ca.pem"}},
		},
	})
	res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{badCAClaim})
	if err != nil || res[badCAClaim.UID].Err == nil {
		t.Fatalf("expected HostPath CA error, got (%+v, %v)", res, err)
	}
	ev1 := <-recorder.Events
	if strings.Contains(ev1, "/etc/secret-host-dir") {
		t.Fatalf("Warning Event leaked host path: %q", ev1)
	}
	if !strings.Contains(ev1, "<redacted-path>") {
		t.Fatalf("Warning Event missing <redacted-path>: %q", ev1)
	}

	// 2. Policy rejection message ("restricted to DeviceClass configuration") stays intact.
	claimOverrideRaw, _ := json.Marshal(params.NetworkParameters{
		ConfinementMode: apis.ConfinementModeNetworkPolicyDenyAll,
	})
	policyClaim := makeTestClaim("pod-uid-policy", "claim-uid-policy", params.NetworkParameters{})
	policyClaim.Status.Allocation.Devices.Config = append(policyClaim.Status.Allocation.Devices.Config, resourceapi.DeviceAllocationConfiguration{
		Source: resourceapi.AllocationConfigSourceClaim,
		DeviceConfiguration: resourceapi.DeviceConfiguration{
			Opaque: &resourceapi.OpaqueDeviceConfiguration{
				Driver:     apis.DriverName,
				Parameters: runtime.RawExtension{Raw: claimOverrideRaw},
			},
		},
	})
	res, err = drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{policyClaim})
	if err != nil || res[policyClaim.UID].Err == nil {
		t.Fatalf("expected FromClaim confinementMode error, got (%+v, %v)", res, err)
	}
	ev2 := <-recorder.Events
	if !strings.Contains(ev2, "restricted to DeviceClass configuration") {
		t.Fatalf("Warning Event lost policy message: %q", ev2)
	}
	if !strings.Contains(ev2, "agents/claim-1") {
		t.Fatalf("Warning Event over-redacted claim namespace/name: %q", ev2)
	}
}

func TestSharedResourceClaimAndUnpreparedPodRejectedFailClosed(t *testing.T) {
	ctx := t.Context()
	const (
		pod1UID  = types.UID("pod-uid-first")
		pod2UID  = types.UID("pod-uid-second")
		pod3UID  = types.UID("pod-uid-unprepared")
		pod4UID  = types.UID("pod-uid-other-driver")
		pod5UID  = types.UID("pod-uid-regular")
		claimUID = types.UID("claim-uid-shared")
	)

	sharedClaimName := "shared-net"
	unpreparedClaimName := "unprepared-net"
	gpuClaimName := "shared-gpu"

	dropAllSC := &corev1.SecurityContext{
		Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
	}

	pod1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "first", Namespace: "agents", UID: pod1UID},
		Spec: corev1.PodSpec{
			ResourceClaims: []corev1.PodResourceClaim{{Name: "net", ResourceClaimName: &sharedClaimName}},
			Containers:     []corev1.Container{{Name: "agent", SecurityContext: dropAllSC}},
		},
	}
	pod2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "second", Namespace: "agents", UID: pod2UID},
		Spec: corev1.PodSpec{
			ResourceClaims: []corev1.PodResourceClaim{{Name: "net", ResourceClaimName: &sharedClaimName}},
			Containers:     []corev1.Container{{Name: "agent", SecurityContext: dropAllSC}},
		},
	}
	pod3 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "unprepared", Namespace: "agents", UID: pod3UID},
		Spec: corev1.PodSpec{
			ResourceClaims: []corev1.PodResourceClaim{{Name: "net", ResourceClaimName: &unpreparedClaimName}},
			Containers:     []corev1.Container{{Name: "agent", SecurityContext: dropAllSC}},
		},
	}
	pod4 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "gpu-pod", Namespace: "agents", UID: pod4UID},
		Spec: corev1.PodSpec{
			ResourceClaims: []corev1.PodResourceClaim{{Name: "gpu", ResourceClaimName: &gpuClaimName}},
			Containers:     []corev1.Container{{Name: "worker"}},
		},
	}
	pod5 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "regular-pod", Namespace: "agents", UID: pod5UID},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app"}},
		},
	}

	sharedClaim := makeTestClaim(pod1UID, claimUID, params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	sharedClaim.Name = sharedClaimName
	sharedClaim.Status.ReservedFor[0].Name = "first"

	unpreparedClaim := makeTestClaim(pod3UID, "claim-uid-unprepared", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	unpreparedClaim.Name = unpreparedClaimName
	unpreparedClaim.Status.ReservedFor = append(unpreparedClaim.Status.ReservedFor, resourceapi.ResourceClaimConsumerReference{
		Resource: "pods",
		Name:     "extra-pod",
		UID:      "pod-uid-extra",
	})

	gpuClaim := &resourceapi.ResourceClaim{
		ObjectMeta: metav1.ObjectMeta{Name: gpuClaimName, Namespace: "agents", UID: "claim-uid-gpu"},
		Status: resourceapi.ResourceClaimStatus{
			Allocation: &resourceapi.AllocationResult{
				Devices: resourceapi.DeviceAllocationResult{
					Results: []resourceapi.DeviceRequestAllocationResult{{
						Request: "gpu",
						Driver:  "gpu.example.com",
						Pool:    "worker-1",
						Device:  "gpu-0",
					}},
				},
			},
		},
	}

	fakeClient := fake.NewClientset(pod1, pod2, pod3, pod4, pod5, sharedClaim, unpreparedClaim, gpuClaim)
	st, _ := store.New(nil)
	tm, err := tunnel.NewManager(shortTempDir(t), nil, tunnel.WithAuditWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tm.Close()

	recorder := record.NewFakeRecorder(16)
	drv, err := New(Config{
		NodeName:      "worker-1",
		KubeClient:    fakeClient,
		Store:         st,
		Tunnel:        tm,
		NetNS:         &fakeNetNS{},
		EventRecorder: recorder,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.nriConnected.Store(true)

	// 1. Prepare and start first Pod using shared-net.
	if res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{sharedClaim}); err != nil || res[claimUID].Err != nil {
		t.Fatalf("PrepareResourceClaims(first): err=%v res=%+v", err, res)
	}
	if err := drv.RunPodSandbox(ctx, &nriapi.PodSandbox{
		Id:        "sb-first",
		Uid:       string(pod1UID),
		Name:      "first",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/first"}}},
	}); err != nil {
		t.Fatalf("RunPodSandbox(first): %v", err)
	}

	// 2. Second Pod shares shared-net without kubelet calling PrepareResourceClaims again.
	// Both RunPodSandbox and CreateContainer MUST fail closed and emit a Warning event.
	nriSecond := &nriapi.PodSandbox{
		Id:        "sb-second",
		Uid:       string(pod2UID),
		Name:      "second",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/second"}}},
	}
	if err := drv.RunPodSandbox(ctx, nriSecond); err == nil || !strings.Contains(err.Error(), "already bound") {
		t.Fatalf("RunPodSandbox(second sharing claim) = %v, want already bound error", err)
	}
	select {
	case ev := <-recorder.Events:
		if !strings.Contains(ev, "already bound") {
			t.Fatalf("Warning Event for second pod = %q, want 'already bound'", ev)
		}
	default:
		t.Fatal("expected Warning Event when rejecting second pod sharing ResourceClaim")
	}
	if _, _, err := drv.CreateContainer(ctx, nriSecond, &nriapi.Container{Name: "agent"}); err == nil || !strings.Contains(err.Error(), "already bound") {
		t.Fatalf("CreateContainer(second sharing claim) = %v, want already bound error", err)
	}

	// 3. Pod referencing an unprepared dra.agents.net claim (not in store) MUST fail closed.
	nriUnprepared := &nriapi.PodSandbox{
		Id:        "sb-unprepared",
		Uid:       string(pod3UID),
		Name:      "unprepared",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/unprepared"}}},
	}
	if err := drv.RunPodSandbox(ctx, nriUnprepared); err == nil || !strings.Contains(err.Error(), "not prepared") {
		t.Fatalf("RunPodSandbox(unprepared agents.net claim) = %v, want not prepared error", err)
	}

	// 4. Pod referencing a non-agents.net DRA claim (GPU) MUST remain a no-op.
	nriGPU := &nriapi.PodSandbox{
		Id:        "sb-gpu",
		Uid:       string(pod4UID),
		Name:      "gpu-pod",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/gpu"}}},
	}
	if err := drv.RunPodSandbox(ctx, nriGPU); err != nil {
		t.Fatalf("RunPodSandbox(non-agents.net DRA claim): %v", err)
	}
	if _, _, err := drv.CreateContainer(ctx, nriGPU, &nriapi.Container{Name: "worker"}); err != nil {
		t.Fatalf("CreateContainer(non-agents.net DRA claim): %v", err)
	}

	// 5. Regular Pod without ResourceClaims and static mirror Pods MUST remain no-ops.
	nriRegular := &nriapi.PodSandbox{
		Id:        "sb-regular",
		Uid:       string(pod5UID),
		Name:      "regular-pod",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/regular"}}},
	}
	if err := drv.RunPodSandbox(ctx, nriRegular); err != nil {
		t.Fatalf("RunPodSandbox(regular pod): %v", err)
	}
	nriStatic := &nriapi.PodSandbox{
		Id:          "sb-static",
		Uid:         "pod-uid-static",
		Name:        "kube-apiserver-control-plane",
		Namespace:   "kube-system",
		Annotations: map[string]string{staticPodConfigSourceAnnotation: "file"},
	}
	if err := drv.RunPodSandbox(ctx, nriStatic); err != nil {
		t.Fatalf("RunPodSandbox(static pod): %v", err)
	}
}

func TestValidateContainerSecurityContextRequiresDroppingNetRaw(t *testing.T) {
	tests := []struct {
		name    string
		sc      *corev1.SecurityContext
		wantErr string
	}{
		{
			name:    "nil securityContext rejected (retains default CAP_NET_RAW)",
			sc:      nil,
			wantErr: "must drop CAP_NET_RAW",
		},
		{
			name:    "empty securityContext rejected",
			sc:      &corev1.SecurityContext{},
			wantErr: "must drop CAP_NET_RAW",
		},
		{
			name: "dropping unrelated cap without NET_RAW rejected",
			sc: &corev1.SecurityContext{
				Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"MKNOD"}},
			},
			wantErr: "must drop CAP_NET_RAW",
		},
		{
			name: "dropping ALL but re-adding NET_RAW rejected",
			sc: &corev1.SecurityContext{
				Capabilities: &corev1.Capabilities{
					Drop: []corev1.Capability{"ALL"},
					Add:  []corev1.Capability{"NET_RAW"},
				},
			},
			wantErr: "forbidden capability",
		},
		{
			name: "privileged rejected even when dropping ALL",
			sc: &corev1.SecurityContext{
				Privileged:   new(true),
				Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
			wantErr: "privileged mode",
		},
		{
			name: "dropping ALL allowed",
			sc: &corev1.SecurityContext{
				Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
		},
		{
			name: "dropping NET_RAW allowed",
			sc: &corev1.SecurityContext{
				Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"NET_RAW"}},
			},
		},
		{
			name:    "dropping lowercase cap_net_raw rejected",
			sc:      &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"cap_net_raw"}}},
			wantErr: "must drop CAP_NET_RAW",
		},
		{
			name:    "dropping prefixed CAP_NET_RAW rejected (containerd ignores CAP_ prefix in Drop)",
			sc:      &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"CAP_NET_RAW"}}},
			wantErr: "must drop CAP_NET_RAW",
		},
		{
			name:    "dropping lowercase all rejected",
			sc:      &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"all"}}},
			wantErr: "must drop CAP_NET_RAW",
		},
		{
			name:    "dropping whitespace-padded NET_RAW rejected",
			sc:      &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{" NET_RAW "}}},
			wantErr: "must drop CAP_NET_RAW",
		},
		{
			name: "adding SYS_ADMIN rejected",
			sc: &corev1.SecurityContext{
				Capabilities: &corev1.Capabilities{
					Drop: []corev1.Capability{"ALL"},
					Add:  []corev1.Capability{"SYS_ADMIN"},
				},
			},
			wantErr: "forbidden capability",
		},
		{
			name: "adding SYS_PTRACE rejected",
			sc: &corev1.SecurityContext{
				Capabilities: &corev1.Capabilities{
					Drop: []corev1.Capability{"ALL"},
					Add:  []corev1.Capability{"SYS_PTRACE"},
				},
			},
			wantErr: "forbidden capability",
		},
		{
			name: "adding BPF rejected",
			sc: &corev1.SecurityContext{
				Capabilities: &corev1.Capabilities{
					Drop: []corev1.Capability{"ALL"},
					Add:  []corev1.Capability{"BPF"},
				},
			},
			wantErr: "forbidden capability",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateContainerSecurityContext("agent", tc.sc)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestPrepareResourceClaimRejectsMissingPodHostNamespacesAndHostPorts(t *testing.T) {
	ctx := t.Context()
	dropAllSC := &corev1.SecurityContext{
		Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
	}

	hostPIDPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "hostpid-pod", Namespace: "agents", UID: "pod-uid-hostpid"},
		Spec: corev1.PodSpec{
			HostPID:    true,
			Containers: []corev1.Container{{Name: "agent", SecurityContext: dropAllSC}},
		},
	}
	hostIPCPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "hostipc-pod", Namespace: "agents", UID: "pod-uid-hostipc"},
		Spec: corev1.PodSpec{
			HostIPC:    true,
			Containers: []corev1.Container{{Name: "agent", SecurityContext: dropAllSC}},
		},
	}
	hostPortPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "hostport-pod", Namespace: "agents", UID: "pod-uid-hostport"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:            "agent",
				SecurityContext: dropAllSC,
				Ports:           []corev1.ContainerPort{{ContainerPort: 8080, HostPort: 18080}},
			}},
		},
	}
	initHostPortPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "init-hostport-pod", Namespace: "agents", UID: "pod-uid-init-hostport"},
		Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{{
				Name:            "init",
				SecurityContext: dropAllSC,
				Ports:           []corev1.ContainerPort{{ContainerPort: 8081, HostPort: 18081}},
			}},
			Containers: []corev1.Container{{Name: "agent", SecurityContext: dropAllSC}},
		},
	}

	fakeClient := fake.NewClientset(hostPIDPod, hostIPCPod, hostPortPod, initHostPortPod)
	st, _ := store.New(nil)
	tm, err := tunnel.NewManager(shortTempDir(t), nil, tunnel.WithAuditWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tm.Close()

	drv, err := New(Config{
		NodeName:   "worker-1",
		KubeClient: fakeClient,
		Store:      st,
		Tunnel:     tm,
		NetNS:      &fakeNetNS{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.nriConnected.Store(true)

	cases := []struct {
		name    string
		podUID  types.UID
		podName string
		wantErr string
	}{
		{"missing pod", "pod-uid-missing", "no-such-pod", "refusing to prepare without Pod security validation"},
		{"hostPID", "pod-uid-hostpid", "hostpid-pod", "hostPID"},
		{"hostIPC", "pod-uid-hostipc", "hostipc-pod", "hostIPC"},
		{"container hostPort", "pod-uid-hostport", "hostport-pod", "hostPort"},
		{"initContainer hostPort", "pod-uid-init-hostport", "init-hostport-pod", "hostPort"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claim := makeTestClaim(tc.podUID, types.UID("claim-"+string(tc.podUID)), params.NetworkParameters{
				ConfinementMode: apis.ConfinementModePodNetworkIsolated,
			})
			claim.Status.ReservedFor[0].Name = tc.podName
			res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim})
			if err != nil {
				t.Fatalf("PrepareResourceClaims: %v", err)
			}
			gotErr := res[claim.UID].Err
			if gotErr == nil || !strings.Contains(gotErr.Error(), tc.wantErr) {
				t.Fatalf("prepare err = %v, want substring %q", gotErr, tc.wantErr)
			}
		})
	}
}

func TestCreateContainerFailsClosedOnUnknownOrEmptyContainer(t *testing.T) {
	ctx := t.Context()
	const podUID = types.UID("pod-uid-unknown-ctr")
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "sb-1", Namespace: "agents", UID: podUID},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: "agent",
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
		},
	}
	claim := makeTestClaim(podUID, "claim-uid-unknown-ctr", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	fakeClient := fake.NewClientset(pod, claim)
	st, _ := store.New(nil)
	tm, err := tunnel.NewManager(shortTempDir(t), nil, tunnel.WithAuditWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tm.Close()
	drv, err := New(Config{
		NodeName:   "worker-1",
		KubeClient: fakeClient,
		Store:      st,
		Tunnel:     tm,
		NetNS:      &fakeNetNS{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.nriConnected.Store(true)

	if res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim}); err != nil || res[claim.UID].Err != nil {
		t.Fatalf("PrepareResourceClaims: %v / %+v", err, res)
	}
	nriPod := &nriapi.PodSandbox{
		Id:        "sb-unknown-ctr",
		Uid:       string(podUID),
		Name:      "sb-1",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/u"}}},
	}
	if err := drv.RunPodSandbox(ctx, nriPod); err != nil {
		t.Fatalf("RunPodSandbox: %v", err)
	}

	if _, _, err := drv.CreateContainer(ctx, nriPod, &nriapi.Container{Name: ""}); err == nil || !strings.Contains(err.Error(), "unnamed container") {
		t.Fatalf("CreateContainer(empty name) = %v, want unnamed container error", err)
	}
	if _, _, err := drv.CreateContainer(ctx, nriPod, &nriapi.Container{Name: "unlisted-ephemeral"}); err == nil || !strings.Contains(err.Error(), "not found in attested Pod spec") {
		t.Fatalf("CreateContainer(unknown name) = %v, want not found in attested Pod spec error", err)
	}
}

func TestRejectUnpreparedAgentsNetPodRefreshErrorUnresolvedTemplateAndExtendedResource(t *testing.T) {
	ctx := t.Context()
	tmplName := "agents-net-tmpl"
	unresolvedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "tmpl-pod", Namespace: "agents", UID: "pod-uid-tmpl"},
		Spec: corev1.PodSpec{
			ResourceClaims: []corev1.PodResourceClaim{{
				Name:                      "net",
				ResourceClaimTemplateName: &tmplName,
			}},
		},
	}
	extClaimName := "ext-net-claim"
	extPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "ext-pod", Namespace: "agents", UID: "pod-uid-ext"},
		Status: corev1.PodStatus{
			ExtendedResourceClaimStatus: &corev1.PodExtendedResourceClaimStatus{
				ResourceClaimName: extClaimName,
			},
		},
	}
	extClaim := makeTestClaim("pod-uid-ext", "claim-uid-ext", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModePodNetworkIsolated,
	})
	extClaim.Name = extClaimName

	fakeClient := fake.NewClientset(unresolvedPod, extPod, extClaim)
	var failPodGet atomic.Bool
	fakeClient.PrependReactor("get", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if failPodGet.Load() {
			return true, nil, errors.New("apiserver unavailable")
		}
		return false, nil, nil
	})
	st, _ := store.New(nil)
	tm, err := tunnel.NewManager(shortTempDir(t), nil, tunnel.WithAuditWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tm.Close()
	drv, err := New(Config{
		NodeName:      "worker-1",
		KubeClient:    fakeClient,
		Store:         st,
		Tunnel:        tm,
		NetNS:         &fakeNetNS{},
		EventRecorder: record.NewFakeRecorder(16),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 1. Unresolved ResourceClaimTemplateName fails closed.
	err = drv.RunPodSandbox(ctx, &nriapi.PodSandbox{
		Id:        "sb-tmpl",
		Uid:       "pod-uid-tmpl",
		Name:      "tmpl-pod",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/tmpl"}}},
	})
	if err == nil || !strings.Contains(err.Error(), "unresolved ResourceClaimTemplate") {
		t.Fatalf("RunPodSandbox(unresolved template) = %v, want unresolved ResourceClaimTemplate error", err)
	}

	// 2. Unprepared ExtendedResourceClaimStatus referencing dra.agents.net fails closed.
	err = drv.RunPodSandbox(ctx, &nriapi.PodSandbox{
		Id:        "sb-ext",
		Uid:       "pod-uid-ext",
		Name:      "ext-pod",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/ext"}}},
	})
	if err == nil || !strings.Contains(err.Error(), "not prepared") {
		t.Fatalf("RunPodSandbox(unprepared extended resource claim) = %v, want not prepared error", err)
	}

	// 3. API error during Pod Get on template refresh fails closed instead of allowing start.
	failPodGet.Store(true)
	err = drv.RunPodSandbox(ctx, &nriapi.PodSandbox{
		Id:        "sb-tmpl-err",
		Uid:       "pod-uid-tmpl",
		Name:      "tmpl-pod",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/tmpl"}}},
	})
	if err == nil || !strings.Contains(err.Error(), "apiserver unavailable") {
		t.Fatalf("RunPodSandbox(API error) = %v, want fail-closed API error", err)
	}
}

func TestRunPodSandboxConfinementFailureLeavesSandboxUnrecorded(t *testing.T) {
	ctx := t.Context()
	const podUID = types.UID("pod-uid-fail-confine")
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "sb-1", Namespace: "agents", UID: podUID},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: "agent",
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
		},
	}
	claim := makeTestClaim(podUID, "claim-uid-fail-confine", params.NetworkParameters{
		ConfinementMode: apis.ConfinementModeNetworkPolicyDenyAll,
	})
	fakeClient := fake.NewClientset(pod, claim)
	st, _ := store.New(nil)
	tm, err := tunnel.NewManager(shortTempDir(t), nil, tunnel.WithAuditWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer tm.Close()

	netns := &fakeNetNS{blockErr: errors.New("tc clsact failed")}
	drv, err := New(Config{
		NodeName:   "worker-1",
		KubeClient: fakeClient,
		Store:      st,
		Tunnel:     tm,
		NetNS:      netns,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	drv.nriConnected.Store(true)

	if res, err := drv.PrepareResourceClaims(ctx, []*resourceapi.ResourceClaim{claim}); err != nil || res[claim.UID].Err != nil {
		t.Fatalf("PrepareResourceClaims: %v / %+v", err, res)
	}
	if err := drv.RunPodSandbox(ctx, &nriapi.PodSandbox{
		Id:        "sb-fail",
		Uid:       string(podUID),
		Name:      "sb-1",
		Namespace: "agents",
		Linux:     &nriapi.LinuxPodSandbox{Namespaces: []*nriapi.LinuxNamespace{{Type: "network", Path: "/var/run/netns/fail"}}},
	}); err == nil || !strings.Contains(err.Error(), "tc clsact failed") {
		t.Fatalf("RunPodSandbox = %v, want tc clsact failed", err)
	}

	cfg, ok := st.Get(podUID)
	if !ok {
		t.Fatal("expected PodConfig to remain in store")
	}
	if cfg.SandboxID != "" || cfg.ConfinedSandboxID != "" {
		t.Fatalf("failed RunPodSandbox recorded SandboxID=%q ConfinedSandboxID=%q, want both empty", cfg.SandboxID, cfg.ConfinedSandboxID)
	}
}
