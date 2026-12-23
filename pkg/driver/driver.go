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

// Package driver implements the per-node dra-agents-net Kubernetes Network Driver
// (KND) following the Kubernetes Network Driver Model (Ojea, IEEE LCN 2025,
// DOI: 10.1109/LCN65610.2025.11146291 / arXiv:2506.23628) and DRANET's slow-path
// DRA / fast-path NRI split without writing CDI JSON specification files to disk.
package driver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	nriapi "github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
	corev1 "k8s.io/api/core/v1"
	resourceapi "k8s.io/api/resource/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	v1core "k8s.io/client-go/kubernetes/typed/core/v1"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/retry"
	"k8s.io/dynamic-resource-allocation/kubeletplugin"
	"k8s.io/dynamic-resource-allocation/resourceslice"
	"k8s.io/klog/v2"
	registerapi "k8s.io/kubelet/pkg/apis/pluginregistration/v1"
	"k8s.io/utils/clock"

	"github.com/aojea/agents.net/pkg/apis"
	"github.com/aojea/agents.net/pkg/auth"
	"github.com/aojea/agents.net/pkg/catrust"
	"github.com/aojea/agents.net/pkg/hosttun"
	"github.com/aojea/agents.net/pkg/metrics"
	"github.com/aojea/agents.net/pkg/params"
	"github.com/aojea/agents.net/pkg/socketat"
	"github.com/aojea/agents.net/pkg/store"
	"github.com/aojea/agents.net/pkg/tun2connect"
	"github.com/aojea/agents.net/pkg/tunnel"
)

const (
	// DefaultDeviceName is the DNS label of the single shared DRAConsumableCapacity
	// device published per node by dra-agents-net (Beta, enabled by default since K8s 1.36).
	DefaultDeviceName = "agents-net"

	// CapacitySandboxes is the consumable capacity key exposed on the per-node
	// agents-net device (default request policy consumes 1 unit per Sandbox claim).
	CapacitySandboxes resourceapi.QualifiedName = "sandboxes"

	// DefaultMaxSandboxes is the fallback per-node consumable sandbox capacity when
	// node status.allocatable.pods cannot be read and --max-sandboxes is unset.
	DefaultMaxSandboxes int64 = 110

	containerResolvConfPath = "/etc/resolv.conf"

	// maxNRIAttempts caps consecutive NRI connection failures before exiting.
	// The containerd/nri v0.12.5 stub cannot reconnect after a failed registration.
	maxNRIAttempts    = 5
	nriInitialBackoff = time.Second
	nriMaxBackoff     = 16 * time.Second

	stopGracePeriod     = 10 * time.Second
	stopPollInterval    = 5 * time.Second
	stopFallbackTimeout = 5 * time.Minute

	methodPrepareResourceClaims   = "PrepareResourceClaims"
	methodUnprepareResourceClaims = "UnprepareResourceClaims"
	methodSynchronize             = "Synchronize"
	methodRunPodSandbox           = "RunPodSandbox"
	methodCreateContainer         = "CreateContainer"
	methodStopPodSandbox          = "StopPodSandbox"
	methodRemovePodSandbox        = "RemovePodSandbox"

	eventReasonPlumbingMissing = "AgentsNetPlumbingMissing"
	eventReasonPrepareFailed   = "AgentsNetPrepareFailed"
)

// HostTunRequest describes a sandbox Pod attached to kube-netstack, either via
// an L3 persistent tun0 device (standard containers) or an L2 isolated veth
// peer (gVisor runsc).
type HostTunRequest struct {
	PodUID             types.UID
	NetNSPath          string
	RuntimeHandler     string
	PodIPs             []string
	PodRootDir         string
	EgressSocketPath   string
	ServeEgress        func(net.Conn) error
	MaxConnections     int
	IdleTimeoutSeconds int
	AllowLiteralIPs    bool
	PreserveNICReturn  bool
	DNSMode            string
}

// NetNSManager abstracts Pod network namespace inspection, route flushing,
// tc clsact NIC blocking, and host-side kube-netstack attachment.
type NetNSManager interface {
	VerifyLoopbackOnly(netnsPath string, allowTunTap bool) error
	FlushNonLoopbackRoutes(netnsPath string) error
	HasNonLoopbackRoutes(netnsPath string) (bool, error)
	BlockNonLoopbackNICs(netnsPath string, allowTunTap bool) error
	VerifyNonLoopbackNICsBlocked(netnsPath string, allowTunTap bool) (bool, error)
	StartHostTun(req HostTunRequest) (closer io.Closer, guestIP string, err error)
	CleanupHostTun(netnsPath, podRootDir string) error
	FlushDNS(podUID types.UID) error
}

type hostTunEntry struct {
	closer     io.Closer
	netns      string
	podRootDir string
}

// IngressRevoker revokes and re-allows host ingress connections across a Pod's lifecycle.
type IngressRevoker interface {
	Revoke(podUID types.UID)
	Allow(podUID types.UID)
}

// pluginHelper is the internal contract we need from *kubeletplugin.Helper,
// allowing unit tests to inject a lightweight fake.
type pluginHelper interface {
	PublishResources(context.Context, resourceslice.DriverResources) error
	Stop()
	RegistrationStatus() *registerapi.RegistrationStatus
}

// Config configures the per-node Driver.
type Config struct {
	DriverName           string
	NodeName             string
	NodeIP               string
	KubeClient           kubernetes.Interface
	Store                *store.PodConfigStore
	Tunnel               *tunnel.Manager
	Ingress              IngressRevoker
	CAMaterializer       *catrust.Materializer
	NetNS                NetNSManager
	EventRecorder        record.EventRecorder
	MaxSandboxes         int64
	KubeletRootDir       string
	NRISocketPath        string
	NRIPluginIdx         string
	IngressBridgeAddr    string
	IngressAdvertiseAddr string
	IngressTLS           bool
	IngressServerName    string
	OnNRIFatal           func(error)
}

// Driver combines a DRA kubeletplugin.DRAPlugin (slow path), an NRI runtime
// plugin (fast path, zero CDI files), host-side kube-netstack attachment,
// and a node-scoped core/v1 Pod informer for ServiceAccount metadata sync.
type Driver struct {
	driverName           string
	nodeName             string
	nodeIP               string
	kubeClient           kubernetes.Interface
	store                *store.PodConfigStore
	tunnel               *tunnel.Manager
	ingress              IngressRevoker
	caMat                *catrust.Materializer
	netns                NetNSManager
	maxSandboxes         int64
	kubeletRootDir       string
	nriSocketPath        string
	nriPluginIdx         string
	ingressAddr          string
	ingressAdvertiseAddr string
	ingressTLS           bool
	ingressServerName    string

	draPlugin        pluginHelper
	nriMu            sync.Mutex
	nriPlugin        stub.Stub
	nriStubFactory   func(sessionID uint64) (stub.Stub, error)
	nriSessionID     uint64
	nriSyncSucceeded bool
	nriWG            sync.WaitGroup
	podListerMu      sync.RWMutex
	podLister        corev1listers.PodLister
	clock            clock.WithTicker
	eventBroadcaster record.EventBroadcaster
	eventRecorder    record.EventRecorder
	onNRIFatal       func(error)

	// draRegistered is true from kubelet registration until Stop.
	draRegistered atomic.Bool
	// nriConnected is true while the current NRI session has completed Synchronize
	// and has not disconnected.
	nriConnected atomic.Bool

	unhealthy atomic.Bool
	statusWG  sync.WaitGroup

	hostTunMu sync.Mutex
	hostTuns  map[types.UID]hostTunEntry
}

var _ kubeletplugin.DRAPlugin = &Driver{}

// New creates a Driver without starting network, NRI, or kubelet listeners.
// Callers may wire CheckDRA and CheckNRI into /healthz before calling Start.
func New(cfg Config) (*Driver, error) {
	if cfg.NodeName == "" {
		return nil, errors.New("node name is required")
	}
	if cfg.Store == nil {
		return nil, errors.New("store is required")
	}
	if cfg.Tunnel == nil {
		return nil, errors.New("tunnel manager is required")
	}
	driverName := cfg.DriverName
	if driverName == "" {
		driverName = apis.DriverName
	}
	kubeletRoot := cfg.KubeletRootDir
	if kubeletRoot == "" {
		kubeletRoot = auth.DefaultKubeletRootDir
	}
	nriIdx := cfg.NRIPluginIdx
	if nriIdx == "" {
		nriIdx = "99"
	}
	maxSandboxes := max(cfg.MaxSandboxes, 0)
	netnsMgr := cfg.NetNS
	if netnsMgr == nil {
		netnsMgr = NewLinuxNetNSManager()
	}
	caMat := cfg.CAMaterializer
	if caMat == nil {
		caMat = catrust.NewMaterializer(cfg.KubeClient, "")
	}

	var broadcaster record.EventBroadcaster
	recorder := cfg.EventRecorder
	if recorder == nil && cfg.KubeClient != nil {
		broadcaster = record.NewBroadcaster()
		broadcaster.StartStructuredLogging(0)
		broadcaster.StartRecordingToSink(&v1core.EventSinkImpl{Interface: cfg.KubeClient.CoreV1().Events("")})
		recorder = broadcaster.NewRecorder(scheme.Scheme, corev1.EventSource{Component: driverName, Host: cfg.NodeName})
	}

	onNRIFatal := cfg.OnNRIFatal
	if onNRIFatal == nil {
		onNRIFatal = func(err error) {
			klog.Fatalf("%v", err)
		}
	}

	return &Driver{
		driverName:           driverName,
		nodeName:             cfg.NodeName,
		nodeIP:               cfg.NodeIP,
		kubeClient:           cfg.KubeClient,
		store:                cfg.Store,
		tunnel:               cfg.Tunnel,
		ingress:              cfg.Ingress,
		caMat:                caMat,
		netns:                netnsMgr,
		maxSandboxes:         maxSandboxes,
		kubeletRootDir:       kubeletRoot,
		nriSocketPath:        cfg.NRISocketPath,
		nriPluginIdx:         nriIdx,
		ingressAddr:          cfg.IngressBridgeAddr,
		ingressAdvertiseAddr: cfg.IngressAdvertiseAddr,
		ingressTLS:           cfg.IngressTLS,
		ingressServerName:    cfg.IngressServerName,
		clock:                clock.RealClock{},
		eventBroadcaster:     broadcaster,
		eventRecorder:        recorder,
		onNRIFatal:           onNRIFatal,
		hostTuns:             make(map[types.UID]hostTunEntry),
	}, nil
}

func (d *Driver) newNRIStub(sessionID uint64) (stub.Stub, error) {
	nriOpts := []stub.Option{
		stub.WithPluginName(d.driverName),
		stub.WithPluginIdx(d.nriPluginIdx),
		// Fail the pod/container request if the plugin times out or loses its
		// connection, and keep the plugin connected on timeout so containerd
		// never silently starts an unconfined sandbox without agents.net plumbing.
		stub.WithFailurePolicy(&nriapi.FailurePolicy{
			FailRequest:   true,
			KeepConnected: true,
		}),
		stub.WithOnClose(func() {
			d.nriMu.Lock()
			if d.nriSessionID == sessionID {
				d.nriConnected.Store(false)
			}
			d.nriMu.Unlock()
			metrics.NRIPluginDisconnectsTotal.Inc()
			klog.InfoS("NRI plugin connection closed", "driver", d.driverName, "sessionID", sessionID)
		}),
	}
	if d.nriSocketPath != "" {
		nriOpts = append(nriOpts, stub.WithSocketPath(d.nriSocketPath))
	}
	return stub.New(d, nriOpts...)
}

// Start connects the NRI plugin FIRST, then starts and registers the DRA kubelet
// plugin, publishes the node's GA resource.k8s.io/v1 ResourceSlice, and starts the
// node-scoped Pod identity informer.
//
// Connecting NRI before DRA starts avoids a startup race: once DRA registers,
// kubelet can create sandboxes for already-prepared claims without calling
// NodePrepareResources again, so the container runtime must already have the
// NRI plugin connected.
func (d *Driver) Start(ctx context.Context) error {
	d.resolveNodeInfo(ctx)

	d.nriMu.Lock()
	if d.nriPlugin == nil && d.nriStubFactory == nil {
		d.nriStubFactory = d.newNRIStub
	}
	d.nriMu.Unlock()

	d.nriWG.Go(func() {
		if err := d.runNRI(ctx); err != nil && d.onNRIFatal != nil {
			d.onNRIFatal(err)
		}
	})

	// Wait for NRI to connect before starting the DRA kubelet plugin.
	if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 30*time.Second, true, func(context.Context) (bool, error) {
		return d.nriConnected.Load(), nil
	}); err != nil {
		return fmt.Errorf("NRI plugin is not connected: %w", err)
	}

	pluginDir := filepath.Join(d.kubeletRootDir, "plugins", d.driverName)
	if err := os.MkdirAll(pluginDir, 0o750); err != nil {
		return fmt.Errorf("create DRA plugin dir %q: %w", pluginDir, err)
	}

	if d.draPlugin == nil {
		draHelper, err := kubeletplugin.Start(
			ctx,
			d,
			kubeletplugin.KubeClient(d.kubeClient),
			kubeletplugin.NodeName(d.nodeName),
			kubeletplugin.DriverName(d.driverName),
			kubeletplugin.RegistrarDirectoryPath(filepath.Join(d.kubeletRootDir, "plugins_registry")),
			kubeletplugin.PluginDataDirectoryPath(pluginDir),
			kubeletplugin.HealthService(false),
		)
		if err != nil {
			return fmt.Errorf("start DRA kubeletplugin: %w", err)
		}
		d.draPlugin = draHelper
	}

	if err := wait.PollUntilContextTimeout(ctx, time.Second, 30*time.Second, true, func(context.Context) (bool, error) {
		status := d.draPlugin.RegistrationStatus()
		if status == nil {
			return false, nil
		}
		return status.PluginRegistered, nil
	}); err != nil {
		d.draPlugin.Stop()
		return fmt.Errorf("wait for DRA kubelet registration: %w", err)
	}
	d.draRegistered.Store(true)

	if err := d.PublishResourceSlice(ctx); err != nil {
		d.draRegistered.Store(false)
		d.draPlugin.Stop()
		return fmt.Errorf("publish initial ResourceSlice: %w", err)
	}

	regSock := filepath.Join(d.kubeletRootDir, "plugins_registry", d.driverName+"-reg.sock")
	klog.InfoS("dra-agents-net DRA+NRI driver started",
		"driver", d.driverName,
		"node", d.nodeName,
		"maxSandboxes", d.maxSandboxes,
		"registrationSocket", regSock,
	)

	if d.kubeClient != nil {
		d.startNodePodInformer(ctx)
	}

	return nil
}

// runNRI keeps the NRI plugin connected to the container runtime until ctx is
// done. It constructs a fresh stub.Stub on every attempt (working around
// containerd/nri's non-reusable stub state after failed registration), waits
// with exponential backoff (1s..16s), and resets the failure streak only after
// Synchronize succeeds. After maxNRIAttempts consecutive failures it returns an
// error so the caller exits cleanly and kubelet restarts the Pod.
func (d *Driver) runNRI(ctx context.Context) error {
	failures := 0
	backoff := nriInitialBackoff
	for {
		d.nriMu.Lock()
		d.nriSessionID++
		sid := d.nriSessionID
		d.nriSyncSucceeded = false
		d.nriConnected.Store(false)
		factory := d.nriStubFactory
		nriStub := d.nriPlugin
		d.nriMu.Unlock()

		var err error
		if factory != nil {
			nriStub, err = factory(sid)
			if err == nil {
				d.nriMu.Lock()
				d.nriPlugin = nriStub
				d.nriMu.Unlock()
			}
		}
		if err == nil {
			err = nriStub.Start(ctx)
		}
		if err == nil {
			nriStub.Wait()
			d.nriMu.Lock()
			d.nriConnected.Store(false)
			synced := d.nriSyncSucceeded
			if factory != nil && d.nriPlugin == nriStub {
				d.nriPlugin = nil
			}
			d.nriMu.Unlock()
			if synced {
				failures, backoff = 0, nriInitialBackoff
			} else {
				failures++
				err = errors.New("NRI session closed before Synchronize completed")
				klog.ErrorS(err, "NRI plugin session closed early", "driver", d.driverName, "consecutiveFailures", failures)
			}
		} else {
			d.nriMu.Lock()
			d.nriConnected.Store(false)
			if factory != nil && d.nriPlugin == nriStub {
				d.nriPlugin = nil
			}
			d.nriMu.Unlock()
			failures++
			klog.ErrorS(err, "NRI plugin connection failed", "driver", d.driverName, "consecutiveFailures", failures)
		}
		if ctx.Err() != nil {
			return nil
		}
		if failures >= maxNRIAttempts {
			return fmt.Errorf("NRI plugin failed %d consecutive times to connect: %w", maxNRIAttempts, err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-d.clock.After(backoff):
		}
		backoff = min(backoff*2, nriMaxBackoff)
		metrics.NRIPluginReconnectAttemptsTotal.Inc()
		klog.InfoS("restarting NRI plugin", "driver", d.driverName, "consecutiveFailures", failures, "maxAttempts", maxNRIAttempts)
	}
}

// CheckDRA returns an error if the DRA plugin is not registered with kubelet.
func (d *Driver) CheckDRA() error {
	if !d.draRegistered.Load() {
		return errors.New("DRA plugin is not registered with kubelet")
	}
	return nil
}

// CheckNRI returns an error if the NRI plugin has no connection to the container runtime.
func (d *Driver) CheckNRI() error {
	if !d.nriConnected.Load() {
		return errors.New("NRI plugin is not connected to the container runtime")
	}
	return nil
}

// Stop coordinates graceful shutdown to prevent prepared Pods from starting
// without their agents.net plumbing during DaemonSet restarts or upgrades:
//  1. Stop the DRA plugin so kubelet cannot prepare new claims.
//  2. Wait until every prepared Pod has passed stopGracePeriod since its last
//     NRI hook (or stopFallbackTimeout elapses) so in-flight sandboxes and
//     containers finish RunPodSandbox / CreateContainer while NRI is connected.
//  3. Wait for in-flight status writes, cancel ctxCancel, and stop NRI.
func (d *Driver) Stop(ctxCancel context.CancelFunc) {
	klog.InfoS("stopping dra-agents-net driver", "driver", d.driverName)

	// Step 1: Halt DRA so no new ResourceClaims are prepared.
	d.draRegistered.Store(false)
	if d.draPlugin != nil {
		d.draPlugin.Stop()
	}

	// Step 2: Drain prepared Pods currently initializing through NRI.
	ticker := d.clock.NewTicker(stopPollInterval)
	defer ticker.Stop()

	defaultPreviousActivity := d.clock.Now()
	for {
		if d.clock.Since(defaultPreviousActivity) >= stopFallbackTimeout {
			klog.InfoS("shutdown fallback timeout reached; stopping NRI despite pending pods", "timeout", stopFallbackTimeout)
			break
		}

		activities := d.store.GetPodNRIActivities()
		if len(activities) == 0 {
			break
		}

		waitingForGrace := 0
		for _, previousActivity := range activities {
			if previousActivity.IsZero() {
				previousActivity = defaultPreviousActivity
			}
			if d.clock.Since(previousActivity) < stopGracePeriod {
				waitingForGrace++
			}
		}
		if waitingForGrace == 0 {
			break
		}

		klog.InfoS("waiting for prepared pods to finish NRI initialization before shutdown",
			"preparedPods", len(activities), "inGracePeriod", waitingForGrace)
		<-ticker.C()
	}

	// Step 3: Wait for status writes, cancel context, stop NRI, and flush events.
	d.statusWG.Wait()
	if ctxCancel != nil {
		ctxCancel()
	}
	d.nriMu.Lock()
	nriPlugin := d.nriPlugin
	d.nriConnected.Store(false)
	d.nriMu.Unlock()
	if nriPlugin != nil {
		nriPlugin.Stop()
	}
	d.nriWG.Wait()
	// Stop host-side tun2connect worker attachments while preserving persistent
	// tun0 devices inside live Pod netns so the replacement dra-agents-net can
	// re-attach on restart.
	d.stopAllHostTuns(false)
	if closer, ok := d.netns.(io.Closer); ok {
		_ = closer.Close()
	}
	if d.eventBroadcaster != nil {
		d.eventBroadcaster.Shutdown()
	}
	klog.InfoS("dra-agents-net driver stopped", "driver", d.driverName)
}

// isL2VethRuntime reports whether runtimeHandler runs its own userspace network
// stack over eth0 (such as gVisor runsc), requiring L2 capture on the host veth
// peer instead of injecting an L3 tun0 device inside the Pod network namespace.
func isL2VethRuntime(runtimeHandler string) bool {
	h := strings.ToLower(strings.TrimSpace(runtimeHandler))
	return h == "runsc" || strings.Contains(h, "gvisor")
}

func hostTunDNSMode(mode apis.DNSMode) string {
	if mode == apis.DNSModeDoH {
		return hosttun.DNSModeDoH
	}
	return hosttun.DNSModeSynthetic
}

// writeFileNoFollowIfChanged writes content to path without following symlinks
// and skips rewriting when the existing regular file already contains identical
// bytes so live bind mounts are never transiently truncated.
func writeFileNoFollowIfChanged(path string, content []byte, perm os.FileMode) error {
	f, err := openReadWriteNoFollow(path, perm)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return fmt.Errorf("path %q is not a regular file", path)
	}
	if info.Size() == int64(len(content)) {
		existing, err := io.ReadAll(io.LimitReader(f, int64(len(content))+1))
		if err != nil {
			_ = f.Close()
			return err
		}
		if bytes.Equal(existing, content) {
			return f.Close()
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Truncate(int64(len(content))); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func writeHostTunResolvConf(podRootDir, podNamespace string, netParams params.NetworkParameters) (string, error) {
	path := filepath.Join(podRootDir, "resolv.conf")
	var b strings.Builder
	fmt.Fprintf(&b, "nameserver %s\n", tun2connect.DefaultResolverAddr)
	if netParams.EffectiveDNSMode() == apis.DNSModeDoH && netParams.EffectivePreserveSearchDomains() {
		clusterDomain := netParams.EffectiveClusterDomain()
		var searches []string
		if podNamespace != "" {
			searches = append(searches, fmt.Sprintf("%s.svc.%s", podNamespace, clusterDomain))
		}
		searches = append(searches, fmt.Sprintf("svc.%s", clusterDomain), clusterDomain)
		fmt.Fprintf(&b, "search %s\n", strings.Join(searches, " "))
		b.WriteString("options ndots:5\n")
	}
	if err := writeFileNoFollowIfChanged(path, []byte(b.String()), 0o644); err != nil {
		return "", fmt.Errorf("write resolv.conf %q: %w", path, err)
	}
	return path, nil
}

func (d *Driver) hasHostTun(podUID types.UID) bool {
	d.hostTunMu.Lock()
	defer d.hostTunMu.Unlock()
	_, ok := d.hostTuns[podUID]
	return ok
}

func (d *Driver) flushHostTunDNS(podUID types.UID) {
	if !d.hasHostTun(podUID) {
		return
	}
	if err := d.netns.FlushDNS(podUID); err != nil {
		klog.V(2).InfoS("failed to flush HostTun DNS cache on identity change", "podUID", podUID, "err", err)
	}
}

func (d *Driver) startHostTun(podUID types.UID, netnsPath, runtimeHandler string, podIPs []string, podRootDir, egressSocketPath string, maxConns, idleTimeoutSeconds int, allowLiteralIPs, preserveNICReturn bool, dnsMode apis.DNSMode) (string, error) {
	// Detach any prior kube-netstack attachment for this Pod before re-attaching.
	d.stopHostTun(podUID, false)
	closer, guestIP, err := d.netns.StartHostTun(HostTunRequest{
		PodUID:           podUID,
		NetNSPath:        netnsPath,
		RuntimeHandler:   runtimeHandler,
		PodIPs:           podIPs,
		PodRootDir:       podRootDir,
		EgressSocketPath: egressSocketPath,
		ServeEgress: func(conn net.Conn) error {
			return d.tunnel.ServeConn(podUID, conn)
		},
		MaxConnections:     maxConns,
		IdleTimeoutSeconds: idleTimeoutSeconds,
		AllowLiteralIPs:    allowLiteralIPs,
		PreserveNICReturn:  preserveNICReturn,
		DNSMode:            hostTunDNSMode(dnsMode),
	})
	if err != nil {
		return "", err
	}
	d.hostTunMu.Lock()
	if prev, ok := d.hostTuns[podUID]; ok {
		delete(d.hostTuns, podUID)
		d.hostTunMu.Unlock()
		_ = prev.closer.Close()
		d.hostTunMu.Lock()
	}
	d.hostTuns[podUID] = hostTunEntry{closer: closer, netns: netnsPath, podRootDir: podRootDir}
	d.hostTunMu.Unlock()
	return guestIP, nil
}

func (d *Driver) stopHostTun(podUID types.UID, deleteDevice bool) {
	d.hostTunMu.Lock()
	entry, ok := d.hostTuns[podUID]
	if ok {
		delete(d.hostTuns, podUID)
	}
	d.hostTunMu.Unlock()

	netnsPath := entry.netns
	podRootDir := entry.podRootDir
	if ok && entry.closer != nil {
		_ = entry.closer.Close()
	}
	if deleteDevice {
		if netnsPath == "" || podRootDir == "" {
			if cfg, exists := d.store.Get(podUID); exists {
				if netnsPath == "" {
					netnsPath = cfg.NetNS
				}
				if podRootDir == "" {
					podRootDir = cfg.SocketPaths.PodRootDir
				}
			}
		}
		if netnsPath != "" || podRootDir != "" {
			_ = d.netns.CleanupHostTun(netnsPath, podRootDir)
		}
	}
}

func (d *Driver) stopAllHostTuns(deleteDevice bool) {
	d.hostTunMu.Lock()
	entries := make([]hostTunEntry, 0, len(d.hostTuns))
	for uid, entry := range d.hostTuns {
		entries = append(entries, entry)
		delete(d.hostTuns, uid)
	}
	d.hostTunMu.Unlock()
	for _, entry := range entries {
		if entry.closer != nil {
			_ = entry.closer.Close()
		}
		if deleteDevice && (entry.netns != "" || entry.podRootDir != "") {
			_ = d.netns.CleanupHostTun(entry.netns, entry.podRootDir)
		}
	}
}

func (d *Driver) startNodePodInformer(ctx context.Context) {
	fieldSel := fields.OneTermEqualSelector("spec.nodeName", d.nodeName).String()
	factory := informers.NewSharedInformerFactoryWithOptions(
		d.kubeClient,
		30*time.Second,
		informers.WithTweakListOptions(func(opts *metav1.ListOptions) {
			opts.FieldSelector = fieldSel
		}),
	)
	podsInformer := factory.Core().V1().Pods()
	podInf := podsInformer.Informer()
	_, _ = podInf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if pod, ok := obj.(*corev1.Pod); ok {
				d.SyncPod(pod)
			}
		},
		UpdateFunc: func(_, newObj any) {
			if pod, ok := newObj.(*corev1.Pod); ok {
				d.SyncPod(pod)
			}
		},
	})
	d.podListerMu.Lock()
	d.podLister = podsInformer.Lister()
	d.podListerMu.Unlock()

	factory.Start(ctx.Done())
	cache.WaitForCacheSync(ctx.Done(), podInf.HasSynced)
}

func (d *Driver) lookupPod(namespace, name string) *corev1.Pod {
	d.podListerMu.RLock()
	lister := d.podLister
	d.podListerMu.RUnlock()
	if lister == nil || namespace == "" || name == "" {
		return nil
	}
	pod, err := lister.Pods(namespace).Get(name)
	if err != nil {
		return nil
	}
	return pod
}

func (d *Driver) resolvePod(ctx context.Context, namespace, name string, expectedUID types.UID) (*corev1.Pod, error) {
	if pod := d.lookupPod(namespace, name); pod != nil && (expectedUID == "" || pod.UID == expectedUID) {
		return pod, nil
	}
	if d.kubeClient == nil || namespace == "" || name == "" {
		return nil, nil
	}
	pod, err := d.kubeClient.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	if expectedUID != "" && pod.UID != expectedUID {
		return nil, nil
	}
	return pod, nil
}

// SyncPod updates attested Pod metadata (name, namespace, ServiceAccount) for a
// tracked Pod on this node from the node-scoped Pod informer.
func (d *Driver) SyncPod(pod *corev1.Pod) {
	if pod == nil {
		return
	}
	cfg, ok := d.store.Get(pod.UID)
	if !ok {
		return
	}
	prevSA := cfg.ServiceAccount
	newSA := pod.Spec.ServiceAccountName
	metaChanged := cfg.PodName != pod.Name ||
		cfg.PodNamespace != pod.Namespace ||
		prevSA != newSA

	if !metaChanged {
		return
	}
	if err := d.store.UpdateIdentity(pod.UID, pod.Name, pod.Namespace, newSA); err != nil {
		klog.ErrorS(err, "failed to checkpoint updated Pod identity", "podUID", pod.UID)
	}
	revokeActive := prevSA != newSA && newSA != ""
	d.tunnel.UpdateIdentity(pod.UID, d.buildWorkloadIdentity(pod.UID, cfg.SandboxID, pod.Name, pod.Namespace, newSA, cfg.Parameters.Custom), revokeActive)
	if revokeActive {
		d.flushHostTunDNS(pod.UID)
	}
}

// resolveNodeInfo discovers the node's consumable sandbox capacity and routable IP
// address from the Node object when not explicitly configured via flags/env.
func (d *Driver) resolveNodeInfo(ctx context.Context) {
	needSlots := d.maxSandboxes <= 0
	needIP := d.nodeIP == ""
	if !needSlots && !needIP {
		return
	}
	if d.kubeClient != nil {
		getCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		node, err := d.kubeClient.CoreV1().Nodes().Get(getCtx, d.nodeName, metav1.GetOptions{})
		if err != nil {
			klog.V(2).InfoS("failed to read node metadata; falling back to defaults",
				"node", d.nodeName, "defaultMaxSandboxes", DefaultMaxSandboxes, "err", err)
		} else {
			if needSlots {
				if podsQty := node.Status.Allocatable.Pods(); podsQty != nil && podsQty.Value() > 0 {
					d.maxSandboxes = podsQty.Value()
				}
			}
			if needIP {
				d.nodeIP = selectNodeIP(node.Status.Addresses)
			}
		}
	}
	if d.maxSandboxes <= 0 {
		d.maxSandboxes = DefaultMaxSandboxes
	}
}

func selectNodeIP(addrs []corev1.NodeAddress) string {
	var external string
	for _, a := range addrs {
		if a.Address == "" {
			continue
		}
		switch a.Type {
		case corev1.NodeInternalIP:
			return a.Address
		case corev1.NodeExternalIP:
			if external == "" {
				external = a.Address
			}
		}
	}
	return external
}

// resolveIngressEndpoint returns the dialable host:port published in
// ResourceClaim.status.devices[].data.ingress.endpoint, or empty if ingress
// is disabled or no routable node address is known.
func (d *Driver) resolveIngressEndpoint() string {
	if d.ingressAdvertiseAddr != "" {
		return d.ingressAdvertiseAddr
	}
	if d.ingressAddr == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(d.ingressAddr)
	if err != nil || port == "" {
		return ""
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		if d.nodeIP == "" {
			return ""
		}
		return net.JoinHostPort(d.nodeIP, port)
	}
	return d.ingressAddr
}

// BuildResourceSlice builds a single resource.k8s.io/v1 ResourceSlice per node containing
// one shared DRAConsumableCapacity device (allowMultipleAllocations: true) whose sandboxes
// capacity tracks node allocatable pods (or --max-sandboxes). Setting requestPolicy.default
// to 1 lets standard ResourceClaims without explicit capacity requests consume 1 unit each.
func (d *Driver) BuildResourceSlice() resourceslice.DriverResources {
	if d.unhealthy.Load() {
		return resourceslice.DriverResources{
			Pools: map[string]resourceslice.Pool{
				d.nodeName: {},
			},
		}
	}

	total := d.maxSandboxes
	if total <= 0 {
		total = DefaultMaxSandboxes
	}

	one := resource.MustParse("1")
	return resourceslice.DriverResources{
		Pools: map[string]resourceslice.Pool{
			d.nodeName: {
				Slices: []resourceslice.Slice{
					{
						Devices: []resourceapi.Device{
							{
								Name:                     DefaultDeviceName,
								AllowMultipleAllocations: new(true),
								Capacity: map[resourceapi.QualifiedName]resourceapi.DeviceCapacity{
									CapacitySandboxes: {
										Value: *resource.NewQuantity(total, resource.DecimalSI),
										RequestPolicy: &resourceapi.CapacityRequestPolicy{
											Default:     &one,
											ValidValues: []resource.Quantity{one},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

// PublishResourceSlice publishes the node's ResourceSlice(s) via kubeletplugin
// and updates publication observability gauges.
func (d *Driver) PublishResourceSlice(ctx context.Context) error {
	resources := d.BuildResourceSlice()
	if d.draPlugin == nil {
		return nil
	}
	if err := d.draPlugin.PublishResources(ctx, resources); err != nil {
		return err
	}
	var count int
	for _, pool := range resources.Pools {
		for _, sl := range pool.Slices {
			count += len(sl.Devices)
		}
	}
	metrics.PublishedDevicesTotal.Set(float64(count))
	metrics.LastPublishedTimeSeconds.Set(float64(d.clock.Now().Unix()))
	return nil
}

// SetHealthy toggles whether this node advertises available dra-agents-net slots.
// When unhealthy, slices are withdrawn so new Pods do not schedule here without
// requiring the DRADeviceTaints feature gate; existing Pods continue running.
func (d *Driver) SetHealthy(ctx context.Context, healthy bool) error {
	prev := !d.unhealthy.Load()
	d.unhealthy.Store(!healthy)
	if prev == healthy {
		return nil
	}
	return d.PublishResourceSlice(ctx)
}

var (
	unixSocketPathPattern = regexp.MustCompile(`unix:///[^\s"'),;]+`)
	absHostPathPattern    = regexp.MustCompile(`(^|[\s"'(=])(/[A-Za-z0-9._~+@%-]+(?:/[A-Za-z0-9._~+@%-]*)*)`)
)

// sanitizeEventError redacts host filesystem paths from namespace-visible
// Kubernetes Warning Event messages while keeping policy and validation reasons
// intact. Full errors remain in node-local driver logs.
func sanitizeEventError(err error) string {
	if err == nil {
		return ""
	}
	msg := unixSocketPathPattern.ReplaceAllString(err.Error(), "unix://<redacted-path>")
	msg = absHostPathPattern.ReplaceAllString(msg, "${1}<redacted-path>")
	return msg
}

func effectiveMaxConnections(p params.NetworkParameters) int {
	if p.MaxConnections != nil && *p.MaxConnections > 0 {
		return int(*p.MaxConnections)
	}
	return int(params.DefaultMaxConnections)
}

func effectiveIdleTimeoutSeconds(p params.NetworkParameters) int {
	if p.IdleTimeoutSeconds != nil && *p.IdleTimeoutSeconds > 0 {
		return int(*p.IdleTimeoutSeconds)
	}
	return int(params.DefaultIdleTimeoutSeconds)
}

func requestDeviceClassName(claim *resourceapi.ResourceClaim, requestName string) string {
	if claim != nil {
		mainReq, subReq, hasSub := strings.Cut(requestName, "/")
		for i := range claim.Spec.Devices.Requests {
			req := &claim.Spec.Devices.Requests[i]
			if !hasSub {
				if req.Name == requestName && req.Exactly != nil && req.Exactly.DeviceClassName != "" {
					return req.Exactly.DeviceClassName
				}
				continue
			}
			if req.Name != mainReq {
				continue
			}
			for j := range req.FirstAvailable {
				if req.FirstAvailable[j].Name == subReq && req.FirstAvailable[j].DeviceClassName != "" {
					return req.FirstAvailable[j].DeviceClassName
				}
			}
		}
	}
	if requestName != "" {
		return requestName
	}
	return apis.DefaultDeviceClassName
}

func normalizeCapability(capName corev1.Capability) string {
	norm := strings.ToUpper(strings.TrimSpace(string(capName)))
	return strings.TrimPrefix(norm, "CAP_")
}

func isForbiddenCapability(capName corev1.Capability) bool {
	switch normalizeCapability(capName) {
	case "NET_ADMIN", "NET_RAW", "ALL",
		"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE",
		"DAC_READ_SEARCH", "SYS_RAWIO", "BPF", "PERFMON":
		return true
	default:
		return false
	}
}

// dropsNetRaw requires exact canonical Kubernetes/containerd drop tokens
// ("ALL" or "NET_RAW"). Containerd matches "ALL" case-sensitively and prepends
// "CAP_" to every other entry, so "all", "CAP_ALL", "CAP_NET_RAW", or
// whitespace-padded values are silently ignored by containerd and do NOT drop
// CAP_NET_RAW.
func dropsNetRaw(sc *corev1.SecurityContext) bool {
	if sc == nil || sc.Capabilities == nil {
		return false
	}
	for _, capName := range sc.Capabilities.Drop {
		if capName == "ALL" || capName == "NET_RAW" {
			return true
		}
	}
	return false
}

func validateContainerSecurityContext(containerName string, sc *corev1.SecurityContext) error {
	if sc != nil {
		if sc.Privileged != nil && *sc.Privileged {
			return fmt.Errorf("container %q requests privileged mode, which is forbidden by dra-agents-net", containerName)
		}
		if sc.Capabilities != nil {
			for _, capName := range sc.Capabilities.Add {
				if isForbiddenCapability(capName) {
					return fmt.Errorf("container %q requests forbidden capability %q (forbidden by dra-agents-net)", containerName, capName)
				}
			}
		}
	}
	if !dropsNetRaw(sc) {
		return fmt.Errorf("container %q must drop CAP_NET_RAW (set securityContext.capabilities.drop to exact [\"ALL\"] or [\"NET_RAW\"])", containerName)
	}
	return nil
}

func validatePodHostPorts(pod *corev1.Pod) error {
	for i := range pod.Spec.InitContainers {
		c := &pod.Spec.InitContainers[i]
		for _, p := range c.Ports {
			if p.HostPort != 0 {
				return fmt.Errorf("initContainer %q sets hostPort %d, which is forbidden by dra-agents-net", c.Name, p.HostPort)
			}
		}
	}
	for i := range pod.Spec.Containers {
		c := &pod.Spec.Containers[i]
		for _, p := range c.Ports {
			if p.HostPort != 0 {
				return fmt.Errorf("container %q sets hostPort %d, which is forbidden by dra-agents-net", c.Name, p.HostPort)
			}
		}
	}
	return nil
}

func validatePodContainerCapabilities(pod *corev1.Pod) error {
	if pod == nil {
		return nil
	}
	for i := range pod.Spec.InitContainers {
		c := &pod.Spec.InitContainers[i]
		if err := validateContainerSecurityContext(c.Name, c.SecurityContext); err != nil {
			return err
		}
	}
	for i := range pod.Spec.Containers {
		c := &pod.Spec.Containers[i]
		if err := validateContainerSecurityContext(c.Name, c.SecurityContext); err != nil {
			return err
		}
	}
	for i := range pod.Spec.EphemeralContainers {
		c := &pod.Spec.EphemeralContainers[i]
		if err := validateContainerSecurityContext(c.Name, c.SecurityContext); err != nil {
			return err
		}
	}
	return nil
}

func findContainerSecurityContext(pod *corev1.Pod, containerName string) (*corev1.SecurityContext, bool) {
	if pod == nil || containerName == "" {
		return nil, false
	}
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == containerName {
			return pod.Spec.Containers[i].SecurityContext, true
		}
	}
	for i := range pod.Spec.InitContainers {
		if pod.Spec.InitContainers[i].Name == containerName {
			return pod.Spec.InitContainers[i].SecurityContext, true
		}
	}
	for i := range pod.Spec.EphemeralContainers {
		if pod.Spec.EphemeralContainers[i].Name == containerName {
			return pod.Spec.EphemeralContainers[i].SecurityContext, true
		}
	}
	return nil, false
}

// PrepareResourceClaims runs on the DRA slow path BEFORE CRI RunPodSandbox.
// It refuses non-empty batches while the NRI plugin is disconnected so kubelet
// cannot proceed to create an unconfined Pod sandbox.
func (d *Driver) PrepareResourceClaims(ctx context.Context, claims []*resourceapi.ResourceClaim) (map[types.UID]kubeletplugin.PrepareResult, error) {
	if len(claims) == 0 {
		return nil, nil
	}
	start := time.Now()
	defer func() {
		metrics.DRAPluginRequestsLatencySeconds.WithLabelValues(methodPrepareResourceClaims).Observe(time.Since(start).Seconds())
	}()

	if !d.nriConnected.Load() {
		metrics.DRAPluginRequestsTotal.WithLabelValues(methodPrepareResourceClaims, metrics.StatusFailed).Inc()
		return nil, fmt.Errorf("NRI plugin %s is not connected to container runtime", d.driverName)
	}

	results := make(map[types.UID]kubeletplugin.PrepareResult, len(claims))
	for _, claim := range claims {
		res, status := d.prepareResourceClaim(ctx, claim)
		metrics.DRAPluginRequestsTotal.WithLabelValues(methodPrepareResourceClaims, status).Inc()
		if res.Err != nil {
			klog.ErrorS(res.Err, "failed to prepare agents.net claim",
				"claim", klog.KRef(claim.Namespace, claim.Name), "claimUID", claim.UID)
			if d.eventRecorder != nil {
				d.eventRecorder.Eventf(claim, corev1.EventTypeWarning, eventReasonPrepareFailed,
					"failed to prepare agents.net claim %s/%s: %s", claim.Namespace, claim.Name, sanitizeEventError(res.Err))
			}
		}
		results[claim.UID] = res
	}
	return results, nil
}

func (d *Driver) prepareResourceClaim(ctx context.Context, claim *resourceapi.ResourceClaim) (kubeletplugin.PrepareResult, string) {
	if claim.Status.Allocation == nil {
		return kubeletplugin.PrepareResult{Err: fmt.Errorf("claim %s/%s has no allocation", claim.Namespace, claim.Name)}, metrics.StatusFailed
	}
	if len(claim.Status.ReservedFor) == 0 {
		return kubeletplugin.PrepareResult{
			Err: fmt.Errorf("claim %s/%s has empty status.reservedFor; refusing to prepare without Pod identity", claim.Namespace, claim.Name),
		}, metrics.StatusFailed
	}
	if len(claim.Status.ReservedFor) > 1 {
		return kubeletplugin.PrepareResult{
			Err: fmt.Errorf("dra-agents-net supports one pod per claim, got %d", len(claim.Status.ReservedFor)),
		}, metrics.StatusFailed
	}
	reserved := claim.Status.ReservedFor[0]
	if reserved.Resource != "pods" || reserved.APIGroup != "" {
		return kubeletplugin.PrepareResult{
			Err: fmt.Errorf("dra-agents-net supports Pods only, got %s/%s", reserved.APIGroup, reserved.Resource),
		}, metrics.StatusFailed
	}
	podUID := reserved.UID
	if err := auth.ValidatePodUID(podUID); err != nil {
		return kubeletplugin.PrepareResult{Err: fmt.Errorf("invalid Pod UID in claim %s/%s: %w", claim.Namespace, claim.Name, err)}, metrics.StatusFailed
	}

	var matchedResult *resourceapi.DeviceRequestAllocationResult
	for i := range claim.Status.Allocation.Devices.Results {
		res := &claim.Status.Allocation.Devices.Results[i]
		if res.Driver != d.driverName {
			continue
		}
		if matchedResult != nil {
			return kubeletplugin.PrepareResult{
				Err: fmt.Errorf("claim %s/%s contains multiple %s device allocations; only one is allowed per claim", claim.Namespace, claim.Name, d.driverName),
			}, metrics.StatusFailed
		}
		matchedResult = res
	}
	if matchedResult == nil {
		return kubeletplugin.PrepareResult{}, metrics.StatusNoop
	}
	if matchedResult.AdminAccess != nil && *matchedResult.AdminAccess {
		return kubeletplugin.PrepareResult{
			Err: fmt.Errorf("claim %s/%s requests adminAccess for %s, which is forbidden", claim.Namespace, claim.Name, d.driverName),
		}, metrics.StatusFailed
	}

	netParams, err := params.DecodeForRequest(claim.Status.Allocation.Devices.Config, d.driverName, matchedResult.Request)
	if err != nil {
		return kubeletplugin.PrepareResult{Err: fmt.Errorf("decode dra-agents-net parameters for claim %s/%s: %w", claim.Namespace, claim.Name, err)}, metrics.StatusFailed
	}
	if !netParams.AllowsNamespace(claim.Namespace) {
		return kubeletplugin.PrepareResult{
			Err: fmt.Errorf("namespace %q is not allowed by DeviceClass %q", claim.Namespace, requestDeviceClassName(claim, matchedResult.Request)),
		}, metrics.StatusFailed
	}

	existing, existed := d.store.Get(podUID)
	if existed && existing.ClaimUID != "" && existing.ClaimUID != claim.UID {
		return kubeletplugin.PrepareResult{
			Err: fmt.Errorf("multiple %s ResourceClaims per pod are forbidden (pod %s already bound to claim %s, rejecting %s)", d.driverName, podUID, existing.ClaimUID, claim.UID),
		}, metrics.StatusFailed
	}

	serviceAccount := existing.ServiceAccount
	podObj, err := d.resolvePod(ctx, claim.Namespace, reserved.Name, podUID)
	if err != nil {
		return kubeletplugin.PrepareResult{
			Err: fmt.Errorf("lookup pod %s/%s for claim %s/%s: %w", claim.Namespace, reserved.Name, claim.Namespace, claim.Name, err),
		}, metrics.StatusFailed
	}
	if podObj == nil && d.kubeClient != nil {
		return kubeletplugin.PrepareResult{
			Err: fmt.Errorf("pod %s/%s (uid %s) not found; refusing to prepare without Pod security validation", claim.Namespace, reserved.Name, podUID),
		}, metrics.StatusFailed
	}
	if podObj != nil {
		if podObj.Spec.HostNetwork {
			return kubeletplugin.PrepareResult{
				Err: fmt.Errorf("dra-agents-net forbids hostNetwork pods (%s/%s)", claim.Namespace, reserved.Name),
			}, metrics.StatusFailed
		}
		if podObj.Spec.HostPID {
			return kubeletplugin.PrepareResult{
				Err: fmt.Errorf("dra-agents-net forbids hostPID pods (%s/%s)", claim.Namespace, reserved.Name),
			}, metrics.StatusFailed
		}
		if podObj.Spec.HostIPC {
			return kubeletplugin.PrepareResult{
				Err: fmt.Errorf("dra-agents-net forbids hostIPC pods (%s/%s)", claim.Namespace, reserved.Name),
			}, metrics.StatusFailed
		}
		if err := validatePodHostPorts(podObj); err != nil {
			return kubeletplugin.PrepareResult{
				Err: fmt.Errorf("pod %s/%s: %w", claim.Namespace, reserved.Name, err),
			}, metrics.StatusFailed
		}
		if err := validatePodContainerCapabilities(podObj); err != nil {
			return kubeletplugin.PrepareResult{
				Err: fmt.Errorf("pod %s/%s: %w", claim.Namespace, reserved.Name, err),
			}, metrics.StatusFailed
		}
		if podObj.Spec.ServiceAccountName != "" {
			serviceAccount = podObj.Spec.ServiceAccountName
		}
	}

	var dnsEP *apis.PolicyEnforcementPointConfig
	if netParams.DNS != nil {
		dnsEP = netParams.DNS.EnforcementPoint
	}
	for _, ep := range []*apis.PolicyEnforcementPointConfig{netParams.PolicyEnforcementPoint, dnsEP} {
		if ep == nil || ep.Auth == nil || ep.Auth.Type != apis.PEPAuthTypePodCertificate {
			continue
		}
		if ep.Auth.PodCertificate == nil || ep.Auth.PodCertificate.SignerName == "" {
			return kubeletplugin.PrepareResult{
				Err: errors.New("podCertificate.signerName is required when auth.type is PodCertificate"),
			}, metrics.StatusFailed
		}
		if podObj == nil {
			return kubeletplugin.PrepareResult{
				Err: fmt.Errorf("pod %s/%s (uid %s) is required to validate PodCertificate volume", claim.Namespace, reserved.Name, podUID),
			}, metrics.StatusFailed
		}
		if err := auth.ValidatePodCertificateVolume(podObj, netParams.PodCertVolumeName, ep.Auth.PodCertificate.SignerName); err != nil {
			return kubeletplugin.PrepareResult{
				Err: fmt.Errorf("validate PodCertificate volume for pod %s/%s: %w", claim.Namespace, reserved.Name, err),
			}, metrics.StatusFailed
		}
	}

	identity := d.buildWorkloadIdentity(podUID, existing.SandboxID, reserved.Name, claim.Namespace, serviceAccount, netParams.Custom)
	paths, err := d.tunnel.EnsureListener(ctx, podUID, tunnel.ListenerConfig{
		Identity:               identity,
		PolicyEnforcementPoint: netParams.PolicyEnforcementPoint,
		DNSMode:                netParams.EffectiveDNSMode(),
		DNSEnforcementPoint:    dnsEP,
		PodCertVolumeName:      netParams.PodCertVolumeName,
		MaxConnections:         effectiveMaxConnections(netParams),
		IdleTimeoutSeconds:     effectiveIdleTimeoutSeconds(netParams),
		AllowLiteralIPs:        netParams.AllowLiteralIPs,
	})
	if err != nil {
		return kubeletplugin.PrepareResult{Err: fmt.Errorf("start agents.net listener for pod %s: %w", podUID, err)}, metrics.StatusFailed
	}

	resolvPath, err := writeHostTunResolvConf(paths.PodRootDir, claim.Namespace, netParams)
	if err != nil {
		if !existed {
			_ = d.tunnel.Remove(podUID)
		}
		return kubeletplugin.PrepareResult{Err: fmt.Errorf("prepare resolv.conf for pod %s: %w", podUID, err)}, metrics.StatusFailed
	}
	paths.ResolvConfPath = resolvPath

	caBundle, err := d.caMat.Materialize(ctx, netParams.CATrust, claim.Namespace, filepath.Join(paths.PodRootDir, "ca"))
	if err != nil {
		if !existed {
			_ = d.tunnel.Remove(podUID)
		}
		return kubeletplugin.PrepareResult{Err: fmt.Errorf("materialize Pod CA trust bundle for pod %s: %w", podUID, err)}, metrics.StatusFailed
	}

	shareID := ""
	if matchedResult.ShareID != nil {
		shareID = string(*matchedResult.ShareID)
	}
	podCfg := store.PodConfig{
		PodUID:            podUID,
		PodName:           reserved.Name,
		PodNamespace:      claim.Namespace,
		ServiceAccount:    serviceAccount,
		ClaimUID:          claim.UID,
		ClaimNamespace:    claim.Namespace,
		ClaimName:         claim.Name,
		DeviceName:        matchedResult.Device,
		PoolName:          matchedResult.Pool,
		ShareID:           shareID,
		SandboxID:         existing.SandboxID,
		ConfinedSandboxID: existing.ConfinedSandboxID,
		NetNS:             existing.NetNS,
		GuestIP:           existing.GuestIP,
		Parameters:        netParams,
		SocketPaths:       paths,
		CABundle:          caBundle,
		LastNRIActivity:   existing.LastNRIActivity,
	}
	if err := d.store.Upsert(podCfg); err != nil {
		if !existed && !errors.Is(err, store.ErrClaimConflict) {
			_ = d.tunnel.Remove(podUID)
		}
		return kubeletplugin.PrepareResult{Err: fmt.Errorf("checkpoint pod config for %s: %w", podUID, err)}, metrics.StatusFailed
	}

	// Return empty CDI devices: NRI CreateContainer injects mounts, CA bundles, and env in memory.
	return kubeletplugin.PrepareResult{}, metrics.StatusSuccess
}

// UnprepareResourceClaims tears down tunnel listeners, host socket/CA dirs, and checkpointed state.
func (d *Driver) UnprepareResourceClaims(_ context.Context, claims []kubeletplugin.NamespacedObject) (map[types.UID]error, error) {
	if len(claims) == 0 {
		return nil, nil
	}
	start := time.Now()
	defer func() {
		metrics.DRAPluginRequestsLatencySeconds.WithLabelValues(methodUnprepareResourceClaims).Observe(time.Since(start).Seconds())
	}()

	results := make(map[types.UID]error, len(claims))
	for _, claim := range claims {
		podCfg, ok := d.store.GetByClaimUID(claim.UID)
		if !ok {
			metrics.DRAPluginRequestsTotal.WithLabelValues(methodUnprepareResourceClaims, metrics.StatusNoop).Inc()
			results[claim.UID] = nil
			continue
		}
		var errs []error
		if d.ingress != nil {
			d.ingress.Revoke(podCfg.PodUID)
		}
		d.stopHostTun(podCfg.PodUID, true)
		if err := d.tunnel.Remove(podCfg.PodUID); err != nil {
			errs = append(errs, err)
		}
		if err := d.store.Delete(podCfg.PodUID); err != nil {
			errs = append(errs, err)
		} else if d.ingress != nil {
			// Now that podCfg is removed from the store (subsequent requests return 404),
			// clear the revoked marker so the ingress server's revoked map stays bounded.
			d.ingress.Allow(podCfg.PodUID)
		}
		err := errors.Join(errs...)
		if err != nil {
			metrics.DRAPluginRequestsTotal.WithLabelValues(methodUnprepareResourceClaims, metrics.StatusFailed).Inc()
		} else {
			metrics.DRAPluginRequestsTotal.WithLabelValues(methodUnprepareResourceClaims, metrics.StatusSuccess).Inc()
		}
		results[claim.UID] = err
	}
	return results, nil
}

// HandleError logs DRA background errors per kubeletplugin contract.
func (d *Driver) HandleError(ctx context.Context, err error, msg string) {
	if droppedErr, ok := errors.AsType[*resourceslice.DroppedFieldsError](err); ok {
		klog.ErrorS(droppedErr, "kube-apiserver dropped DRAConsumableCapacity fields from ResourceSlice; verify Kubernetes >= 1.36 or enable DRAConsumableCapacity feature gate",
			"driver", d.driverName, "node", d.nodeName)
	}
	runtime.HandleErrorWithContext(ctx, err, msg)
}

// WatchHealthStatus declines kubelet health RPCs when HealthService(false) is used.
func (d *Driver) WatchHealthStatus(_ context.Context, _ chan<- kubeletplugin.DeviceHealthReport) error {
	return kubeletplugin.ErrHealthNotSupported
}

// Synchronize runs on NRI startup and after every NRI reconnection. It inspects
// live running prepared Pods for missing agents.net plumbing or confinement
// (reporting any pod created while NRI was disconnected), restores per-Pod UDS
// and socketat loopback listeners, and reaps orphaned checkpoints.
func (d *Driver) Synchronize(ctx context.Context, pods []*nriapi.PodSandbox, containers []*nriapi.Container) ([]*nriapi.ContainerUpdate, error) {
	start := time.Now()
	defer func() {
		recordNRIMetric(methodSynchronize, metrics.StatusSuccess, start)
	}()

	// A sandbox with a running container is past RunPodSandbox and CreateContainer
	// and is not in teardown, so its agents.net plumbing and isolation must be present.
	runningBySandbox := make(map[string][]*nriapi.Container)
	for _, ctr := range containers {
		if ctr.GetState() == nriapi.ContainerState_CONTAINER_RUNNING {
			runningBySandbox[ctr.GetPodSandboxId()] = append(runningBySandbox[ctr.GetPodSandboxId()], ctr)
		}
	}

	livePods := make(map[types.UID]*nriapi.PodSandbox, len(pods))
	for _, pod := range pods {
		livePods[types.UID(pod.GetUid())] = pod
		if running := runningBySandbox[pod.GetId()]; len(running) > 0 {
			d.reportMissingPlumbing(pod, running)
		}
	}

	for _, uid := range d.store.ListPodUIDs() {
		cfg, ok := d.store.Get(uid)
		if !ok {
			continue
		}
		pod, isLive := livePods[uid]
		if !isLive {
			// Only reap entries whose sandbox previously ran (NetNS != "").
			// A freshly prepared Pod (NetNS == "") may not have reached RunPodSandbox yet.
			if cfg.NetNS == "" {
				continue
			}
			if d.ingress != nil {
				d.ingress.Revoke(uid)
			}
			d.stopHostTun(uid, true)
			_ = d.tunnel.Remove(uid)
			if err := d.store.Delete(uid); err == nil && d.ingress != nil {
				d.ingress.Allow(uid)
			}
			continue
		}
		ns := getNetworkNamespace(pod)

		maxConns := effectiveMaxConnections(cfg.Parameters)
		idleSecs := effectiveIdleTimeoutSeconds(cfg.Parameters)

		identity := d.buildWorkloadIdentity(
			uid,
			pod.GetId(),
			cfg.PodName,
			cfg.PodNamespace,
			cfg.ServiceAccount,
			cfg.Parameters.Custom,
		)
		var dnsEP *apis.PolicyEnforcementPointConfig
		if cfg.Parameters.DNS != nil {
			dnsEP = cfg.Parameters.DNS.EnforcementPoint
		}
		if _, err := d.tunnel.EnsureListener(ctx, uid, tunnel.ListenerConfig{
			Identity:               identity,
			PolicyEnforcementPoint: cfg.Parameters.PolicyEnforcementPoint,
			DNSMode:                cfg.Parameters.EffectiveDNSMode(),
			DNSEnforcementPoint:    dnsEP,
			PodCertVolumeName:      cfg.Parameters.PodCertVolumeName,
			MaxConnections:         maxConns,
			IdleTimeoutSeconds:     idleSecs,
			AllowLiteralIPs:        cfg.Parameters.AllowLiteralIPs,
		}); err != nil {
			klog.ErrorS(err, "failed to restore agents.net listener during Synchronize", "podUID", uid)
			_ = d.store.UpdateConfinedSandbox(uid, "")
			continue
		}

		if ns == "" {
			klog.ErrorS(nil, "live prepared Pod has no network namespace during Synchronize; revoking tunnel",
				"pod", klog.KRef(pod.GetNamespace(), pod.GetName()), "podUID", uid)
			d.stopHostTun(uid, false)
			d.tunnel.Revoke(uid)
			if d.ingress != nil {
				d.ingress.Revoke(uid)
			}
			_ = d.store.UpdateConfinedSandbox(uid, "")
			continue
		}

		if err := d.enforcePodConfinement(pod, cfg, ns, true); err != nil {
			klog.ErrorS(err, "failed to enforce Pod confinement during Synchronize; revoking tunnel",
				"pod", klog.KRef(pod.GetNamespace(), pod.GetName()), "podUID", uid)
			d.stopHostTun(uid, false)
			d.tunnel.Revoke(uid)
			if d.ingress != nil {
				d.ingress.Revoke(uid)
			}
			_ = d.store.UpdateConfinedSandbox(uid, "")
			continue
		}

		// Record SandboxID, NetNS, and verified (dev, ino) only after confinement succeeds.
		_ = d.store.UpdateSandbox(uid, pod.GetId(), ns, time.Time{})
		if dev, ino, statErr := socketat.StatNonHostNSPath(ns); statErr == nil {
			_ = d.store.UpdateNetNSIdentity(uid, dev, ino)
		}

		if !d.hasHostTun(uid) {
			preserveNICReturn := !isL2VethRuntime(pod.GetRuntimeHandler()) &&
				cfg.Parameters.ConfinementMode == apis.ConfinementModeNetworkPolicyDenyAll &&
				cfg.Parameters.EffectiveNICBlockMode() == apis.NICBlockModeDisabled
			guestIP, err := d.startHostTun(uid, ns, pod.GetRuntimeHandler(), pod.GetIps(), cfg.SocketPaths.PodRootDir, cfg.SocketPaths.EgressSocketPath, maxConns, idleSecs, cfg.Parameters.AllowLiteralIPs, preserveNICReturn, cfg.Parameters.EffectiveDNSMode())
			if err != nil {
				klog.ErrorS(err, "failed to restore kube-netstack attachment during Synchronize; revoking tunnel",
					"pod", klog.KRef(pod.GetNamespace(), pod.GetName()), "podUID", uid)
				d.tunnel.Revoke(uid)
				if d.ingress != nil {
					d.ingress.Revoke(uid)
				}
				_ = d.store.UpdateConfinedSandbox(uid, "")
				continue
			}
			if guestIP != "" && guestIP != cfg.GuestIP {
				_ = d.store.UpdateGuestIP(uid, guestIP)
			}
		}

		if err := d.store.UpdateConfinedSandbox(uid, pod.GetId()); err != nil {
			klog.ErrorS(err, "failed to record confined sandbox during Synchronize",
				"pod", klog.KRef(pod.GetNamespace(), pod.GetName()), "podUID", uid)
		}
	}

	// Mark NRI ready only after Synchronize has reconciled live Pods and
	// restored listeners so DRA registration and PrepareResourceClaims cannot
	// race ahead of the runtime's initial NRI synchronization.
	d.nriMu.Lock()
	d.nriSyncSucceeded = true
	d.nriConnected.Store(true)
	d.nriMu.Unlock()

	return nil, nil
}

// reportMissingPlumbing detects running prepared Pods whose sandbox or
// containers were created while dra-agents-net was not connected to the
// container runtime (for example after SIGKILL, panic, or runtime restart).
// Because kubelet does not call NodePrepareResources again for an already
// prepared claim, dra-agents-net cannot retroactively attach missing container
// mounts; instead it surfaces the gap via a Pod Warning event, an error log,
// and dra_agents_net_pods_missing_plumbing_total.
func (d *Driver) reportMissingPlumbing(pod *nriapi.PodSandbox, runningCtrs []*nriapi.Container) {
	cfg, ok := d.store.Get(types.UID(pod.GetUid()))
	if !ok {
		return
	}

	var missing []string

	// 1. Verify live network namespace isolation.
	ns := getNetworkNamespace(pod)
	if ns == "" {
		missing = append(missing, "pod-netns")
	} else {
		mode := cfg.Parameters.ConfinementMode
		if mode == "" {
			mode = apis.ConfinementModePodNetworkIsolated
		}
		switch mode {
		case apis.ConfinementModePodNetworkIsolated:
			if err := d.netns.VerifyLoopbackOnly(ns, true); err != nil {
				missing = append(missing, "loopback-only-netns")
			}
		case apis.ConfinementModeNetworkPolicyDenyAll:
			if !isL2VethRuntime(pod.GetRuntimeHandler()) && cfg.Parameters.EffectiveNICBlockMode() == apis.NICBlockModeDropAll {
				hasRoutes, err := d.netns.HasNonLoopbackRoutes(ns)
				if err != nil {
					klog.ErrorS(err, "failed to inspect Pod routes during Synchronize",
						"pod", klog.KRef(pod.GetNamespace(), pod.GetName()), "podUID", pod.GetUid())
				} else if hasRoutes {
					missing = append(missing, "non-loopback-routes-unflushed")
				}
				blocked, err := d.netns.VerifyNonLoopbackNICsBlocked(ns, true)
				if err != nil {
					klog.ErrorS(err, "failed to inspect Pod tc NIC drop filters during Synchronize",
						"pod", klog.KRef(pod.GetNamespace(), pod.GetName()), "podUID", pod.GetUid())
				} else if !blocked {
					missing = append(missing, "non-loopback-nics-unblocked")
				}
			}
		}
	}

	// 2. Verify required NRI container mounts on running containers.
	if cfg.SocketPaths.ResolvConfPath != "" {
		for _, ctr := range runningCtrs {
			if !containerHasMountSource(ctr, containerResolvConfPath, cfg.SocketPaths.ResolvConfPath) {
				missing = append(missing, "host-tun-resolv-conf")
				break
			}
		}
	}

	if cfg.CABundle.MergedHostPath != "" && cfg.Parameters.CATrust != nil && cfg.Parameters.CATrust.Mode != apis.CATrustModeNone {
		for _, ctr := range runningCtrs {
			if !containerHasMount(ctr, catrust.ContainerCABundlePath) {
				missing = append(missing, "ca-bundle-mount")
				break
			}
		}
	}

	if len(missing) == 0 {
		return
	}
	slices.Sort(missing)
	metrics.PodsMissingPlumbingTotal.Inc()
	klog.ErrorS(nil, "Pod runs without required agents.net plumbing or isolation",
		"pod", klog.KRef(pod.GetNamespace(), pod.GetName()),
		"podUID", pod.GetUid(),
		"missing", missing,
	)
	if d.eventRecorder != nil {
		d.eventRecorder.Eventf(podObjectRef(pod), corev1.EventTypeWarning, eventReasonPlumbingMissing,
			"pod %s/%s runs without required agents.net plumbing or isolation (%s): its sandbox was created while dra-agents-net was not connected to the container runtime. Delete the pod to recreate it with agents.net isolation.",
			pod.GetNamespace(), pod.GetName(), strings.Join(missing, ", "))
	}
}

func containerHasMount(ctr *nriapi.Container, destination string) bool {
	return containerHasMountSource(ctr, destination, "")
}

func containerHasMountSource(ctr *nriapi.Container, destination, source string) bool {
	for _, m := range ctr.GetMounts() {
		if m.GetDestination() == destination && (source == "" || m.GetSource() == source) {
			return true
		}
	}
	return false
}

func podObjectRef(pod *nriapi.PodSandbox) *corev1.ObjectReference {
	return &corev1.ObjectReference{
		Kind:       "Pod",
		APIVersion: "v1",
		Namespace:  pod.GetNamespace(),
		Name:       pod.GetName(),
		UID:        types.UID(pod.GetUid()),
	}
}

func (d *Driver) enforcePodConfinement(pod *nriapi.PodSandbox, cfg store.PodConfig, ns string, allowExistingHostTun bool) error {
	mode := cfg.Parameters.ConfinementMode
	if mode == "" {
		mode = apis.ConfinementModePodNetworkIsolated
	}

	runtimeHandler := pod.GetRuntimeHandler()
	switch mode {
	case apis.ConfinementModePodNetworkIsolated:
		if err := d.netns.VerifyLoopbackOnly(ns, allowExistingHostTun); err != nil {
			return fmt.Errorf("PodNetworkIsolated check failed for pod %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
		}
	case apis.ConfinementModeNetworkPolicyDenyAll:
		// Under nicBlockMode=Disabled, defer eth0 isolation to CNI NetworkPolicy
		// so host-to-Pod kubelet probes and CNI drop visibility keep working.
		// For L2 veth runtimes (gVisor runsc), startL2VethHostTun verifies a single
		// veth interface and severs host kernel routing by moving the host peer.
		if !isL2VethRuntime(runtimeHandler) && cfg.Parameters.EffectiveNICBlockMode() == apis.NICBlockModeDropAll {
			if err := d.netns.FlushNonLoopbackRoutes(ns); err != nil {
				return fmt.Errorf("NetworkPolicyDenyAll route flush failed for pod %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
			}
			if err := d.netns.BlockNonLoopbackNICs(ns, true); err != nil {
				return fmt.Errorf("NetworkPolicyDenyAll tc NIC blocking failed for pod %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
			}
		}
	default:
		return fmt.Errorf("unsupported confinementMode %q for pod %s/%s", mode, pod.GetNamespace(), pod.GetName())
	}
	return nil
}

// RunPodSandbox runs synchronously once per Pod before any container starts.
// For standard containers it confines the Pod netns (verifying loopback-only or
// flushing routes and blocking non-loopback NICs) and injects a persistent tun0
// handed to kube-netstack. For L2 runtimes such as gVisor runsc, it moves the
// host veth peer into an empty isolated netns and hands an AF_PACKET descriptor
// to kube-netstack so unmodified workloads route through the same pipeline.
func (d *Driver) RunPodSandbox(ctx context.Context, pod *nriapi.PodSandbox) error {
	start := time.Now()
	status := metrics.StatusNoop
	defer func() {
		recordNRIMetric(methodRunPodSandbox, status, start)
	}()

	podUID := types.UID(pod.GetUid())
	cfg, ok := d.store.Get(podUID)
	if !ok {
		if err := d.rejectUnpreparedAgentsNetPod(ctx, pod); err != nil {
			status = metrics.StatusFailed
			return err
		}
		return nil
	}

	ns := getNetworkNamespace(pod)
	if ns == "" {
		status = metrics.StatusFailed
		return fmt.Errorf("dra-agents-net forbids hostNetwork pods (%s/%s)", pod.GetNamespace(), pod.GetName())
	}

	if err := d.enforcePodConfinement(pod, cfg, ns, cfg.NetNS == ns); err != nil {
		status = metrics.StatusFailed
		return err
	}

	// Re-arm the tunnel before startHostTun so ServeEgress can admit flows once
	// attached, and re-revoke on any failure. Ingress is only re-allowed after
	// confinement and store updates succeed.
	d.tunnel.Rearm(podUID)

	runtimeHandler := pod.GetRuntimeHandler()
	mode := cfg.Parameters.ConfinementMode
	if mode == "" {
		mode = apis.ConfinementModePodNetworkIsolated
	}
	maxConns := effectiveMaxConnections(cfg.Parameters)
	idleSecs := effectiveIdleTimeoutSeconds(cfg.Parameters)
	preserveNICReturn := !isL2VethRuntime(runtimeHandler) &&
		mode == apis.ConfinementModeNetworkPolicyDenyAll &&
		cfg.Parameters.EffectiveNICBlockMode() == apis.NICBlockModeDisabled
	guestIP, err := d.startHostTun(podUID, ns, runtimeHandler, pod.GetIps(), cfg.SocketPaths.PodRootDir, cfg.SocketPaths.EgressSocketPath, maxConns, idleSecs, cfg.Parameters.AllowLiteralIPs, preserveNICReturn, cfg.Parameters.EffectiveDNSMode())
	if err != nil {
		d.tunnel.Revoke(podUID)
		status = metrics.StatusFailed
		return fmt.Errorf("start kube-netstack in pod %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
	}

	if err := d.store.UpdateSandbox(podUID, pod.GetId(), ns, d.clock.Now().UTC()); err != nil {
		d.stopHostTun(podUID, false)
		d.tunnel.Revoke(podUID)
		status = metrics.StatusFailed
		return fmt.Errorf("record pod netns: %w", err)
	}
	if err := d.store.UpdateConfinedSandbox(podUID, pod.GetId()); err != nil {
		d.stopHostTun(podUID, false)
		d.tunnel.Revoke(podUID)
		status = metrics.StatusFailed
		return fmt.Errorf("record confined pod sandbox: %w", err)
	}
	if guestIP != "" {
		if err := d.store.UpdateGuestIP(podUID, guestIP); err != nil {
			d.stopHostTun(podUID, false)
			d.tunnel.Revoke(podUID)
			status = metrics.StatusFailed
			return fmt.Errorf("record pod guest IP: %w", err)
		}
		cfg.GuestIP = guestIP
	}
	if dev, ino, statErr := socketat.StatNonHostNSPath(ns); statErr == nil {
		_ = d.store.UpdateNetNSIdentity(podUID, dev, ino)
	}
	if d.ingress != nil {
		d.ingress.Allow(podUID)
	}
	cfg.SandboxID = pod.GetId()
	cfg.ConfinedSandboxID = pod.GetId()
	cfg.NetNS = ns

	_ = d.store.UpdateIdentity(podUID, pod.GetName(), pod.GetNamespace(), cfg.ServiceAccount)
	d.tunnel.UpdateIdentity(podUID, d.buildWorkloadIdentity(podUID, cfg.SandboxID, pod.GetName(), pod.GetNamespace(), cfg.ServiceAccount, cfg.Parameters.Custom), false)

	d.reportResourceClaimDeviceStatusAsync(cfg, true)
	status = metrics.StatusSuccess
	return nil
}

// CreateContainer runs per container in the Pod and injects /etc/resolv.conf,
// materialized Pod CA certificates, and non-clobbering CA/ingress env vars via
// ContainerAdjustment with zero CDI files.
func (d *Driver) CreateContainer(ctx context.Context, pod *nriapi.PodSandbox, ctr *nriapi.Container) (*nriapi.ContainerAdjustment, []*nriapi.ContainerUpdate, error) {
	start := time.Now()
	status := metrics.StatusNoop
	defer func() {
		recordNRIMetric(methodCreateContainer, status, start)
	}()

	podUID := types.UID(pod.GetUid())
	cfg, ok := d.store.Get(podUID)
	if !ok {
		if err := d.rejectUnpreparedAgentsNetPod(ctx, pod); err != nil {
			status = metrics.StatusFailed
			return nil, nil, err
		}
		return nil, nil, nil
	}

	if cfg.ConfinedSandboxID == "" || cfg.ConfinedSandboxID != pod.GetId() || !d.hasHostTun(podUID) {
		status = metrics.StatusFailed
		return nil, nil, fmt.Errorf("refusing to start container %q in unconfined sandbox %q for pod %s/%s",
			ctr.GetName(), pod.GetId(), pod.GetNamespace(), pod.GetName())
	}

	if err := d.validateCreateContainerSecurity(ctx, pod, ctr); err != nil {
		status = metrics.StatusFailed
		return nil, nil, err
	}

	d.store.TouchNRIActivity(podUID, d.clock.Now().UTC())

	adj := &nriapi.ContainerAdjustment{}
	changed := false
	desiredEnv := make(map[string]string)

	bindMountOpts := []string{"rbind", "ro", "nosuid", "nodev", "noexec"}

	if cfg.SocketPaths.ResolvConfPath != "" {
		changed = true
		adj.RemoveMount(containerResolvConfPath)
		adj.AddMount(&nriapi.Mount{
			Destination: containerResolvConfPath,
			Source:      cfg.SocketPaths.ResolvConfPath,
			Type:        "bind",
			Options:     slices.Clone(bindMountOpts),
		})
	}

	if len(cfg.Parameters.IngressPorts) > 0 {
		desiredEnv["AGENT_INGRESS_PORT"] = strconv.FormatInt(int64(cfg.Parameters.IngressPorts[0].Port), 10)
	}

	// Inject materialized Pod CA bundles into every container in the Pod.
	if cfg.CABundle.MergedHostPath != "" && cfg.Parameters.CATrust != nil && cfg.Parameters.CATrust.Mode != apis.CATrustModeNone {
		changed = true
		adj.RemoveMount(catrust.ContainerCABundlePath)
		adj.AddMount(&nriapi.Mount{
			Destination: catrust.ContainerCABundlePath,
			Source:      cfg.CABundle.MergedHostPath,
			Type:        "bind",
			Options:     slices.Clone(bindMountOpts),
		})
		if cfg.CABundle.ExtraHostPath != "" {
			adj.RemoveMount(catrust.ContainerExtraCAPath)
			adj.AddMount(&nriapi.Mount{
				Destination: catrust.ContainerExtraCAPath,
				Source:      cfg.CABundle.ExtraHostPath,
				Type:        "bind",
				Options:     slices.Clone(bindMountOpts),
			})
		}
		caMode := cfg.Parameters.CATrust.Mode
		if caMode == "" || caMode == apis.CATrustModeInjectEnv {
			maps.Copy(desiredEnv, catrust.EnvVars(catrust.ContainerCABundlePath, catrust.ContainerExtraCAPath))
		}
	}

	for _, entry := range mergeNonClobberingEnv(ctr.GetEnv(), desiredEnv) {
		changed = true
		adj.AddEnv(entry.key, entry.value)
	}

	status = metrics.StatusSuccess
	if !changed {
		return nil, nil, nil
	}
	return adj, nil, nil
}

// validateCreateContainerSecurity checks the attested Kubernetes Pod spec for
// privileged containers or forbidden CAP_NET_ADMIN / CAP_NET_RAW capabilities
// (including ephemeral containers added after PrepareResourceClaims). NRI v0.12.5
// does not expose Linux capability sets on nriapi.LinuxContainer.
func (d *Driver) validateCreateContainerSecurity(ctx context.Context, pod *nriapi.PodSandbox, ctr *nriapi.Container) error {
	podUID := types.UID(pod.GetUid())
	ctrName := ctr.GetName()
	if ctrName == "" {
		if d.kubeClient != nil {
			return fmt.Errorf("pod %s/%s: refusing to start unnamed container without security validation", pod.GetNamespace(), pod.GetName())
		}
		return nil
	}
	podObj := d.lookupPod(pod.GetNamespace(), pod.GetName())
	if podObj != nil && podObj.UID != podUID {
		podObj = nil
	}
	sc, found := findContainerSecurityContext(podObj, ctrName)
	if !found && d.kubeClient != nil && pod.GetNamespace() != "" && pod.GetName() != "" {
		fetched, err := d.kubeClient.CoreV1().Pods(pod.GetNamespace()).Get(ctx, pod.GetName(), metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				return fmt.Errorf("lookup pod %s/%s to validate container %q capabilities: %w", pod.GetNamespace(), pod.GetName(), ctrName, err)
			}
		} else if fetched.UID == podUID {
			sc, found = findContainerSecurityContext(fetched, ctrName)
		}
	}
	if !found {
		if d.kubeClient != nil {
			return fmt.Errorf("pod %s/%s: container %q not found in attested Pod spec (uid %s); refusing to start unvalidated container", pod.GetNamespace(), pod.GetName(), ctrName, podUID)
		}
		return nil
	}
	if err := validateContainerSecurityContext(ctrName, sc); err != nil {
		return fmt.Errorf("pod %s/%s: %w", pod.GetNamespace(), pod.GetName(), err)
	}
	return nil
}

const staticPodConfigSourceAnnotation = "kubernetes.io/config.source"

// rejectUnpreparedAgentsNetPod fails closed in NRI hooks when a Pod UID is not
// in the prepared store yet references a dra-agents-net ResourceClaim. Kubelet
// calls NodePrepareResources once per ResourceClaim UID, so a second Pod sharing
// the same ResourceClaim via resourceClaimName reaches RunPodSandbox without
// triggering PrepareResourceClaims.
func (d *Driver) rejectUnpreparedAgentsNetPod(ctx context.Context, pod *nriapi.PodSandbox) error {
	if pod == nil || pod.GetNamespace() == "" || pod.GetName() == "" {
		return nil
	}
	if pod.GetAnnotations()[staticPodConfigSourceAnnotation] == "file" {
		return nil
	}

	podUID := types.UID(pod.GetUid())
	podObj := d.lookupPod(pod.GetNamespace(), pod.GetName())
	fromCache := podObj != nil && (podUID == "" || podObj.UID == podUID)
	if !fromCache {
		if d.kubeClient == nil {
			return nil
		}
		getCtx, cancel := withDefaultLookupTimeout(ctx)
		fetched, err := d.kubeClient.CoreV1().Pods(pod.GetNamespace()).Get(getCtx, pod.GetName(), metav1.GetOptions{})
		cancel()
		if err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("lookup pod %s/%s to verify ResourceClaims: %w", pod.GetNamespace(), pod.GetName(), err)
		}
		if podUID != "" && fetched.UID != podUID {
			return nil
		}
		podObj = fetched
	}

	claimNames, hasPendingTemplates := podReferencedClaimNames(podObj)
	needRefresh := fromCache && (hasPendingTemplates || podMayUseExtendedResourceClaims(podObj))
	if needRefresh && d.kubeClient != nil {
		getCtx, cancel := withDefaultLookupTimeout(ctx)
		fetched, err := d.kubeClient.CoreV1().Pods(pod.GetNamespace()).Get(getCtx, pod.GetName(), metav1.GetOptions{})
		cancel()
		if err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("refresh pod %s/%s to verify ResourceClaims: %w", pod.GetNamespace(), pod.GetName(), err)
		}
		if podUID != "" && fetched.UID != podUID {
			return nil
		}
		podObj = fetched
		claimNames, hasPendingTemplates = podReferencedClaimNames(podObj)
	}
	if hasPendingTemplates {
		err := fmt.Errorf("pod %s/%s (uid %s) has unresolved ResourceClaimTemplate references; refusing to start unconfined sandbox",
			podObj.Namespace, podObj.Name, podUID)
		d.recordUnpreparedPodRejection(pod, err)
		return err
	}
	if len(claimNames) == 0 {
		return nil
	}

	for _, claimName := range claimNames {
		if existing, ok := d.store.GetByClaimName(podObj.Namespace, claimName); ok && existing.PodUID != podUID {
			err := fmt.Errorf("dra-agents-net claim %s/%s is already bound to pod %s/%s (uid %s); dra-agents-net supports one pod per ResourceClaim (use ResourceClaimTemplate)",
				podObj.Namespace, claimName, existing.PodNamespace, existing.PodName, existing.PodUID)
			d.recordUnpreparedPodRejection(pod, err)
			return err
		}
		if d.kubeClient == nil {
			continue
		}
		getCtx, cancel := withDefaultLookupTimeout(ctx)
		claim, err := d.kubeClient.ResourceV1().ResourceClaims(podObj.Namespace).Get(getCtx, claimName, metav1.GetOptions{})
		cancel()
		if err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return fmt.Errorf("verify ResourceClaim %s/%s for pod %s/%s: %w", podObj.Namespace, claimName, podObj.Namespace, podObj.Name, err)
		}
		if !d.claimTargetsDriver(claim) {
			continue
		}
		var rejErr error
		if len(claim.Status.ReservedFor) > 1 {
			rejErr = fmt.Errorf("dra-agents-net claim %s/%s is reserved for %d pods and not prepared for pod %s/%s (uid %s); dra-agents-net supports one pod per ResourceClaim (use ResourceClaimTemplate)",
				claim.Namespace, claim.Name, len(claim.Status.ReservedFor), podObj.Namespace, podObj.Name, podUID)
		} else {
			rejErr = fmt.Errorf("dra-agents-net claim %s/%s was not prepared for pod %s/%s (uid %s); refusing to start unconfined sandbox",
				claim.Namespace, claim.Name, podObj.Namespace, podObj.Name, podUID)
		}
		d.recordUnpreparedPodRejection(pod, rejErr)
		return rejErr
	}
	return nil
}

func withDefaultLookupTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, 5*time.Second)
}

func (d *Driver) recordUnpreparedPodRejection(pod *nriapi.PodSandbox, err error) {
	klog.ErrorS(err, "refusing to start unconfined sandbox referencing dra-agents-net claim",
		"pod", klog.KRef(pod.GetNamespace(), pod.GetName()), "podUID", pod.GetUid())
	if d.eventRecorder != nil {
		d.eventRecorder.Eventf(podObjectRef(pod), corev1.EventTypeWarning, eventReasonPrepareFailed,
			"refusing to start pod %s/%s: %s", pod.GetNamespace(), pod.GetName(), sanitizeEventError(err))
	}
}

func podMayUseExtendedResourceClaims(pod *corev1.Pod) bool {
	if pod == nil || pod.Status.ExtendedResourceClaimStatus != nil {
		return false
	}
	hasExt := func(rl corev1.ResourceList) bool {
		for name := range rl {
			if strings.Contains(string(name), "/") {
				return true
			}
		}
		return false
	}
	for i := range pod.Spec.Containers {
		if hasExt(pod.Spec.Containers[i].Resources.Requests) || hasExt(pod.Spec.Containers[i].Resources.Limits) {
			return true
		}
	}
	for i := range pod.Spec.InitContainers {
		if hasExt(pod.Spec.InitContainers[i].Resources.Requests) || hasExt(pod.Spec.InitContainers[i].Resources.Limits) {
			return true
		}
	}
	return false
}

func podReferencedClaimNames(pod *corev1.Pod) ([]string, bool) {
	if pod == nil {
		return nil, false
	}
	seen := make(map[string]struct{})
	var names []string
	add := func(name string) {
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}

	statusByPodClaim := make(map[string]string, len(pod.Status.ResourceClaimStatuses))
	for i := range pod.Status.ResourceClaimStatuses {
		rcs := &pod.Status.ResourceClaimStatuses[i]
		if rcs.ResourceClaimName != nil && *rcs.ResourceClaimName != "" {
			statusByPodClaim[rcs.Name] = *rcs.ResourceClaimName
			add(*rcs.ResourceClaimName)
		}
	}

	hasPendingTemplates := false
	for i := range pod.Spec.ResourceClaims {
		rc := &pod.Spec.ResourceClaims[i]
		if rc.ResourceClaimName != nil && *rc.ResourceClaimName != "" {
			add(*rc.ResourceClaimName)
		}
		if rc.ResourceClaimTemplateName != nil && *rc.ResourceClaimTemplateName != "" {
			if resolved := statusByPodClaim[rc.Name]; resolved != "" {
				add(resolved)
			} else {
				hasPendingTemplates = true
			}
		}
	}
	if pod.Status.ExtendedResourceClaimStatus != nil && pod.Status.ExtendedResourceClaimStatus.ResourceClaimName != "" {
		add(pod.Status.ExtendedResourceClaimStatus.ResourceClaimName)
	}
	return names, hasPendingTemplates
}

func (d *Driver) claimTargetsDriver(claim *resourceapi.ResourceClaim) bool {
	if claim == nil {
		return false
	}
	if claim.Status.Allocation != nil {
		for i := range claim.Status.Allocation.Devices.Results {
			if claim.Status.Allocation.Devices.Results[i].Driver == d.driverName {
				return true
			}
		}
		for i := range claim.Status.Allocation.Devices.Config {
			cfg := &claim.Status.Allocation.Devices.Config[i]
			if cfg.Opaque != nil && cfg.Opaque.Driver == d.driverName {
				return true
			}
		}
	}
	for i := range claim.Spec.Devices.Config {
		cfg := &claim.Spec.Devices.Config[i]
		if cfg.Opaque != nil && cfg.Opaque.Driver == d.driverName {
			return true
		}
	}
	return false
}

// StopPodSandbox immediately revokes the current sandbox's listeners and closes all active tunnels.
// Stale events for a superseded PodSandbox ID are ignored so delayed runtime GC never disrupts a
// newly created replacement sandbox sharing the same Pod UID.
func (d *Driver) StopPodSandbox(_ context.Context, pod *nriapi.PodSandbox) error {
	start := time.Now()
	status := metrics.StatusNoop
	defer func() {
		recordNRIMetric(methodStopPodSandbox, status, start)
	}()

	podUID := types.UID(pod.GetUid())
	cfg, ok := d.store.Get(podUID)
	if !ok {
		return nil
	}
	if cfg.SandboxID != "" && pod.GetId() != "" && pod.GetId() != cfg.SandboxID {
		return nil
	}
	if d.ingress != nil {
		d.ingress.Revoke(podUID)
	}
	d.stopHostTun(podUID, false)
	d.tunnel.Revoke(podUID)
	_ = d.store.UpdateConfinedSandbox(podUID, "")
	d.reportResourceClaimDeviceStatusAsync(cfg, false)
	status = metrics.StatusSuccess
	return nil
}

// RemovePodSandbox detaches sandbox-scoped resources (HostTun engines, socketat
// loopback listeners, and NetNS) for the matching PodSandbox ID while keeping
// DRA-owned state (store checkpoint, egress.sock, and CA bundles) intact until
// UnprepareResourceClaims runs. Preserving DRA-owned state ensures kubelet
// PodSandbox retries retain full confinement and plumbing.
func (d *Driver) RemovePodSandbox(_ context.Context, pod *nriapi.PodSandbox) error {
	start := time.Now()
	status := metrics.StatusNoop
	defer func() {
		recordNRIMetric(methodRemovePodSandbox, status, start)
	}()

	podUID := types.UID(pod.GetUid())
	cfg, ok := d.store.Get(podUID)
	if !ok {
		return nil
	}
	if cfg.SandboxID != "" && pod.GetId() != "" && pod.GetId() != cfg.SandboxID {
		return nil
	}
	if d.ingress != nil {
		d.ingress.Revoke(podUID)
	}
	d.stopHostTun(podUID, true)
	d.tunnel.Revoke(podUID)
	if err := d.store.UpdateSandbox(podUID, "", "", time.Time{}); err != nil {
		status = metrics.StatusFailed
		return err
	}
	_ = d.store.UpdateGuestIP(podUID, "")
	status = metrics.StatusSuccess
	return nil
}

func recordNRIMetric(method, status string, start time.Time) {
	metrics.NRIPluginRequestsTotal.WithLabelValues(method, status).Inc()
	metrics.NRIPluginRequestsLatencySeconds.WithLabelValues(method, status).Observe(time.Since(start).Seconds())
}

func (d *Driver) buildWorkloadIdentity(
	podUID types.UID,
	sandboxID, podName, namespace, sa string,
	custom map[string]string,
) auth.WorkloadIdentity {
	return auth.WorkloadIdentity{
		Namespace:      namespace,
		PodName:        podName,
		PodUID:         podUID,
		SandboxID:      sandboxID,
		ServiceAccount: sa,
		NodeName:       d.nodeName,
		Custom:         custom,
	}
}

func (d *Driver) reportResourceClaimDeviceStatusAsync(cfg store.PodConfig, ready bool) {
	if d.kubeClient == nil || cfg.ClaimNamespace == "" || cfg.ClaimName == "" {
		return
	}
	d.statusWG.Go(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		cond := metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionTrue,
			Reason:             "AgentsNetPrepared",
			Message:            "agents.net listener prepared for Pod",
			LastTransitionTime: metav1.Now(),
		}
		if !ready {
			cond.Status = metav1.ConditionFalse
			cond.Reason = "AgentsNetRevoked"
			cond.Message = "agents.net listener revoked after PodSandbox stop"
		}

		devStatus := apis.DeviceStatus{
			APIVersion: apis.DeviceStatusAPIVersion,
			Kind:       apis.DeviceStatusKind,
			NodeName:   d.nodeName,
			PodUID:     string(cfg.PodUID),
			SandboxID:  cfg.SandboxID,
		}
		if ready && len(cfg.Parameters.IngressPorts) > 0 {
			if endpoint := d.resolveIngressEndpoint(); endpoint != "" {
				ports := make([]apis.IngressPort, len(cfg.Parameters.IngressPorts))
				for i, p := range cfg.Parameters.IngressPorts {
					proto := p.Protocol
					if proto == "" {
						proto = apis.IngressProtocolTCP
					}
					ports[i] = apis.IngressPort{Port: p.Port, EndPort: p.EndPort, Protocol: proto}
				}
				devStatus.Ingress = &apis.IngressStatus{
					Endpoint:   endpoint,
					Protocol:   apis.IngressTunnelProtocolHTTPConnect,
					Target:     string(cfg.PodUID),
					TLS:        d.ingressTLS,
					ServerName: d.ingressServerName,
					Ports:      ports,
				}
			}
		}
		dataBytes, err := json.Marshal(devStatus)
		if err != nil {
			klog.ErrorS(err, "marshal ResourceClaim.status.devices data", "claim", cfg.ClaimNamespace+"/"+cfg.ClaimName)
			return
		}

		entry := resourceapi.AllocatedDeviceStatus{
			Driver:     d.driverName,
			Pool:       cfg.PoolName,
			Device:     cfg.DeviceName,
			Conditions: []metav1.Condition{cond},
			Data:       &k8sruntime.RawExtension{Raw: dataBytes},
		}
		if cfg.ShareID != "" {
			shareID := cfg.ShareID
			entry.ShareID = &shareID
		}

		err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
			// Guard against delayed status writes overwriting newer lifecycle state:
			// - Delayed revoke (!ready) must not overwrite a newer SandboxID.
			// - Delayed ready must not overwrite a subsequent Stop/Remove/Unprepare.
			if cfg.SandboxID != "" {
				cur, ok := d.store.Get(cfg.PodUID)
				if !ready {
					if ok && cur.SandboxID != "" && cur.SandboxID != cfg.SandboxID {
						return nil
					}
				} else {
					if !ok || cur.SandboxID != cfg.SandboxID || cur.ConfinedSandboxID != cfg.SandboxID {
						return nil
					}
				}
			}

			claim, err := d.kubeClient.ResourceV1().ResourceClaims(cfg.ClaimNamespace).Get(ctx, cfg.ClaimName, metav1.GetOptions{})
			if err != nil {
				return err
			}
			if cfg.ClaimUID != "" && claim.UID != cfg.ClaimUID {
				klog.V(2).InfoS("skipping ResourceClaim.status.devices update: claim UID changed",
					"claim", cfg.ClaimNamespace+"/"+cfg.ClaimName,
					"expectedUID", cfg.ClaimUID,
					"actualUID", claim.UID)
				return nil
			}
			updated := claim.DeepCopy()
			replaced := false
			for i := range updated.Status.Devices {
				existing := &updated.Status.Devices[i]
				if existing.Driver == entry.Driver && existing.Pool == entry.Pool && existing.Device == entry.Device && sameShareID(existing.ShareID, entry.ShareID) {
					updated.Status.Devices[i] = entry
					replaced = true
					break
				}
			}
			if !replaced {
				updated.Status.Devices = append(updated.Status.Devices, entry)
			}
			_, err = d.kubeClient.ResourceV1().ResourceClaims(cfg.ClaimNamespace).UpdateStatus(ctx, updated, metav1.UpdateOptions{})
			return err
		})
		if err != nil {
			klog.ErrorS(err, "failed to update ResourceClaim.status.devices", "claim", cfg.ClaimNamespace+"/"+cfg.ClaimName)
		}
	})
}

func sameShareID(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func getNetworkNamespace(pod *nriapi.PodSandbox) string {
	if pod == nil || pod.Linux == nil {
		return ""
	}
	for _, ns := range pod.Linux.Namespaces {
		if ns.Type == "network" {
			return ns.Path
		}
	}
	return ""
}

type envEntry struct {
	key   string
	value string
}

func mergeNonClobberingEnv(existing []string, desired map[string]string) []envEntry {
	present := make(map[string]struct{}, len(existing))
	for _, kv := range existing {
		if k, _, ok := strings.Cut(kv, "="); ok {
			present[k] = struct{}{}
		}
	}
	keys := make([]string, 0, len(desired))
	for k := range desired {
		if _, ok := present[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	out := make([]envEntry, 0, len(keys))
	for _, k := range keys {
		out = append(out, envEntry{key: k, value: desired[k]})
	}
	return out
}
