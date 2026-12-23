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

// Package gateway implements a stateless Kubernetes ingress gateway for
// dra.agents.net. It watches resource.k8s.io/v1 ResourceClaims, extracts the
// structured dra.agents.net/v1alpha1 DeviceStatus.Ingress endpoint published in
// ResourceClaim.status.devices[].data, and reverse-proxies inbound HTTP traffic
// over HTTP/1.1 CONNECT tunnels to the target node's dra-agents-net ingress
// bridge without relying on Pod IPs.
package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	resourceapi "k8s.io/api/resource/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/klog/v2"

	"github.com/aojea/agents.net/pkg/apis"
	"github.com/aojea/agents.net/pkg/auth"
)

const (
	// HeaderNamespace selects the target Pod namespace for header-routed requests.
	HeaderNamespace = "X-Agents-Net-Namespace"
	// HeaderPod selects the target Pod name for header-routed requests.
	HeaderPod = "X-Agents-Net-Pod"
	// HeaderPodUID selects the target Pod UID directly for header-routed requests.
	HeaderPodUID = "X-Agents-Net-Pod-Uid"
	// HeaderPort selects an explicit pinned port (defaults to the first pinned port).
	HeaderPort = "X-Agents-Net-Port"

	defaultDialTimeout  = 10 * time.Second
	maxConnectHeadSize  = 16 * 1024
	maxInterimResponses = 8
)

// RoutingMode selects how Handler resolves the destination Pod for inbound requests.
type RoutingMode string

const (
	// RoutingModePath routes strictly via /agents/<namespace>/<pod>[:<port>]/<path>
	// and never falls back to X-Agents-Net-* headers.
	RoutingModePath RoutingMode = "path"
	// RoutingModeHeaders routes strictly via X-Agents-Net-* request headers.
	RoutingModeHeaders RoutingMode = "headers"
	// RoutingModeBoth routes /agents/<namespace>/<pod>[:<port>]/<path> by path and
	// falls back to X-Agents-Net-* headers for other paths.
	RoutingModeBoth RoutingMode = "both"
)

// ParseRoutingMode validates and converts a string routing mode flag value.
func ParseRoutingMode(raw string) (RoutingMode, error) {
	mode := RoutingMode(strings.ToLower(strings.TrimSpace(raw)))
	switch mode {
	case RoutingModePath, RoutingModeHeaders, RoutingModeBoth:
		return mode, nil
	default:
		return "", fmt.Errorf("invalid routing mode %q (want %q, %q, or %q)", raw, RoutingModePath, RoutingModeHeaders, RoutingModeBoth)
	}
}

// RouteEntry holds the live ingress routing target discovered from one ResourceClaim.
type RouteEntry struct {
	ClaimKey       string
	ClaimNamespace string
	ClaimName      string
	PodNamespace   string
	PodName        string
	PodUID         string
	SandboxID      string
	NodeName       string
	Ingress        apis.IngressStatus
}

// Registry maintains a thread-safe index of live Pod ingress endpoints discovered
// from ResourceClaim.status.devices[].data.
type Registry struct {
	driverName string

	mu       sync.RWMutex
	byClaim  map[string]RouteEntry
	byPod    map[string]RouteEntry
	byPodUID map[string]RouteEntry
}

// NewRegistry creates an empty Registry filtering ResourceClaim device status entries
// by driverName (defaults to apis.DriverName).
func NewRegistry(driverName string) *Registry {
	if driverName == "" {
		driverName = apis.DriverName
	}
	return &Registry{
		driverName: driverName,
		byClaim:    make(map[string]RouteEntry),
		byPod:      make(map[string]RouteEntry),
		byPodUID:   make(map[string]RouteEntry),
	}
}

// SyncClaim indexes or removes the ingress endpoint advertised by claim.
// Claims that are not Ready, have no valid Pod allocation/reservation, or
// advertise no valid IngressStatus are evicted immediately so revoked sandboxes
// stop receiving traffic. A claim whose PodUID is already owned by a different
// ResourceClaim is refused so cross-claim updates cannot hijack byPodUID.
func (r *Registry) SyncClaim(claim *resourceapi.ResourceClaim) {
	if claim == nil {
		return
	}
	claimKey := claim.Namespace + "/" + claim.Name
	entry, ok := r.extractRoute(claim, claimKey)

	r.mu.Lock()
	defer r.mu.Unlock()
	r.deleteLocked(claimKey)
	if !ok {
		return
	}
	if entry.PodUID != "" {
		if existing, exists := r.byPodUID[entry.PodUID]; exists && !sameClaim(existing, entry) {
			klog.ErrorS(nil, "refusing to overwrite existing PodUID route owned by a different ResourceClaim",
				"podUID", entry.PodUID,
				"existingClaim", existing.ClaimKey,
				"conflictingClaim", entry.ClaimKey)
			return
		}
	}
	if entry.PodNamespace != "" && entry.PodName != "" {
		pk := podKey(entry.PodNamespace, entry.PodName)
		if existing, exists := r.byPod[pk]; exists && !sameClaim(existing, entry) {
			klog.ErrorS(nil, "refusing to overwrite existing Pod route owned by a different ResourceClaim",
				"pod", pk,
				"existingClaim", existing.ClaimKey,
				"conflictingClaim", entry.ClaimKey)
			return
		}
	}
	r.byClaim[claimKey] = entry
	if entry.PodNamespace != "" && entry.PodName != "" {
		r.byPod[podKey(entry.PodNamespace, entry.PodName)] = entry
	}
	if entry.PodUID != "" {
		r.byPodUID[entry.PodUID] = entry
	}
}

// DeleteClaim removes any route previously discovered from namespace/name.
func (r *Registry) DeleteClaim(namespace, name string) {
	claimKey := namespace + "/" + name
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deleteLocked(claimKey)
}

func (r *Registry) deleteLocked(claimKey string) {
	prev, ok := r.byClaim[claimKey]
	if !ok {
		return
	}
	delete(r.byClaim, claimKey)
	pk := podKey(prev.PodNamespace, prev.PodName)
	if cur, exists := r.byPod[pk]; exists && sameClaim(cur, prev) {
		delete(r.byPod, pk)
	}
	if cur, exists := r.byPodUID[prev.PodUID]; exists && sameClaim(cur, prev) {
		delete(r.byPodUID, prev.PodUID)
	}
}

func sameClaim(a, b RouteEntry) bool {
	return a.ClaimNamespace == b.ClaimNamespace && a.ClaimName == b.ClaimName && a.ClaimKey == b.ClaimKey
}

// LookupByPod returns the live ingress route for namespace/podName.
func (r *Registry) LookupByPod(namespace, podName string) (RouteEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.byPod[podKey(namespace, podName)]
	return e, ok
}

// LookupByUID returns the live ingress route for podUID.
func (r *Registry) LookupByUID(podUID string) (RouteEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.byPodUID[podUID]
	return e, ok
}

func (r *Registry) extractRoute(claim *resourceapi.ResourceClaim, claimKey string) (RouteEntry, bool) {
	if claim.Status.Allocation == nil || len(claim.Status.Allocation.Devices.Results) == 0 {
		return RouteEntry{}, false
	}
	if len(claim.Status.ReservedFor) != 1 {
		return RouteEntry{}, false
	}
	ref := claim.Status.ReservedFor[0]
	if ref.APIGroup != "" || ref.Resource != "pods" || ref.Name == "" || ref.UID == "" {
		return RouteEntry{}, false
	}
	if err := auth.ValidatePodUID(ref.UID); err != nil {
		return RouteEntry{}, false
	}

	for i := range claim.Status.Devices {
		dev := &claim.Status.Devices[i]
		if dev.Driver != r.driverName {
			continue
		}
		if !isDeviceAllocated(claim.Status.Allocation, dev) {
			continue
		}
		if dev.Data == nil || len(dev.Data.Raw) == 0 {
			continue
		}
		if !isDeviceReady(dev.Conditions) {
			return RouteEntry{}, false
		}
		var status apis.DeviceStatus
		if err := json.Unmarshal(dev.Data.Raw, &status); err != nil {
			continue
		}
		if status.APIVersion != apis.DeviceStatusAPIVersion || status.Kind != apis.DeviceStatusKind {
			continue
		}
		if status.PodUID == "" || status.PodUID != string(ref.UID) {
			return RouteEntry{}, false
		}
		if status.Ingress == nil || status.Ingress.Endpoint == "" || status.Ingress.Target == "" || len(status.Ingress.Ports) == 0 {
			return RouteEntry{}, false
		}
		if status.Ingress.Protocol != apis.IngressTunnelProtocolHTTPConnect {
			return RouteEntry{}, false
		}
		if status.Ingress.Target != string(ref.UID) {
			return RouteEntry{}, false
		}
		if err := auth.ValidatePodUID(types.UID(status.Ingress.Target)); err != nil {
			return RouteEntry{}, false
		}
		if err := validateBridgeEndpoint(status.Ingress.Endpoint); err != nil {
			return RouteEntry{}, false
		}
		if !areIngressPortsValid(status.Ingress.Ports) {
			return RouteEntry{}, false
		}
		return RouteEntry{
			ClaimKey:       claimKey,
			ClaimNamespace: claim.Namespace,
			ClaimName:      claim.Name,
			PodNamespace:   claim.Namespace,
			PodName:        ref.Name,
			PodUID:         string(ref.UID),
			SandboxID:      status.SandboxID,
			NodeName:       status.NodeName,
			Ingress:        *status.Ingress,
		}, true
	}
	return RouteEntry{}, false
}

func isDeviceAllocated(alloc *resourceapi.AllocationResult, dev *resourceapi.AllocatedDeviceStatus) bool {
	if alloc == nil || dev.Driver == "" || dev.Pool == "" || dev.Device == "" {
		return false
	}
	for i := range alloc.Devices.Results {
		res := &alloc.Devices.Results[i]
		if res.Driver == dev.Driver && res.Pool == dev.Pool && res.Device == dev.Device && shareIDsMatch(res.ShareID, dev.ShareID) {
			return true
		}
	}
	return false
}

func shareIDsMatch(allocShareID *types.UID, statusShareID *string) bool {
	var a, b string
	if allocShareID != nil {
		a = string(*allocShareID)
	}
	if statusShareID != nil {
		b = *statusShareID
	}
	return a == b
}

func validateBridgeEndpoint(endpoint string) error {
	if endpoint == "" {
		return errors.New("bridge endpoint is required")
	}
	for i := range len(endpoint) {
		c := endpoint[i]
		if c <= 0x20 || c >= 0x7f {
			return fmt.Errorf("bridge endpoint %q contains illegal control or whitespace character", endpoint)
		}
	}
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return fmt.Errorf("invalid bridge endpoint %q: %w", endpoint, err)
	}
	if !isValidHost(host) {
		return fmt.Errorf("invalid bridge endpoint host %q", host)
	}
	if _, err := parsePort(portStr); err != nil {
		return fmt.Errorf("invalid bridge endpoint port in %q: %w", endpoint, err)
	}
	return nil
}

func isValidHost(host string) bool {
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	return isValidHostname(host)
}

func isValidHostname(host string) bool {
	h := strings.TrimSuffix(host, ".")
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	for label := range strings.SplitSeq(h, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func areIngressPortsValid(ports []apis.IngressPort) bool {
	if len(ports) == 0 {
		return false
	}
	for _, p := range ports {
		if p.Port < 1 || p.Port > 65535 {
			return false
		}
		if p.EndPort != 0 && (p.EndPort < p.Port || p.EndPort > 65535) {
			return false
		}
	}
	return true
}

func isDeviceReady(conds []metav1.Condition) bool {
	for _, c := range conds {
		if c.Type == "Ready" {
			return c.Status == metav1.ConditionTrue
		}
	}
	return false
}

func podKey(ns, name string) string {
	return ns + "/" + name
}

// AuditRecord captures one ingress delivery decision.
type AuditRecord struct {
	Timestamp string `json:"ts"`
	Direction string `json:"direction"`
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
	PodUID    string `json:"pod_uid,omitempty"`
	SandboxID string `json:"sandbox_id,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
	Port      int32  `json:"port,omitempty"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Status    int    `json:"status"`
	Reason    string `json:"reason,omitempty"`
}

type bridgeDialTargetKey struct{}

type bridgeDialTarget struct {
	ingress apis.IngressStatus
	port    int32
}

// Config configures an agents.net ingress gateway Handler.
type Config struct {
	Registry            *Registry
	TLSConfig           *tls.Config
	AllowInsecureBridge bool
	DialTimeout         time.Duration
	AuditWriter         io.Writer
	// RoutingMode controls whether requests route by path, headers, or both.
	// Defaults to RoutingModePath.
	RoutingMode RoutingMode
	// BridgeServerName pins the TLS ServerName used when verifying node ingress
	// bridges instead of trusting ResourceClaim.status.devices[].data.ingress.serverName.
	BridgeServerName string
	// VerifyBridgeConnection optionally verifies the TLS connection state against
	// the expected peer DNS name or IP literal (preserving IP literals that
	// crypto/tls strips from ConnectionState.ServerName).
	VerifyBridgeConnection func(cs tls.ConnectionState, expectedHost string) error
	// ValidateEndpoint is called before dialing an ingress bridge endpoint (for example,
	// to restrict connections to cluster Node IPs and/or an allowed bridge port).
	ValidateEndpoint func(endpoint string) error
}

// Handler routes external HTTP requests to isolated Pods discovered through Registry.
type Handler struct {
	registry               *Registry
	tlsConfig              *tls.Config
	allowInsecureBridge    bool
	dialTimeout            time.Duration
	routingMode            RoutingMode
	bridgeServerName       string
	verifyBridgeConnection func(cs tls.ConnectionState, expectedHost string) error
	validateEndpoint       func(endpoint string) error
	transport              *http.Transport

	auditMu  sync.Mutex
	auditOut io.Writer
}

// NewHandler constructs an HTTP Handler backed by cfg.Registry.
func NewHandler(cfg Config) (*Handler, error) {
	if cfg.Registry == nil {
		return nil, errors.New("registry is required")
	}
	if cfg.TLSConfig == nil && !cfg.AllowInsecureBridge {
		return nil, errors.New("mTLS TLSConfig is required for node ingress bridge connections")
	}
	routingMode := cfg.RoutingMode
	if routingMode == "" {
		routingMode = RoutingModePath
	}
	routingMode, err := ParseRoutingMode(string(routingMode))
	if err != nil {
		return nil, err
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	auditOut := cfg.AuditWriter
	if auditOut == nil {
		auditOut = os.Stdout
	}
	h := &Handler{
		registry:               cfg.Registry,
		tlsConfig:              cfg.TLSConfig,
		allowInsecureBridge:    cfg.AllowInsecureBridge,
		dialTimeout:            dialTimeout,
		routingMode:            routingMode,
		bridgeServerName:       cfg.BridgeServerName,
		verifyBridgeConnection: cfg.VerifyBridgeConnection,
		validateEndpoint:       cfg.ValidateEndpoint,
		auditOut:               auditOut,
	}
	h.transport = &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dt, ok := ctx.Value(bridgeDialTargetKey{}).(bridgeDialTarget)
			if !ok {
				return nil, errors.New("missing ingress bridge dial target in request context")
			}
			return h.dialConnectBridge(ctx, dt.ingress, dt.port)
		},
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return h, nil
}

// Close releases any idle pooled bridge connections held by the Handler.
func (h *Handler) Close() {
	if h != nil && h.transport != nil {
		h.transport.CloseIdleConnections()
	}
}

// ServeHTTP handles /healthz and routes sandbox ingress requests via path
// (/agents/<namespace>/<pod>[:<port>]/<path>) or X-Agents-Net-* headers.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
		return
	}

	target, forwardPath, pathRewritten, err := resolveRequestTarget(r, h.routingMode)
	if err != nil {
		h.writeError(w, r, RouteEntry{}, 0, http.StatusBadRequest, "invalid-target", err.Error())
		return
	}

	var (
		entry RouteEntry
		found bool
	)
	if target.podUID != "" {
		entry, found = h.registry.LookupByUID(target.podUID)
		if found && target.namespace != "" && entry.PodNamespace != target.namespace {
			h.writeError(w, r, RouteEntry{PodNamespace: target.namespace, PodUID: target.podUID}, target.port, http.StatusForbidden, "namespace-mismatch", "target pod UID does not belong to requested namespace")
			return
		}
	} else {
		entry, found = h.registry.LookupByPod(target.namespace, target.podName)
	}
	if !found {
		h.writeError(w, r, RouteEntry{PodNamespace: target.namespace, PodName: target.podName, PodUID: target.podUID}, target.port, http.StatusNotFound, "unknown-sandbox", "no active agents.net ingress route for target pod")
		return
	}

	port := target.port
	if port == 0 {
		port = entry.Ingress.Ports[0].Port
	}
	if !isPortPinned(entry.Ingress.Ports, port) {
		h.writeError(w, r, entry, port, http.StatusForbidden, "port-not-permitted", fmt.Sprintf("port %d is not in ingressPorts allowlist", port))
		return
	}
	if h.validateEndpoint != nil {
		if err := h.validateEndpoint(entry.Ingress.Endpoint); err != nil {
			h.writeError(w, r, entry, port, http.StatusBadGateway, "endpoint-not-allowed", "ingress bridge endpoint is not allowed")
			return
		}
	}

	// Pool keep-alive connections strictly per (podUID, port) by keying Out.URL.Host
	// on the sandbox identity while preserving the caller's Host header.
	poolHost := net.JoinHostPort(entry.PodUID, strconv.Itoa(int(port)))
	reqWithTarget := r.WithContext(context.WithValue(r.Context(), bridgeDialTargetKey{}, bridgeDialTarget{
		ingress: entry.Ingress,
		port:    port,
	}))

	var bridgeErr error
	proxy := &httputil.ReverseProxy{
		Transport: h.transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&url.URL{
				Scheme: "http",
				Host:   poolHost,
			})
			if pathRewritten {
				pr.Out.URL.Path = forwardPath
				pr.Out.URL.RawPath = ""
			} else {
				pr.Out.URL.Path = pr.In.URL.Path
				pr.Out.URL.RawPath = pr.In.URL.RawPath
			}
			if pr.In.Host != "" {
				pr.Out.Host = pr.In.Host
			} else {
				pr.Out.Host = fmt.Sprintf("127.0.0.1:%d", port)
			}
			pr.Out.Header.Del(HeaderNamespace)
			pr.Out.Header.Del(HeaderPod)
			pr.Out.Header.Del(HeaderPodUID)
			pr.Out.Header.Del(HeaderPort)
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, err error) {
			bridgeErr = err
			var be *bridgeDeniedError
			if errors.As(err, &be) {
				if be.proxyStatus != "" {
					rw.Header().Set("Proxy-Status", be.proxyStatus)
				} else {
					rw.Header().Set("Proxy-Status", apis.FormatProxyStatus("agents-net-gateway", be.status, be.reason))
				}
				http.Error(rw, be.Error(), be.status)
				return
			}
			rw.Header().Set("Proxy-Status", apis.FormatProxyStatus("agents-net-gateway", http.StatusBadGateway, "ingress-dial-failed"))
			http.Error(rw, "agents.net ingress bridge error", http.StatusBadGateway)
		},
	}

	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	proxy.ServeHTTP(rec, reqWithTarget)

	reason := "delivered"
	if bridgeErr != nil {
		reason = bridgeErr.Error()
	}
	h.audit(AuditRecord{
		Direction: "ingress",
		Namespace: entry.PodNamespace,
		Pod:       entry.PodName,
		PodUID:    entry.PodUID,
		SandboxID: entry.SandboxID,
		Endpoint:  entry.Ingress.Endpoint,
		Port:      port,
		Method:    r.Method,
		Path:      forwardPath,
		Status:    rec.status,
		Reason:    reason,
	})
}

type requestTarget struct {
	namespace string
	podName   string
	podUID    string
	port      int32
}

// resolveRequestTarget parses either:
//   - /agents/<namespace>/<pod>[:<port>][/<rest>] (when mode is path or both)
//   - X-Agents-Net-Pod (+ optional X-Agents-Net-Namespace, X-Agents-Net-Port)
//   - X-Agents-Net-Pod-Uid (+ optional X-Agents-Net-Namespace check, X-Agents-Net-Port)
func resolveRequestTarget(r *http.Request, mode RoutingMode) (requestTarget, string, bool, error) {
	if mode == RoutingModePath || mode == RoutingModeBoth {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/agents/"); ok {
			return parsePathTarget(rest)
		}
		if mode == RoutingModePath {
			return requestTarget{}, "", false, errors.New("path routing requires /agents/<namespace>/<pod>[:<port>]/<path>")
		}
	}

	return parseHeaderTarget(r)
}

func parsePathTarget(rest string) (requestTarget, string, bool, error) {
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return requestTarget{}, "", false, errors.New("path must be /agents/<namespace>/<pod>[:<port>]/<path>")
	}
	ns := parts[0]
	podSpec := parts[1]
	forwardPath := "/"
	if len(parts) == 3 && parts[2] != "" {
		forwardPath = "/" + parts[2]
	}
	podName := podSpec
	var port int32
	if name, portStr, hasPort := strings.Cut(podSpec, ":"); hasPort {
		p, err := parsePort(portStr)
		if err != nil {
			return requestTarget{}, "", false, err
		}
		podName = name
		port = p
	}
	if podName == "" {
		return requestTarget{}, "", false, errors.New("pod name is required")
	}
	return requestTarget{namespace: ns, podName: podName, port: port}, forwardPath, true, nil
}

func parseHeaderTarget(r *http.Request) (requestTarget, string, bool, error) {
	podUID, hasPodUID, err := singleHeaderValue(r.Header, HeaderPodUID)
	if err != nil {
		return requestTarget{}, "", false, err
	}
	podName, hasPodName, err := singleHeaderValue(r.Header, HeaderPod)
	if err != nil {
		return requestTarget{}, "", false, err
	}
	ns, hasNS, err := singleHeaderValue(r.Header, HeaderNamespace)
	if err != nil {
		return requestTarget{}, "", false, err
	}
	rawPort, hasPort, err := singleHeaderValue(r.Header, HeaderPort)
	if err != nil {
		return requestTarget{}, "", false, err
	}

	if hasPodUID && hasPodName {
		return requestTarget{}, "", false, fmt.Errorf("%s cannot be combined with %s", HeaderPodUID, HeaderPod)
	}
	if !hasPodUID && !hasPodName {
		return requestTarget{}, "", false, errors.New("specify X-Agents-Net-Pod or X-Agents-Net-Pod-Uid header")
	}
	if hasPodUID {
		if err := auth.ValidatePodUID(types.UID(podUID)); err != nil {
			return requestTarget{}, "", false, fmt.Errorf("invalid %s header: %w", HeaderPodUID, err)
		}
	} else if !hasNS {
		ns = "default"
	}

	var port int32
	if hasPort {
		p, err := parsePort(rawPort)
		if err != nil {
			return requestTarget{}, "", false, err
		}
		port = p
	}
	forwardPath := r.URL.Path
	if forwardPath == "" {
		forwardPath = "/"
	}
	return requestTarget{namespace: ns, podName: podName, podUID: podUID, port: port}, forwardPath, false, nil
}

func singleHeaderValue(h http.Header, key string) (string, bool, error) {
	vals := h.Values(key)
	if len(vals) == 0 {
		return "", false, nil
	}
	if len(vals) > 1 {
		return "", false, fmt.Errorf("header %s must not have multiple values", key)
	}
	v := strings.TrimSpace(vals[0])
	if v == "" {
		return "", false, fmt.Errorf("header %s must not be empty", key)
	}
	return v, true, nil
}

func parsePort(raw string) (int32, error) {
	if len(raw) == 0 || raw[0] == '0' {
		return 0, fmt.Errorf("invalid port %q", raw)
	}
	v, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || v < 1 || v > 65535 {
		return 0, fmt.Errorf("invalid port %q", raw)
	}
	return int32(v), nil
}

func isPortPinned(ports []apis.IngressPort, port int32) bool {
	for _, p := range ports {
		if p.Contains(port, apis.IngressProtocolTCP) {
			return true
		}
	}
	return false
}

type bridgeDeniedError struct {
	status      int
	proxyStatus string
	reason      string
}

func (e *bridgeDeniedError) Error() string {
	return fmt.Sprintf("ingress bridge rejected CONNECT (%d): %s", e.status, e.reason)
}

func (h *Handler) dialConnectBridge(ctx context.Context, ing apis.IngressStatus, port int32) (net.Conn, error) {
	// Never downgrade to plaintext unless AllowInsecureBridge is explicitly enabled.
	if !ing.TLS && !h.allowInsecureBridge {
		return nil, &bridgeDeniedError{
			status: http.StatusBadGateway,
			reason: "bridge-tls-required",
		}
	}
	if err := validateBridgeEndpoint(ing.Endpoint); err != nil {
		return nil, &bridgeDeniedError{
			status: http.StatusBadGateway,
			reason: "invalid-endpoint",
		}
	}
	if err := auth.ValidatePodUID(types.UID(ing.Target)); err != nil {
		return nil, &bridgeDeniedError{
			status: http.StatusBadGateway,
			reason: "invalid-target",
		}
	}
	if h.validateEndpoint != nil {
		if err := h.validateEndpoint(ing.Endpoint); err != nil {
			return nil, &bridgeDeniedError{
				status: http.StatusBadGateway,
				reason: "endpoint-not-allowed",
			}
		}
	}

	dialer := &net.Dialer{Timeout: h.dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", ing.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("dial ingress bridge %s: %w", ing.Endpoint, err)
	}

	if ing.TLS || !h.allowInsecureBridge {
		var tlsCfg *tls.Config
		if h.tlsConfig != nil {
			tlsCfg = h.tlsConfig.Clone()
		} else {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		var expectedHost string
		switch {
		case h.bridgeServerName != "":
			expectedHost = h.bridgeServerName
		case tlsCfg.ServerName != "":
			// Preserve explicitly pinned ServerName from Config.TLSConfig.
			expectedHost = tlsCfg.ServerName
		case ing.ServerName != "":
			expectedHost = ing.ServerName
		default:
			if host, _, err := net.SplitHostPort(ing.Endpoint); err == nil {
				expectedHost = host
			}
		}
		if expectedHost == "" {
			_ = conn.Close()
			return nil, fmt.Errorf("missing expected TLS peer identity for ingress bridge %s", ing.Endpoint)
		}
		tlsCfg.ServerName = expectedHost
		if h.verifyBridgeConnection != nil {
			verifyFn := h.verifyBridgeConnection
			tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
				return verifyFn(cs, expectedHost)
			}
		} else if baseVerify := tlsCfg.VerifyConnection; baseVerify != nil {
			tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
				if err := baseVerify(cs); err != nil {
					return err
				}
				if len(cs.PeerCertificates) == 0 {
					return errors.New("ingress bridge presented no server certificate")
				}
				if err := cs.PeerCertificates[0].VerifyHostname(expectedHost); err != nil {
					return fmt.Errorf("verify ingress bridge peer %q: %w", expectedHost, err)
				}
				return nil
			}
		}
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS handshake to ingress bridge %s: %w", ing.Endpoint, err)
		}
		conn = tlsConn
	}

	authority := net.JoinHostPort(ing.Target, strconv.FormatInt(int64(port), 10))
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(h.dialTimeout))
	}

	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write CONNECT to ingress bridge: %w", err)
	}

	br := bufio.NewReader(io.LimitReader(conn, maxConnectHeadSize))
	resp, err := readFinalResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read CONNECT response from ingress bridge: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		ps := resp.Header.Get("Proxy-Status")
		_ = conn.Close()
		return nil, &bridgeDeniedError{
			status:      resp.StatusCode,
			proxyStatus: ps,
			reason:      resp.Status,
		}
	}

	// Preserve any trailing bytes already buffered by bufio.Reader before reading directly from conn.
	if br.Buffered() > 0 {
		buf, err := br.Peek(br.Buffered())
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		pre := append([]byte(nil), buf...)
		return &bufferedConn{Conn: conn, pre: pre}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	pre []byte
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if len(c.pre) > 0 {
		n := copy(p, c.pre)
		c.pre = c.pre[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func readFinalResponse(br *bufio.Reader, req *http.Request) (*http.Response, error) {
	for interim := range maxInterimResponses + 1 {
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 100 || resp.StatusCode >= 200 {
			return resp, nil
		}
		if interim == maxInterimResponses {
			return nil, fmt.Errorf("ingress bridge sent more than %d interim responses", maxInterimResponses)
		}
	}
	return nil, errors.New("unexpected interim response loop termination")
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, entry RouteEntry, port int32, status int, reason, msg string) {
	w.Header().Set("Proxy-Status", apis.FormatProxyStatus("agents-net-gateway", status, reason))
	http.Error(w, msg, status)
	h.audit(AuditRecord{
		Direction: "ingress",
		Namespace: entry.PodNamespace,
		Pod:       entry.PodName,
		PodUID:    entry.PodUID,
		SandboxID: entry.SandboxID,
		Endpoint:  entry.Ingress.Endpoint,
		Port:      port,
		Method:    r.Method,
		Path:      r.URL.Path,
		Status:    status,
		Reason:    reason,
	})
}

func (h *Handler) audit(rec AuditRecord) {
	rec.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	h.auditMu.Lock()
	defer h.auditMu.Unlock()
	_, _ = h.auditOut.Write(append(line, '\n'))
}
