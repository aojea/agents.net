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

// Package params decodes and layers DRA OpaqueDeviceConfiguration parameters
// (DeviceClass FromClass DriverConfig merged with ResourceClaim FromClaim
// DriverConfig) for dra-agents-net.
package params

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"strings"

	resourceapi "k8s.io/api/resource/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/aojea/agents.net/pkg/apis"
)

const (
	// DefaultMaxConnections is the default per-Pod concurrent tunnel limit.
	DefaultMaxConnections int32 = 1024

	// MaxAllowedConnections caps MaxConnections to prevent per-Pod FD exhaustion.
	MaxAllowedConnections int32 = 65535

	// DefaultIdleTimeoutSeconds is the default idle timeout for forwarded tunnels.
	DefaultIdleTimeoutSeconds int32 = 300

	// MaxIdleTimeoutSeconds caps IdleTimeoutSeconds to 24 hours.
	MaxIdleTimeoutSeconds int32 = 86400

	// MaxAllowedNamespaces caps AllowedNamespaces entries in DeviceClass config.
	MaxAllowedNamespaces = 64

	// MaxCATrustSources caps CATrust.Sources and PEP TLS caCertificateRefs entries.
	MaxCATrustSources = 8

	// MaxIngressPorts caps IngressPorts entries per Pod.
	MaxIngressPorts = 32

	// MaxCustomAttributes caps Custom map entries.
	MaxCustomAttributes = 32

	// MaxCustomKeyLength caps individual Custom attribute key byte length.
	MaxCustomKeyLength = 64

	// MaxCustomValueLength caps individual Custom attribute value byte length.
	MaxCustomValueLength = 256

	// MaxCustomTotalBytes caps total combined key+value bytes across Custom.
	MaxCustomTotalBytes = 4096
)

// NetworkParameters is the merged dra.agents.net/v1alpha1 DriverConfig for a
// single prepared Pod, decoded from ordered Kubernetes DRA
// OpaqueDeviceConfiguration entries (FromClass defaults layered with FromClaim
// workload overrides).
type NetworkParameters struct {
	metav1.TypeMeta        `json:",inline"`
	ConfinementMode        apis.ConfinementMode               `json:"confinementMode,omitempty"`
	NICBlockMode           apis.NICBlockMode                  `json:"nicBlockMode,omitempty"`
	PolicyEnforcementPoint *apis.PolicyEnforcementPointConfig `json:"policyEnforcementPoint,omitempty"`
	DNS                    *apis.DNSConfig                    `json:"dns,omitempty"`
	CATrust                *apis.CATrustConfig                `json:"caTrust,omitempty"`
	IngressPorts           []apis.IngressPort                 `json:"ingressPorts,omitempty"`
	PodCertVolumeName      string                             `json:"podCertVolumeName,omitempty"`
	MaxConnections         *int32                             `json:"maxConnections,omitempty"`
	IdleTimeoutSeconds     *int32                             `json:"idleTimeoutSeconds,omitempty"`
	// Custom holds admin-attested string key-value attributes from DeviceClass
	// forwarded in the RFC 8941 Agents-Net-Attributes header.
	Custom map[string]string `json:"custom,omitempty"`
	// AllowedNamespaces restricts which Pod namespaces may use this DeviceClass.
	// Restricted strictly to DeviceClass (FromClass). Empty allows all namespaces.
	AllowedNamespaces []string `json:"allowedNamespaces,omitempty"`
	// AllowLiteralIPs permits guest connections to literal IP addresses rather than
	// DNS hostnames. Restricted strictly to DeviceClass (FromClass).
	AllowLiteralIPs bool `json:"allowLiteralIPs,omitempty"`
}

// DeepCopy returns a deep copy of p.
func (p *NetworkParameters) DeepCopy() *NetworkParameters {
	if p == nil {
		return nil
	}
	out := *p
	out.PolicyEnforcementPoint = p.PolicyEnforcementPoint.DeepCopy()
	out.DNS = p.DNS.DeepCopy()
	out.CATrust = p.CATrust.DeepCopy()
	if p.IngressPorts != nil {
		out.IngressPorts = slices.Clone(p.IngressPorts)
	}
	if p.MaxConnections != nil {
		out.MaxConnections = new(*p.MaxConnections)
	}
	if p.IdleTimeoutSeconds != nil {
		out.IdleTimeoutSeconds = new(*p.IdleTimeoutSeconds)
	}
	if p.Custom != nil {
		out.Custom = maps.Clone(p.Custom)
	}
	if p.AllowedNamespaces != nil {
		out.AllowedNamespaces = slices.Clone(p.AllowedNamespaces)
	}
	return &out
}

// AllowsNamespace reports whether ns is permitted by AllowedNamespaces.
// When AllowedNamespaces is empty, all namespaces are allowed.
func (p NetworkParameters) AllowsNamespace(ns string) bool {
	if len(p.AllowedNamespaces) == 0 {
		return true
	}
	return slices.Contains(p.AllowedNamespaces, ns)
}

// EffectiveNICBlockMode returns the configured NICBlockMode or the default (DropAll).
func (p NetworkParameters) EffectiveNICBlockMode() apis.NICBlockMode {
	if p.NICBlockMode != "" {
		return p.NICBlockMode
	}
	return apis.NICBlockModeDropAll
}

// EffectiveDNSMode returns the configured HostTun DNS mode or the default (Synthetic).
func (p NetworkParameters) EffectiveDNSMode() apis.DNSMode {
	if p.DNS != nil && p.DNS.Mode != "" {
		return p.DNS.Mode
	}
	return apis.DNSModeSynthetic
}

// EffectiveClusterDomain returns the Kubernetes cluster DNS suffix (default "cluster.local").
func (p NetworkParameters) EffectiveClusterDomain() string {
	if p.DNS != nil && strings.TrimSpace(p.DNS.ClusterDomain) != "" {
		return strings.TrimSuffix(strings.TrimSpace(p.DNS.ClusterDomain), ".")
	}
	return "cluster.local"
}

// EffectivePreserveSearchDomains reports whether /etc/resolv.conf under DNSModeDoH
// should include Kubernetes search domains and options ndots:5 (default true).
func (p NetworkParameters) EffectivePreserveSearchDomains() bool {
	if p.DNS != nil && p.DNS.PreserveSearchDomains != nil {
		return *p.DNS.PreserveSearchDomains
	}
	return true
}

// Defaults returns a NetworkParameters initialized with safe defaults.
func Defaults() NetworkParameters {
	return NetworkParameters{
		ConfinementMode:    apis.ConfinementModePodNetworkIsolated,
		NICBlockMode:       apis.NICBlockModeDropAll,
		MaxConnections:     new(DefaultMaxConnections),
		IdleTimeoutSeconds: new(DefaultIdleTimeoutSeconds),
	}
}

// Decode merges all matching OpaqueDeviceConfiguration entries from a DRA allocation
// (DeviceClass DriverConfig defaults first, then ResourceClaim DriverConfig overrides).
func Decode(configs []resourceapi.DeviceAllocationConfiguration, driverName string) (NetworkParameters, error) {
	return DecodeForRequest(configs, driverName, "")
}

// DecodeForRequest merges OpaqueDeviceConfiguration entries matching driverName and
// requestName (when non-empty), applying DeviceClass (FromClass) entries strictly
// before ResourceClaim (FromClaim) entries. Security-sensitive fields (confinementMode,
// nicBlockMode, dns, policyEnforcementPoint, podCertVolumeName, custom attributes,
// allowedNamespaces, allowLiteralIPs, HostPath CA sources, and resource limits) are
// restricted strictly to DeviceClass.
func DecodeForRequest(configs []resourceapi.DeviceAllocationConfiguration, driverName, requestName string) (NetworkParameters, error) {
	out := Defaults()

	// Apply FromClass configurations first, then FromClaim configurations, regardless of slice ordering.
	classCfgs := make([]resourceapi.DeviceAllocationConfiguration, 0, len(configs))
	claimCfgs := make([]resourceapi.DeviceAllocationConfiguration, 0, len(configs))
	baseRequest, _, hasSubRequest := strings.Cut(requestName, "/")
	for _, cfg := range configs {
		if cfg.Opaque == nil || cfg.Opaque.Driver != driverName || len(cfg.Opaque.Parameters.Raw) == 0 {
			continue
		}
		if requestName != "" && len(cfg.Requests) > 0 &&
			!slices.Contains(cfg.Requests, requestName) &&
			(!hasSubRequest || !slices.Contains(cfg.Requests, baseRequest)) {
			continue
		}
		if cfg.Source == resourceapi.AllocationConfigSourceClass {
			classCfgs = append(classCfgs, cfg)
		} else {
			claimCfgs = append(claimCfgs, cfg)
		}
	}

	for _, cfg := range classCfgs {
		layer, err := unmarshalLayer(cfg.Opaque.Parameters.Raw, driverName)
		if err != nil {
			return out, err
		}
		Merge(&out, &layer)
	}

	var classCAMode apis.CATrustMode
	var classCABundleMode apis.CABundleMode
	if out.CATrust != nil {
		classCAMode = out.CATrust.Mode
		if classCAMode == "" && len(out.CATrust.Sources) > 0 {
			classCAMode = apis.CATrustModeInjectEnv
		}
		classCABundleMode = out.CATrust.BundleMode
	}

	for _, cfg := range claimCfgs {
		layer, err := unmarshalLayer(cfg.Opaque.Parameters.Raw, driverName)
		if err != nil {
			return out, err
		}
		if err := validateClaimLayer(&layer, classCAMode, classCABundleMode); err != nil {
			return out, err
		}
		Merge(&out, &layer)
	}
	if err := out.Validate(); err != nil {
		return out, err
	}
	return out, nil
}

func unmarshalLayer(raw []byte, driverName string) (NetworkParameters, error) {
	var layer NetworkParameters
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&layer); err != nil {
		return NetworkParameters{}, fmt.Errorf("unmarshal opaque parameters for driver %q: %w", driverName, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return NetworkParameters{}, fmt.Errorf("unexpected trailing data in opaque parameters for driver %q", driverName)
	}
	if layer.Kind != "" && layer.Kind != apis.DriverConfigKind {
		return NetworkParameters{}, fmt.Errorf("unsupported opaque parameter kind %q for driver %q (expected %q)", layer.Kind, driverName, apis.DriverConfigKind)
	}
	if layer.APIVersion != "" && layer.APIVersion != apis.DriverConfigAPIVersion {
		return NetworkParameters{}, fmt.Errorf("unsupported opaque parameter apiVersion %q for driver %q (expected %q)", layer.APIVersion, driverName, apis.DriverConfigAPIVersion)
	}
	return layer, nil
}

// validateClaimLayer enforces the trust boundary between cluster-admin DeviceClass
// (FromClass) and namespace-scoped ResourceClaim (FromClaim) configuration.
// Namespace claims may only configure workload-local ingressPorts and non-HostPath
// caTrust additions without weakening DeviceClass caTrust mode or bundleMode.
func validateClaimLayer(layer *NetworkParameters, classCAMode apis.CATrustMode, classCABundleMode apis.CABundleMode) error {
	if layer.ConfinementMode != "" {
		return fmt.Errorf("confinementMode is restricted to DeviceClass configuration")
	}
	if layer.NICBlockMode != "" {
		return fmt.Errorf("nicBlockMode is restricted to DeviceClass configuration")
	}
	if layer.PolicyEnforcementPoint != nil {
		return fmt.Errorf("policyEnforcementPoint is restricted to DeviceClass configuration")
	}
	if layer.DNS != nil {
		return fmt.Errorf("dns is restricted to DeviceClass configuration")
	}
	if layer.PodCertVolumeName != "" {
		return fmt.Errorf("podCertVolumeName is restricted to DeviceClass configuration")
	}
	if layer.MaxConnections != nil || layer.IdleTimeoutSeconds != nil {
		return fmt.Errorf("maxConnections and idleTimeoutSeconds are restricted to DeviceClass configuration")
	}
	if len(layer.Custom) > 0 {
		return fmt.Errorf("custom attested attributes are restricted to DeviceClass configuration")
	}
	if layer.AllowedNamespaces != nil {
		return fmt.Errorf("allowedNamespaces is restricted to DeviceClass configuration")
	}
	if layer.AllowLiteralIPs {
		return fmt.Errorf("allowLiteralIPs is restricted to DeviceClass configuration")
	}
	if layer.CATrust != nil {
		switch layer.CATrust.Mode {
		case "", apis.CATrustModeNone, apis.CATrustModeMountOnly, apis.CATrustModeInjectEnv:
		default:
			return fmt.Errorf("invalid caTrust.mode %q", layer.CATrust.Mode)
		}
		if classCAMode != "" && layer.CATrust.Mode != "" &&
			caTrustModeStrength(layer.CATrust.Mode) < caTrustModeStrength(classCAMode) {
			return fmt.Errorf("caTrust.mode %q cannot downgrade DeviceClass caTrust.mode %q", layer.CATrust.Mode, classCAMode)
		}
		switch layer.CATrust.BundleMode {
		case "", apis.CABundleModeAppendSystemRoots, apis.CABundleModeReplace:
		default:
			return fmt.Errorf("invalid caTrust.bundleMode %q", layer.CATrust.BundleMode)
		}
		if classCABundleMode == apis.CABundleModeReplace && layer.CATrust.BundleMode == apis.CABundleModeAppendSystemRoots {
			return fmt.Errorf("caTrust.bundleMode %q cannot widen DeviceClass caTrust.bundleMode %q", layer.CATrust.BundleMode, classCABundleMode)
		}
		for _, src := range layer.CATrust.Sources {
			if src.Type == apis.CASourceTypeHostPath || src.HostPath != "" {
				return fmt.Errorf("caTrust hostPath source is restricted to DeviceClass configuration")
			}
		}
	}
	return nil
}

func caTrustModeStrength(mode apis.CATrustMode) int {
	switch mode {
	case apis.CATrustModeNone:
		return 1
	case apis.CATrustModeMountOnly:
		return 2
	case apis.CATrustModeInjectEnv:
		return 3
	default:
		return 0
	}
}

// Validate checks bounds, enum values, mandatory mTLS rules, and safe identifiers.
func (p NetworkParameters) Validate() error {
	switch p.ConfinementMode {
	case "", apis.ConfinementModePodNetworkIsolated, apis.ConfinementModeNetworkPolicyDenyAll:
	default:
		return fmt.Errorf("invalid confinementMode %q", p.ConfinementMode)
	}
	switch p.NICBlockMode {
	case "", apis.NICBlockModeDropAll, apis.NICBlockModeDisabled:
	default:
		return fmt.Errorf("invalid nicBlockMode %q", p.NICBlockMode)
	}
	if p.PolicyEnforcementPoint != nil {
		if err := validatePEP(p.PolicyEnforcementPoint); err != nil {
			return err
		}
	}
	if p.DNS != nil {
		switch p.DNS.Mode {
		case "", apis.DNSModeSynthetic, apis.DNSModeDoH:
		default:
			return fmt.Errorf("invalid dns.mode %q", p.DNS.Mode)
		}
		if p.DNS.EnforcementPoint != nil {
			if err := validatePEP(p.DNS.EnforcementPoint); err != nil {
				return fmt.Errorf("dns.enforcementPoint: %w", err)
			}
		}
		if p.DNS.ClusterDomain != "" && strings.ContainsAny(p.DNS.ClusterDomain, " \t\r\n") {
			return fmt.Errorf("invalid dns.clusterDomain %q: contains whitespace", p.DNS.ClusterDomain)
		}
	}
	if p.MaxConnections != nil && (*p.MaxConnections < 1 || *p.MaxConnections > MaxAllowedConnections) {
		return fmt.Errorf("maxConnections %d out of range [1, %d]", *p.MaxConnections, MaxAllowedConnections)
	}
	if p.IdleTimeoutSeconds != nil && (*p.IdleTimeoutSeconds < 1 || *p.IdleTimeoutSeconds > MaxIdleTimeoutSeconds) {
		return fmt.Errorf("idleTimeoutSeconds %d out of range [1, %d]", *p.IdleTimeoutSeconds, MaxIdleTimeoutSeconds)
	}
	if p.PodCertVolumeName != "" && !isDNS1123Label(p.PodCertVolumeName) {
		return fmt.Errorf("invalid podCertVolumeName %q: must be a DNS-1123 label", p.PodCertVolumeName)
	}
	if len(p.AllowedNamespaces) > MaxAllowedNamespaces {
		return fmt.Errorf("allowedNamespaces has %d entries, exceeding maximum of %d", len(p.AllowedNamespaces), MaxAllowedNamespaces)
	}
	if len(p.AllowedNamespaces) > 0 {
		seenNS := make(map[string]struct{}, len(p.AllowedNamespaces))
		for _, ns := range p.AllowedNamespaces {
			if !isDNS1123Label(ns) {
				return fmt.Errorf("invalid allowedNamespaces entry %q: must be a DNS-1123 label", ns)
			}
			if _, dup := seenNS[ns]; dup {
				return fmt.Errorf("duplicate allowedNamespaces entry %q", ns)
			}
			seenNS[ns] = struct{}{}
		}
	}
	if len(p.IngressPorts) > MaxIngressPorts {
		return fmt.Errorf("ingressPorts has %d entries, exceeding maximum of %d", len(p.IngressPorts), MaxIngressPorts)
	}
	for _, port := range p.IngressPorts {
		if port.Port < 1 || port.Port > 65535 {
			return fmt.Errorf("ingressPort %d out of range [1, 65535]", port.Port)
		}
		if port.EndPort != 0 && (port.EndPort < port.Port || port.EndPort > 65535) {
			return fmt.Errorf("ingressPort endPort %d out of range [%d, 65535]", port.EndPort, port.Port)
		}
		switch port.Protocol {
		case "", apis.IngressProtocolTCP:
		default:
			return fmt.Errorf("invalid ingressPort protocol %q (only TCP is supported)", port.Protocol)
		}
	}
	if p.CATrust != nil {
		switch p.CATrust.Mode {
		case "", apis.CATrustModeNone, apis.CATrustModeMountOnly, apis.CATrustModeInjectEnv:
		default:
			return fmt.Errorf("invalid caTrust.mode %q", p.CATrust.Mode)
		}
		switch p.CATrust.BundleMode {
		case "", apis.CABundleModeAppendSystemRoots, apis.CABundleModeReplace:
		default:
			return fmt.Errorf("invalid caTrust.bundleMode %q", p.CATrust.BundleMode)
		}
		if len(p.CATrust.Sources) > MaxCATrustSources {
			return fmt.Errorf("caTrust.sources has %d entries, exceeding maximum of %d", len(p.CATrust.Sources), MaxCATrustSources)
		}
	}
	if err := validateCustom(p.Custom); err != nil {
		return err
	}
	return nil
}

func validateCustom(custom map[string]string) error {
	if len(custom) == 0 {
		return nil
	}
	if len(custom) > MaxCustomAttributes {
		return fmt.Errorf("custom has %d entries, exceeding maximum of %d", len(custom), MaxCustomAttributes)
	}
	keys := make([]string, 0, len(custom))
	for k := range custom {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	seenNorm := make(map[string]string, len(custom))
	totalBytes := 0
	for _, k := range keys {
		v := custom[k]
		if len(k) == 0 || len(k) > MaxCustomKeyLength {
			return fmt.Errorf("invalid custom key %q: length must be 1..%d", k, MaxCustomKeyLength)
		}
		if !isSafeCustomKey(k) {
			return fmt.Errorf("invalid custom key %q: must match [a-zA-Z0-9._-]+", k)
		}
		norm := normalizeCustomKey(k)
		if norm == "" {
			return fmt.Errorf("invalid custom key %q: must contain at least one ASCII letter", k)
		}
		if prev, dup := seenNorm[norm]; dup {
			return fmt.Errorf("duplicate custom keys %q and %q after normalization to %q", prev, k, norm)
		}
		seenNorm[norm] = k

		if len(v) > MaxCustomValueLength {
			return fmt.Errorf("custom value for key %q exceeds maximum length of %d bytes", k, MaxCustomValueLength)
		}
		if !isSafeCustomValue(v) {
			return fmt.Errorf("invalid custom value for key %q: must contain only printable ASCII (0x20..0x7e)", k)
		}
		totalBytes += len(k) + len(v)
		if totalBytes > MaxCustomTotalBytes {
			return fmt.Errorf("custom attributes exceed maximum total size of %d bytes", MaxCustomTotalBytes)
		}
	}
	return nil
}

func isSafeCustomKey(k string) bool {
	for i := range len(k) {
		c := k[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func isSafeCustomValue(v string) bool {
	for i := range len(v) {
		c := v[i]
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// normalizeCustomKey mirrors pkg/auth.sanitizeSFKey (RFC 8941 key normalization:
// ASCII lowercase and stripping leading non-letter bytes).
func normalizeCustomKey(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := range len(raw) {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			continue
		}
		if b.Len() == 0 && (c < 'a' || c > 'z') {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func validatePEP(pep *apis.PolicyEnforcementPointConfig) error {
	if pep.TLS != nil {
		if len(pep.TLS.CACertificateRefs) > MaxCATrustSources {
			return fmt.Errorf("policyEnforcementPoint.tls.caCertificateRefs has %d entries, exceeding maximum of %d", len(pep.TLS.CACertificateRefs), MaxCATrustSources)
		}
		for i, src := range pep.TLS.CACertificateRefs {
			switch src.Type {
			case apis.CASourceTypeHostPath, apis.CASourceTypeClusterTrustBundle:
				if src.ConfigMapRef != nil {
					return fmt.Errorf("policyEnforcementPoint.tls.caCertificateRefs[%d]: configMapRef is forbidden for PEP server CA verification", i)
				}
			case apis.CASourceTypeConfigMap:
				return fmt.Errorf("policyEnforcementPoint.tls.caCertificateRefs[%d]: ConfigMap CA source is forbidden for PEP server CA verification (only HostPath and ClusterTrustBundle are allowed)", i)
			default:
				return fmt.Errorf("policyEnforcementPoint.tls.caCertificateRefs[%d]: unsupported CA source type %q (only HostPath and ClusterTrustBundle are allowed)", i, src.Type)
			}
		}
	}
	rawURL := strings.TrimSpace(pep.URL)
	if rawURL == "" {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid policyEnforcementPoint.url %q: %w", pep.URL, err)
	}
	switch u.Scheme {
	case "https":
		if u.Hostname() == "" {
			return fmt.Errorf("policyEnforcementPoint.url %q missing host", pep.URL)
		}
		if pep.Auth == nil || pep.Auth.Type == "" {
			return fmt.Errorf("policyEnforcementPoint.auth (MTLS, SPIFFE, or PodCertificate) is required for https:// endpoints")
		}
		switch pep.Auth.Type {
		case apis.PEPAuthTypeMTLS, apis.PEPAuthTypeSPIFFE, apis.PEPAuthTypePodCertificate:
		default:
			return fmt.Errorf("invalid policyEnforcementPoint.auth.type %q", pep.Auth.Type)
		}
	case "unix":
		if u.Path == "" && u.Opaque == "" {
			return fmt.Errorf("policyEnforcementPoint.url %q missing unix socket path", pep.URL)
		}
	default:
		return fmt.Errorf("unsupported policyEnforcementPoint.url scheme %q (want https or unix; plaintext http is forbidden)", u.Scheme)
	}
	return nil
}

func isDNS1123Label(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return false
		}
		if (i == 0 || i == len(s)-1) && c == '-' {
			return false
		}
	}
	return true
}

// Merge overlays non-empty fields from src onto dst.
func Merge(dst, src *NetworkParameters) {
	if dst == nil || src == nil {
		return
	}
	if src.ConfinementMode != "" {
		dst.ConfinementMode = src.ConfinementMode
	}
	if src.NICBlockMode != "" {
		dst.NICBlockMode = src.NICBlockMode
	}
	if src.PolicyEnforcementPoint != nil {
		dst.PolicyEnforcementPoint = mergePEP(dst.PolicyEnforcementPoint, src.PolicyEnforcementPoint)
	}
	if src.DNS != nil {
		dst.DNS = mergeDNS(dst.DNS, src.DNS)
	}
	if src.CATrust != nil {
		dst.CATrust = mergeCATrust(dst.CATrust, src.CATrust)
	}
	if len(src.IngressPorts) > 0 {
		dst.IngressPorts = slices.Clone(src.IngressPorts)
	}
	if src.PodCertVolumeName != "" {
		dst.PodCertVolumeName = src.PodCertVolumeName
	}
	if src.MaxConnections != nil {
		dst.MaxConnections = new(*src.MaxConnections)
	}
	if src.IdleTimeoutSeconds != nil {
		dst.IdleTimeoutSeconds = new(*src.IdleTimeoutSeconds)
	}
	if len(src.Custom) > 0 {
		if dst.Custom == nil {
			dst.Custom = make(map[string]string, len(src.Custom))
		}
		maps.Copy(dst.Custom, src.Custom)
	}
	if len(src.AllowedNamespaces) > 0 {
		dst.AllowedNamespaces = slices.Clone(src.AllowedNamespaces)
	}
	if src.AllowLiteralIPs {
		dst.AllowLiteralIPs = true
	}
}

func mergeCATrust(base, overlay *apis.CATrustConfig) *apis.CATrustConfig {
	if base == nil {
		return overlay.DeepCopy()
	}
	out := base.DeepCopy()
	if overlay.Mode != "" {
		out.Mode = overlay.Mode
	}
	if overlay.BundleMode != "" {
		out.BundleMode = overlay.BundleMode
	}
	if len(overlay.Sources) > 0 {
		for i := range overlay.Sources {
			out.Sources = append(out.Sources, *overlay.Sources[i].DeepCopy())
		}
	}
	return out
}

func mergeDNS(base, overlay *apis.DNSConfig) *apis.DNSConfig {
	if base == nil {
		return overlay.DeepCopy()
	}
	out := base.DeepCopy()
	if overlay.Mode != "" {
		out.Mode = overlay.Mode
	}
	if overlay.EnforcementPoint != nil {
		out.EnforcementPoint = mergePEP(out.EnforcementPoint, overlay.EnforcementPoint)
	}
	if overlay.ClusterDomain != "" {
		out.ClusterDomain = overlay.ClusterDomain
	}
	if overlay.PreserveSearchDomains != nil {
		v := *overlay.PreserveSearchDomains
		out.PreserveSearchDomains = &v
	}
	return out
}

func mergePEP(base, overlay *apis.PolicyEnforcementPointConfig) *apis.PolicyEnforcementPointConfig {
	if base == nil {
		return overlay.DeepCopy()
	}
	out := base.DeepCopy()
	if overlay.URL != "" {
		out.URL = overlay.URL
	}
	if overlay.TLS != nil {
		if out.TLS == nil {
			out.TLS = overlay.TLS.DeepCopy()
		} else {
			if overlay.TLS.ServerName != "" {
				out.TLS.ServerName = overlay.TLS.ServerName
			}
			if len(overlay.TLS.CACertificateRefs) > 0 {
				out.TLS.CACertificateRefs = make([]apis.CASource, len(overlay.TLS.CACertificateRefs))
				for i := range overlay.TLS.CACertificateRefs {
					out.TLS.CACertificateRefs[i] = *overlay.TLS.CACertificateRefs[i].DeepCopy()
				}
			}
			if overlay.TLS.TrustDomain != "" {
				out.TLS.TrustDomain = overlay.TLS.TrustDomain
			}
			if len(overlay.TLS.AcceptedSPIFFEIDs) > 0 {
				out.TLS.AcceptedSPIFFEIDs = slices.Clone(overlay.TLS.AcceptedSPIFFEIDs)
			}
		}
	}
	if overlay.Auth != nil && overlay.Auth.Type != "" {
		out.Auth = overlay.Auth.DeepCopy()
	}
	return out
}
