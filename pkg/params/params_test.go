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

package params

import (
	"fmt"
	"strings"
	"testing"

	resourceapi "k8s.io/api/resource/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/aojea/agents.net/pkg/apis"
)

func TestDecodeLayersClassAndClaimDriverConfig(t *testing.T) {
	configs := []resourceapi.DeviceAllocationConfiguration{
		{
			Source: resourceapi.AllocationConfigSourceClass,
			DeviceConfiguration: resourceapi.DeviceConfiguration{
				Opaque: &resourceapi.OpaqueDeviceConfiguration{
					Driver: apis.DriverName,
					Parameters: runtime.RawExtension{Raw: []byte(`{
						"apiVersion": "dra.agents.net/v1alpha1",
						"kind": "DriverConfig",
						"confinementMode": "PodNetworkIsolated",
						"policyEnforcementPoint": {
							"url": "https://tenant-pep.team-a.svc:8443",
							"tls": {"trustDomain": "cluster.local"},
							"auth": {"type": "SPIFFE"}
						},
						"caTrust": {
							"mode": "InjectEnv",
							"sources": [{"type": "HostPath", "hostPath": "/etc/corp/ca.crt"}]
						},
						"custom": {"env": "prod", "region": "us-central1"},
						"maxConnections": 128
					}`)},
				},
			},
		},
		{
			// Foreign driver entry must be ignored.
			Source: resourceapi.AllocationConfigSourceClass,
			DeviceConfiguration: resourceapi.DeviceConfiguration{
				Opaque: &resourceapi.OpaqueDeviceConfiguration{
					Driver:     "dra.other.io",
					Parameters: runtime.RawExtension{Raw: []byte(`{"unknownOption": "ignored"}`)},
				},
			},
		},
		{
			Source: resourceapi.AllocationConfigSourceClaim,
			DeviceConfiguration: resourceapi.DeviceConfiguration{
				Opaque: &resourceapi.OpaqueDeviceConfiguration{
					Driver: apis.DriverName,
					Parameters: runtime.RawExtension{Raw: []byte(`{
						"apiVersion": "dra.agents.net/v1alpha1",
						"kind": "DriverConfig",
						"caTrust": {
							"sources": [{"type": "ConfigMap", "configMapRef": {"name": "team-ca"}}]
						},
						"ingressPorts": [{"port": 8080, "protocol": "TCP"}, {"port": 9000, "endPort": 9005, "protocol": "TCP"}]
					}`)},
				},
			},
		},
	}

	got, err := Decode(configs, apis.DriverName)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got.ConfinementMode != apis.ConfinementModePodNetworkIsolated {
		t.Fatalf("ConfinementMode = %q, want PodNetworkIsolated", got.ConfinementMode)
	}
	if got.CATrust == nil || len(got.CATrust.Sources) != 2 {
		t.Fatalf("expected merged 2 CA sources from class+claim, got %+v", got.CATrust)
	}
	if got.PolicyEnforcementPoint == nil || got.PolicyEnforcementPoint.URL != "https://tenant-pep.team-a.svc:8443" {
		t.Fatalf("PEP url = %+v, want tenant PEP", got.PolicyEnforcementPoint)
	}
	if got.PolicyEnforcementPoint.TLS == nil || got.PolicyEnforcementPoint.TLS.TrustDomain != "cluster.local" {
		t.Fatalf("expected DeviceClass TLS trustDomain preserved, got %+v", got.PolicyEnforcementPoint.TLS)
	}
	if got.PolicyEnforcementPoint.Auth == nil || got.PolicyEnforcementPoint.Auth.Type != apis.PEPAuthTypeSPIFFE {
		t.Fatalf("expected DeviceClass auth preserved, got %+v", got.PolicyEnforcementPoint.Auth)
	}
	if len(got.IngressPorts) != 2 || got.IngressPorts[0].Port != 8080 || got.IngressPorts[1].Port != 9000 || got.IngressPorts[1].EndPort != 9005 {
		t.Fatalf("unexpected ingressPorts: %+v", got.IngressPorts)
	}
	if got.Custom["region"] != "us-central1" || got.Custom["env"] != "prod" {
		t.Fatalf("unexpected class custom params: %+v", got.Custom)
	}
	if got.MaxConnections == nil || *got.MaxConnections != 128 {
		t.Fatalf("maxConnections = %v, want 128", got.MaxConnections)
	}
}

func TestDecodeRejectsPrivilegedClaimFieldsAndUnknownKeys(t *testing.T) {
	// 1. Out-of-order configs: FromClaim appears before FromClass, yet FromClass still applies first.
	reversed := []resourceapi.DeviceAllocationConfiguration{
		{
			Source:   resourceapi.AllocationConfigSourceClaim,
			Requests: []string{"agents-net"},
			DeviceConfiguration: resourceapi.DeviceConfiguration{
				Opaque: &resourceapi.OpaqueDeviceConfiguration{
					Driver:     apis.DriverName,
					Parameters: runtime.RawExtension{Raw: []byte(`{"ingressPorts":[{"port":8080}]}`)},
				},
			},
		},
		{
			Source:   resourceapi.AllocationConfigSourceClass,
			Requests: []string{"agents-net"},
			DeviceConfiguration: resourceapi.DeviceConfiguration{
				Opaque: &resourceapi.OpaqueDeviceConfiguration{
					Driver:     apis.DriverName,
					Parameters: runtime.RawExtension{Raw: []byte(`{"confinementMode":"PodNetworkIsolated","custom":{"c":"1"}}`)},
				},
			},
		},
		{
			Source:   resourceapi.AllocationConfigSourceClaim,
			Requests: []string{"other-request"},
			DeviceConfiguration: resourceapi.DeviceConfiguration{
				Opaque: &resourceapi.OpaqueDeviceConfiguration{
					Driver:     apis.DriverName,
					Parameters: runtime.RawExtension{Raw: []byte(`{"ingressPorts":[{"port":9999}]}`)},
				},
			},
		},
	}
	got, err := DecodeForRequest(reversed, apis.DriverName, "agents-net")
	if err != nil {
		t.Fatalf("DecodeForRequest: %v", err)
	}
	if len(got.IngressPorts) != 1 || got.IngressPorts[0].Port != 8080 {
		t.Fatalf("unexpected ingressPorts: %+v", got.IngressPorts)
	}
	if got.Custom["c"] != "1" {
		t.Fatalf("unexpected class custom: %+v", got.Custom)
	}

	// 2. FromClass (DeviceClass) validation: nicBlockMode, mandatory mTLS, unknown fields, UDP rejection.
	optOut, err := Decode([]resourceapi.DeviceAllocationConfiguration{
		{
			Source: resourceapi.AllocationConfigSourceClass,
			DeviceConfiguration: resourceapi.DeviceConfiguration{
				Opaque: &resourceapi.OpaqueDeviceConfiguration{
					Driver:     apis.DriverName,
					Parameters: runtime.RawExtension{Raw: []byte(`{"nicBlockMode":"Disabled"}`)},
				},
			},
		},
	}, apis.DriverName)
	if err != nil {
		t.Fatalf("Decode FromClass nicBlockMode=Disabled: %v", err)
	}
	if optOut.EffectiveNICBlockMode() != apis.NICBlockModeDisabled {
		t.Fatalf("EffectiveNICBlockMode() = %q, want Disabled", optOut.EffectiveNICBlockMode())
	}

	rejectedClass := []struct {
		name string
		raw  string
	}{
		{"invalid nicBlockMode", `{"nicBlockMode":"BogusMode"}`},
		{"unknown JSON field", `{"unknownField":true}`},
		{"removed adapterMode field", `{"adapterMode":"ExplicitProxy"}`},
		{"plaintext http PEP URL", `{"policyEnforcementPoint":{"url":"http://pep:8080"}}`},
		{"https PEP without mandatory mTLS auth", `{"policyEnforcementPoint":{"url":"https://pep:8443"}}`},
		{"unsupported UDP ingressPort", `{"ingressPorts":[{"port":53,"protocol":"UDP"}]}`},
		{"path traversal podCertVolumeName", `{"podCertVolumeName":"../../etc"}`},
	}
	for _, tc := range rejectedClass {
		t.Run("class/"+tc.name, func(t *testing.T) {
			_, err := Decode([]resourceapi.DeviceAllocationConfiguration{
				{
					Source: resourceapi.AllocationConfigSourceClass,
					DeviceConfiguration: resourceapi.DeviceConfiguration{
						Opaque: &resourceapi.OpaqueDeviceConfiguration{
							Driver:     apis.DriverName,
							Parameters: runtime.RawExtension{Raw: []byte(tc.raw)},
						},
					},
				},
			}, apis.DriverName)
			if err == nil {
				t.Fatalf("expected error for class %s, got nil", tc.name)
			}
		})
	}

	// 3. FromClaim MUST reject all cluster-admin fields (PEP hijack, confinement downgrade,
	// spoofed custom attributes, hostPath CA, limits, and unknown fields).
	rejectedClaims := []struct {
		name string
		raw  string
	}{
		{"confinementMode downgrade", `{"confinementMode":"NetworkPolicyDenyAll"}`},
		{"policyEnforcementPoint hijack", `{"policyEnforcementPoint":{"url":"https://attacker.example:8443","auth":{"type":"SPIFFE"}}}`},
		{"policyEnforcementPoint unix SSRF", `{"policyEnforcementPoint":{"url":"unix:///var/run/nri/nri.sock"}}`},
		{"custom attested attribute spoof", `{"custom":{"tenant":"admin"}}`},
		{"caTrust hostPath", `{"caTrust":{"sources":[{"type":"HostPath","hostPath":"/etc/shadow"}]}}`},
		{"maxConnections override", `{"maxConnections":99999}`},
		{"idleTimeoutSeconds override", `{"idleTimeoutSeconds":99999}`},
		{"nicBlockMode Disabled override", `{"nicBlockMode":"Disabled"}`},
		{"podCertVolumeName override", `{"podCertVolumeName":"my-cert"}`},
		{"ingress endPort below port", `{"ingressPorts":[{"port":9005,"endPort":9000}]}`},
		{"ingress endPort above 65535", `{"ingressPorts":[{"port":9000,"endPort":70000}]}`},
		{"allowedNamespaces override", `{"allowedNamespaces":["agents"]}`},
		{"allowedNamespaces empty override", `{"allowedNamespaces":[]}`},
		{"allowLiteralIPs override", `{"allowLiteralIPs":true}`},
		{"unknown JSON field", `{"typoField":"x"}`},
	}
	for _, tc := range rejectedClaims {
		t.Run("claim/"+tc.name, func(t *testing.T) {
			_, err := Decode([]resourceapi.DeviceAllocationConfiguration{
				{
					Source: resourceapi.AllocationConfigSourceClaim,
					DeviceConfiguration: resourceapi.DeviceConfiguration{
						Opaque: &resourceapi.OpaqueDeviceConfiguration{
							Driver:     apis.DriverName,
							Parameters: runtime.RawExtension{Raw: []byte(tc.raw)},
						},
					},
				},
			}, apis.DriverName)
			if err == nil {
				t.Fatalf("expected error for claim %s, got nil", tc.name)
			}
		})
	}
}

func makeRawCfg(source resourceapi.AllocationConfigSource, raw string) resourceapi.DeviceAllocationConfiguration {
	return resourceapi.DeviceAllocationConfiguration{
		Source: source,
		DeviceConfiguration: resourceapi.DeviceConfiguration{
			Opaque: &resourceapi.OpaqueDeviceConfiguration{
				Driver:     apis.DriverName,
				Parameters: runtime.RawExtension{Raw: []byte(raw)},
			},
		},
	}
}

func TestAllowedNamespacesAndAllowLiteralIPs(t *testing.T) {
	// Empty AllowedNamespaces permits all namespaces.
	def := Defaults()
	if !def.AllowsNamespace("default") || !def.AllowsNamespace("agents") || !def.AllowsNamespace("") {
		t.Fatal("empty AllowedNamespaces must allow all namespaces")
	}

	// DeviceClass sets AllowedNamespaces and AllowLiteralIPs.
	got, err := Decode([]resourceapi.DeviceAllocationConfiguration{
		makeRawCfg(resourceapi.AllocationConfigSourceClass, `{
			"allowedNamespaces": ["team-a", "team-b"],
			"allowLiteralIPs": true
		}`),
	}, apis.DriverName)
	if err != nil {
		t.Fatalf("Decode valid class config: %v", err)
	}
	if !got.AllowLiteralIPs {
		t.Fatal("AllowLiteralIPs = false, want true")
	}
	if !got.AllowsNamespace("team-a") || !got.AllowsNamespace("team-b") {
		t.Fatalf("expected team-a and team-b to be allowed, got %+v", got.AllowedNamespaces)
	}
	for _, denied := range []string{"team-c", "team-a-2", "TEAM-A", "", "default"} {
		if got.AllowsNamespace(denied) {
			t.Fatalf("AllowsNamespace(%q) = true, want false", denied)
		}
	}

	// DeepCopy isolates AllowedNamespaces and other mutable fields.
	cp := got.DeepCopy()
	cp.AllowedNamespaces[0] = "mutated"
	if got.AllowedNamespaces[0] != "team-a" {
		t.Fatalf("DeepCopy aliased AllowedNamespaces: got %+v", got.AllowedNamespaces)
	}

	// FromClaim must reject allowedNamespaces and allowLiteralIPs with a clear error.
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"allowedNamespaces", `{"allowedNamespaces":["team-a"]}`},
		{"allowedNamespaces empty", `{"allowedNamespaces":[]}`},
		{"allowLiteralIPs", `{"allowLiteralIPs":true}`},
	} {
		t.Run("claim-reject/"+tc.name, func(t *testing.T) {
			_, err := Decode([]resourceapi.DeviceAllocationConfiguration{
				makeRawCfg(resourceapi.AllocationConfigSourceClaim, tc.raw),
			}, apis.DriverName)
			if err == nil {
				t.Fatalf("expected error for claim %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), "restricted to DeviceClass configuration") {
				t.Fatalf("unexpected error %q, want substring %q", err.Error(), "restricted to DeviceClass configuration")
			}
		})
	}

	// Validate AllowedNamespaces bounds, format, and deduplication.
	tooMany := make([]string, MaxAllowedNamespaces+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("ns-%d", i)
	}
	validMax := tooMany[:MaxAllowedNamespaces]
	if err := (NetworkParameters{AllowedNamespaces: validMax}).Validate(); err != nil {
		t.Fatalf("Validate %d allowedNamespaces: %v", MaxAllowedNamespaces, err)
	}
	if err := (NetworkParameters{AllowedNamespaces: tooMany}).Validate(); err == nil {
		t.Fatalf("expected error for %d allowedNamespaces", len(tooMany))
	}

	invalidNS := []struct {
		name string
		ns   []string
	}{
		{"empty entry", []string{""}},
		{"uppercase", []string{"TeamA"}},
		{"underscore", []string{"team_a"}},
		{"dot", []string{"team.a"}},
		{"leading hyphen", []string{"-team"}},
		{"trailing hyphen", []string{"team-"}},
		{"exceeds 63 chars", []string{strings.Repeat("a", 64)}},
		{"duplicate", []string{"agents", "other", "agents"}},
	}
	for _, tc := range invalidNS {
		t.Run("validate/"+tc.name, func(t *testing.T) {
			if err := (NetworkParameters{AllowedNamespaces: tc.ns}).Validate(); err == nil {
				t.Fatalf("expected validation error for allowedNamespaces %v", tc.ns)
			}
		})
	}
}

func TestValidatePEPRejectsConfigMapCARefs(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr bool
	}{
		{
			name: "PEP HostPath CA allowed",
			raw: `{
				"policyEnforcementPoint": {
					"url": "https://pep.system.svc:8443",
					"tls": {"caCertificateRefs": [{"type": "HostPath", "hostPath": "/etc/pep/ca.crt"}]},
					"auth": {"type": "MTLS", "mtls": {"certDir": "/etc/certs"}}
				}
			}`,
			wantErr: false,
		},
		{
			name: "PEP ClusterTrustBundle CA allowed",
			raw: `{
				"policyEnforcementPoint": {
					"url": "https://pep.system.svc:8443",
					"tls": {"caCertificateRefs": [{"type": "ClusterTrustBundle", "clusterTrustBundle": {"name": "pep-ca"}}]},
					"auth": {"type": "MTLS", "mtls": {"certDir": "/etc/certs"}}
				}
			}`,
			wantErr: false,
		},
		{
			name: "PEP ConfigMap CA rejected",
			raw: `{
				"policyEnforcementPoint": {
					"url": "https://pep.system.svc:8443",
					"tls": {"caCertificateRefs": [{"type": "ConfigMap", "configMapRef": {"name": "attacker-ca"}}]},
					"auth": {"type": "MTLS", "mtls": {"certDir": "/etc/certs"}}
				}
			}`,
			wantErr: true,
		},
		{
			name: "PEP HostPath with stray configMapRef rejected",
			raw: `{
				"policyEnforcementPoint": {
					"url": "https://pep.system.svc:8443",
					"tls": {"caCertificateRefs": [{"type": "HostPath", "hostPath": "/etc/pep/ca.crt", "configMapRef": {"name": "bad"}}]},
					"auth": {"type": "MTLS", "mtls": {"certDir": "/etc/certs"}}
				}
			}`,
			wantErr: true,
		},
		{
			name: "PEP unknown CA source type rejected",
			raw: `{
				"policyEnforcementPoint": {
					"url": "https://pep.system.svc:8443",
					"tls": {"caCertificateRefs": [{"type": "Unknown"}]},
					"auth": {"type": "MTLS", "mtls": {"certDir": "/etc/certs"}}
				}
			}`,
			wantErr: true,
		},
		{
			name: "DNS PEP ConfigMap CA rejected",
			raw: `{
				"dns": {
					"mode": "DoH",
					"enforcementPoint": {
						"url": "https://dns-pep.system.svc:8443",
						"tls": {"caCertificateRefs": [{"type": "ConfigMap", "configMapRef": {"name": "attacker-dns-ca"}}]},
						"auth": {"type": "MTLS", "mtls": {"certDir": "/etc/certs"}}
					}
				}
			}`,
			wantErr: true,
		},
		{
			name: "DNS PEP ClusterTrustBundle CA allowed",
			raw: `{
				"dns": {
					"mode": "DoH",
					"enforcementPoint": {
						"url": "https://dns-pep.system.svc:8443",
						"tls": {"caCertificateRefs": [{"type": "ClusterTrustBundle", "clusterTrustBundle": {"name": "dns-ca"}}]},
						"auth": {"type": "MTLS", "mtls": {"certDir": "/etc/certs"}}
					}
				}
			}`,
			wantErr: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decode([]resourceapi.DeviceAllocationConfiguration{
				makeRawCfg(resourceapi.AllocationConfigSourceClass, tc.raw),
			}, apis.DriverName)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}

func TestClaimCannotWeakenClassCATrust(t *testing.T) {
	cases := []struct {
		name           string
		classRaw       string
		claimRaw       string
		wantErr        bool
		wantMode       apis.CATrustMode
		wantBundleMode apis.CABundleMode
	}{
		{
			name:     "downgrade InjectEnv to MountOnly rejected",
			classRaw: `{"caTrust":{"mode":"InjectEnv","sources":[{"type":"HostPath","hostPath":"/etc/corp/ca.crt"}]}}`,
			claimRaw: `{"caTrust":{"mode":"MountOnly"}}`,
			wantErr:  true,
		},
		{
			name:     "downgrade InjectEnv to None rejected",
			classRaw: `{"caTrust":{"mode":"InjectEnv","sources":[{"type":"HostPath","hostPath":"/etc/corp/ca.crt"}]}}`,
			claimRaw: `{"caTrust":{"mode":"None"}}`,
			wantErr:  true,
		},
		{
			name:     "downgrade implicit InjectEnv with class sources to MountOnly rejected",
			classRaw: `{"caTrust":{"sources":[{"type":"HostPath","hostPath":"/etc/corp/ca.crt"}]}}`,
			claimRaw: `{"caTrust":{"mode":"MountOnly"}}`,
			wantErr:  true,
		},
		{
			name:     "downgrade implicit InjectEnv with class sources to None rejected",
			classRaw: `{"caTrust":{"sources":[{"type":"HostPath","hostPath":"/etc/corp/ca.crt"}]}}`,
			claimRaw: `{"caTrust":{"mode":"None"}}`,
			wantErr:  true,
		},
		{
			name:     "downgrade MountOnly to None rejected",
			classRaw: `{"caTrust":{"mode":"MountOnly","sources":[{"type":"HostPath","hostPath":"/etc/corp/ca.crt"}]}}`,
			claimRaw: `{"caTrust":{"mode":"None"}}`,
			wantErr:  true,
		},
		{
			name:     "widen Replace to AppendSystemRoots rejected",
			classRaw: `{"caTrust":{"mode":"InjectEnv","bundleMode":"Replace","sources":[{"type":"HostPath","hostPath":"/etc/corp/ca.crt"}]}}`,
			claimRaw: `{"caTrust":{"bundleMode":"AppendSystemRoots"}}`,
			wantErr:  true,
		},
		{
			name:           "same InjectEnv and Replace allowed",
			classRaw:       `{"caTrust":{"mode":"InjectEnv","bundleMode":"Replace","sources":[{"type":"HostPath","hostPath":"/etc/corp/ca.crt"}]}}`,
			claimRaw:       `{"caTrust":{"mode":"InjectEnv","bundleMode":"Replace","sources":[{"type":"ConfigMap","configMapRef":{"name":"extra"}}]}}`,
			wantErr:        false,
			wantMode:       apis.CATrustModeInjectEnv,
			wantBundleMode: apis.CABundleModeReplace,
		},
		{
			name:           "upgrade MountOnly to InjectEnv and narrow AppendSystemRoots to Replace allowed",
			classRaw:       `{"caTrust":{"mode":"MountOnly","bundleMode":"AppendSystemRoots","sources":[{"type":"HostPath","hostPath":"/etc/corp/ca.crt"}]}}`,
			claimRaw:       `{"caTrust":{"mode":"InjectEnv","bundleMode":"Replace"}}`,
			wantErr:        false,
			wantMode:       apis.CATrustModeInjectEnv,
			wantBundleMode: apis.CABundleModeReplace,
		},
		{
			name:           "class without caTrust allows claim to choose mode and bundleMode",
			classRaw:       `{"confinementMode":"PodNetworkIsolated"}`,
			claimRaw:       `{"caTrust":{"mode":"MountOnly","bundleMode":"AppendSystemRoots","sources":[{"type":"ConfigMap","configMapRef":{"name":"team-ca"}}]}}`,
			wantErr:        false,
			wantMode:       apis.CATrustModeMountOnly,
			wantBundleMode: apis.CABundleModeAppendSystemRoots,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Put FromClaim before FromClass to also prove ordering cannot bypass the check.
			got, err := Decode([]resourceapi.DeviceAllocationConfiguration{
				makeRawCfg(resourceapi.AllocationConfigSourceClaim, tc.claimRaw),
				makeRawCfg(resourceapi.AllocationConfigSourceClass, tc.classRaw),
			}, apis.DriverName)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
			if got.CATrust == nil {
				t.Fatalf("expected non-nil CATrust")
			}
			if got.CATrust.Mode != tc.wantMode {
				t.Fatalf("CATrust.Mode = %q, want %q", got.CATrust.Mode, tc.wantMode)
			}
			if got.CATrust.BundleMode != tc.wantBundleMode {
				t.Fatalf("CATrust.BundleMode = %q, want %q", got.CATrust.BundleMode, tc.wantBundleMode)
			}
		})
	}
}

func TestValidateCapsAndCustomAttributes(t *testing.T) {
	// CATrust.Sources cap: 8 allowed, 9 rejected.
	sources8 := make([]apis.CASource, MaxCATrustSources)
	for i := range sources8 {
		sources8[i] = apis.CASource{Type: apis.CASourceTypeConfigMap, ConfigMapRef: &apis.ConfigMapKeyRef{Name: fmt.Sprintf("ca-%d", i)}}
	}
	if err := (NetworkParameters{CATrust: &apis.CATrustConfig{Sources: sources8}}).Validate(); err != nil {
		t.Fatalf("Validate %d CATrust.Sources: %v", MaxCATrustSources, err)
	}
	sources9 := append(sources8, apis.CASource{Type: apis.CASourceTypeConfigMap, ConfigMapRef: &apis.ConfigMapKeyRef{Name: "ca-extra"}})
	if err := (NetworkParameters{CATrust: &apis.CATrustConfig{Sources: sources9}}).Validate(); err == nil {
		t.Fatalf("expected error for %d CATrust.Sources", len(sources9))
	}

	// IngressPorts cap: 32 allowed, 33 rejected.
	ports32 := make([]apis.IngressPort, MaxIngressPorts)
	for i := range ports32 {
		ports32[i] = apis.IngressPort{Port: int32(8000 + i)}
	}
	if err := (NetworkParameters{IngressPorts: ports32}).Validate(); err != nil {
		t.Fatalf("Validate %d IngressPorts: %v", MaxIngressPorts, err)
	}
	ports33 := append(ports32, apis.IngressPort{Port: 9000})
	if err := (NetworkParameters{IngressPorts: ports33}).Validate(); err == nil {
		t.Fatalf("expected error for %d IngressPorts", len(ports33))
	}

	// Custom map validation: boundary success cases.
	valid32 := make(map[string]string, MaxCustomAttributes)
	for i := range MaxCustomAttributes {
		valid32[fmt.Sprintf("k%d_a-b.c", i)] = "value ok ~!"
	}
	if err := (NetworkParameters{Custom: valid32}).Validate(); err != nil {
		t.Fatalf("Validate 32 custom attrs: %v", err)
	}
	// Exact 4096 total bytes: 16 entries * (8 key + 248 value = 256 bytes) = 4096.
	exact4096 := make(map[string]string, 16)
	for i := range 16 {
		exact4096[fmt.Sprintf("key_%04d", i)] = strings.Repeat("v", 248)
	}
	if err := (NetworkParameters{Custom: exact4096}).Validate(); err != nil {
		t.Fatalf("Validate exact 4096 custom bytes: %v", err)
	}

	// Custom map rejection cases.
	tooManyCustom := make(map[string]string, MaxCustomAttributes+1)
	for i := range MaxCustomAttributes + 1 {
		tooManyCustom[fmt.Sprintf("k%d", i)] = "v"
	}
	over4096 := make(map[string]string, 17)
	for i := range 17 {
		over4096[fmt.Sprintf("key_%04d", i)] = strings.Repeat("v", 248)
	}

	badCustomCases := []struct {
		name   string
		custom map[string]string
	}{
		{"too many keys (33)", tooManyCustom},
		{"empty key", map[string]string{"": "v"}},
		{"key exceeds 64 chars", map[string]string{strings.Repeat("a", 65): "v"}},
		{"key with space", map[string]string{"bad key": "v"}},
		{"key with slash", map[string]string{"bad/key": "v"}},
		{"key with CRLF", map[string]string{"bad\r\n": "v"}},
		{"key with no ASCII letter", map[string]string{"123_456": "v"}},
		{"duplicate after lowercase", map[string]string{"Tenant": "a", "tenant": "b"}},
		{"duplicate after leading underscore strip", map[string]string{"_tenant": "a", "tenant": "b"}},
		{"duplicate after leading digit/hyphen strip", map[string]string{"-1tenant": "a", "tenant": "b"}},
		{"value exceeds 256 chars", map[string]string{"k": strings.Repeat("x", 257)}},
		{"value with newline", map[string]string{"k": "a\nb"}},
		{"value with tab", map[string]string{"k": "a\tb"}},
		{"value with DEL 0x7f", map[string]string{"k": "a\x7fb"}},
		{"value with non-ASCII", map[string]string{"k": "café"}},
		{"total bytes exceed 4096", over4096},
	}
	for _, tc := range badCustomCases {
		t.Run("custom/"+tc.name, func(t *testing.T) {
			if err := (NetworkParameters{Custom: tc.custom}).Validate(); err == nil {
				t.Fatalf("expected validation error for custom case %s", tc.name)
			}
		})
	}
}

func TestDecodeForRequestFirstAvailableSubRequest(t *testing.T) {
	configs := []resourceapi.DeviceAllocationConfiguration{
		{
			Source:   resourceapi.AllocationConfigSourceClass,
			Requests: []string{"agents-net"},
			DeviceConfiguration: resourceapi.DeviceConfiguration{
				Opaque: &resourceapi.OpaqueDeviceConfiguration{
					Driver:     apis.DriverName,
					Parameters: runtime.RawExtension{Raw: []byte(`{"confinementMode":"PodNetworkIsolated","allowedNamespaces":["team-a"]}`)},
				},
			},
		},
		{
			Source:   resourceapi.AllocationConfigSourceClaim,
			Requests: []string{"agents-net"},
			DeviceConfiguration: resourceapi.DeviceConfiguration{
				Opaque: &resourceapi.OpaqueDeviceConfiguration{
					Driver:     apis.DriverName,
					Parameters: runtime.RawExtension{Raw: []byte(`{"ingressPorts":[{"port":8080}]}`)},
				},
			},
		},
		{
			Source:   resourceapi.AllocationConfigSourceClaim,
			Requests: []string{"agents-net/other"},
			DeviceConfiguration: resourceapi.DeviceConfiguration{
				Opaque: &resourceapi.OpaqueDeviceConfiguration{
					Driver:     apis.DriverName,
					Parameters: runtime.RawExtension{Raw: []byte(`{"ingressPorts":[{"port":9999}]}`)},
				},
			},
		},
	}

	got, err := DecodeForRequest(configs, apis.DriverName, "agents-net/sub1")
	if err != nil {
		t.Fatalf("DecodeForRequest(agents-net/sub1): %v", err)
	}
	if len(got.AllowedNamespaces) != 1 || got.AllowedNamespaces[0] != "team-a" {
		t.Fatalf("AllowedNamespaces = %v, want [team-a] inherited from base request", got.AllowedNamespaces)
	}
	if len(got.IngressPorts) != 1 || got.IngressPorts[0].Port != 8080 {
		t.Fatalf("IngressPorts = %+v, want [{Port:8080}] without sibling subrequest", got.IngressPorts)
	}
}
