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

package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/aojea/agents.net/pkg/apis"
	"github.com/aojea/agents.net/pkg/params"
)

func TestBoltStoreCheckpointAndReload(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.db")

	b1, err := OpenBolt(dbPath)
	if err != nil {
		t.Fatalf("OpenBolt 1: %v", err)
	}
	s1, err := New(b1)
	if err != nil {
		t.Fatalf("New 1: %v", err)
	}

	podUID := types.UID("pod-uid-1")
	claimUID := types.UID("claim-uid-1")
	cfg := PodConfig{
		PodUID:         podUID,
		PodName:        "sb-1",
		PodNamespace:   "agents",
		ClaimUID:       claimUID,
		ClaimNamespace: "agents",
		ClaimName:      "sb-1-network",
		DeviceName:     "agents-net",
		PoolName:       "node-1",
		ShareID:        "11111111-1111-1111-1111-111111111111",
		Parameters: params.NetworkParameters{
			ConfinementMode: apis.ConfinementModePodNetworkIsolated,
			PolicyEnforcementPoint: &apis.PolicyEnforcementPointConfig{
				URL: "https://portal.sandbox-system.svc:8443",
			},
			Custom: map[string]string{"tenant": "alpha"},
		},
		SocketPaths: SocketPaths{
			PodRootDir:       "/run/dra-agents-net/pod-uid-1",
			EgressDir:        "/run/dra-agents-net/pod-uid-1/egress",
			EgressSocketPath: "/run/dra-agents-net/pod-uid-1/egress/egress.sock",
		},
	}
	if err := s1.Upsert(cfg); err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	if err := s1.UpdateSandbox(podUID, "sb-id-1", "/var/run/netns/cni-1", time.Now().UTC()); err != nil {
		t.Fatalf("UpdateSandbox: %v", err)
	}
	if err := s1.UpdateConfinedSandbox(podUID, "sb-id-1"); err != nil {
		t.Fatalf("UpdateConfinedSandbox: %v", err)
	}
	if err := s1.UpdateNetNSIdentity(podUID, 42, 9001); err != nil {
		t.Fatalf("UpdateNetNSIdentity: %v", err)
	}
	if err := s1.UpdateGuestIP(podUID, "10.244.0.8"); err != nil {
		t.Fatalf("UpdateGuestIP: %v", err)
	}
	if err := s1.UpdateIdentity(podUID, "sb-1", "agents", "coding-sa"); err != nil {
		t.Fatalf("UpdateIdentity: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	b2, err := OpenBolt(dbPath)
	if err != nil {
		t.Fatalf("OpenBolt 2: %v", err)
	}
	defer func() { _ = b2.Close() }()
	s2, err := New(b2)
	if err != nil {
		t.Fatalf("New 2: %v", err)
	}

	got, ok := s2.Get(podUID)
	if !ok {
		t.Fatalf("expected pod %s after reload", podUID)
	}
	if got.ServiceAccount != "coding-sa" || got.ShareID != "11111111-1111-1111-1111-111111111111" || got.GuestIP != "10.244.0.8" {
		t.Fatalf("identity/shareID/guestIP lost after reload: %+v", got)
	}
	if got.SandboxID != "sb-id-1" || got.ConfinedSandboxID != "sb-id-1" {
		t.Fatalf("sandboxID/confinedSandboxID lost after reload: sandboxID=%q confinedSandboxID=%q", got.SandboxID, got.ConfinedSandboxID)
	}
	if got.NetNSDev != 42 || got.NetNSIno != 9001 {
		t.Fatalf("netns identity lost after reload: dev=%d ino=%d, want 42/9001", got.NetNSDev, got.NetNSIno)
	}
	// Updating with the same sandbox ID preserves ConfinedSandboxID; changing or clearing it clears ConfinedSandboxID.
	if err := s2.UpdateSandbox(podUID, "sb-id-1", "/var/run/netns/cni-1", time.Time{}); err != nil {
		t.Fatalf("UpdateSandbox same id: %v", err)
	}
	if afterSame, _ := s2.Get(podUID); afterSame.ConfinedSandboxID != "sb-id-1" {
		t.Fatalf("ConfinedSandboxID cleared on same sandbox ID: %+v", afterSame)
	}
	if err := s2.UpdateSandbox(podUID, "sb-id-2", "/var/run/netns/cni-2", time.Time{}); err != nil {
		t.Fatalf("UpdateSandbox new id: %v", err)
	}
	if afterNew, _ := s2.Get(podUID); afterNew.ConfinedSandboxID != "" {
		t.Fatalf("ConfinedSandboxID not cleared when sandbox ID changed: %+v", afterNew)
	}
	if got.Parameters.PolicyEnforcementPoint == nil || got.Parameters.PolicyEnforcementPoint.URL != "https://portal.sandbox-system.svc:8443" {
		t.Fatalf("policyEnforcementPoint lost after reload: %+v", got.Parameters.PolicyEnforcementPoint)
	}
	if got.Parameters.Custom["tenant"] != "alpha" {
		t.Fatalf("custom param lost after reload: %+v", got.Parameters.Custom)
	}
	if byClaim, ok := s2.GetByClaimUID(claimUID); !ok || byClaim.PodUID != podUID {
		t.Fatalf("GetByClaimUID failed after reload: ok=%v got=%+v", ok, byClaim)
	}
	if byName, ok := s2.GetByClaimName("agents", "sb-1-network"); !ok || byName.PodUID != podUID {
		t.Fatalf("GetByClaimName failed after reload: ok=%v got=%+v", ok, byName)
	}

	if err := s2.Delete(podUID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, ok := s2.Get(podUID); ok {
		t.Fatalf("expected pod deleted")
	}
	if _, ok := s2.GetByClaimName("agents", "sb-1-network"); ok {
		t.Fatalf("expected claim name index removed on delete")
	}
}

func TestUpsertRejectsConflictingClaimAndAllowsIdempotentRetry(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "conflict.db")
	backend, err := OpenBolt(dbPath)
	if err != nil {
		t.Fatalf("OpenBolt: %v", err)
	}
	defer func() { _ = backend.Close() }()

	st, err := New(backend)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	const (
		podUID = types.UID("pod-shared-uid")
		claimA = types.UID("claim-a")
		claimB = types.UID("claim-b")
	)

	if err := st.Upsert(PodConfig{
		PodUID:            podUID,
		ClaimUID:          claimA,
		ClaimName:         "net-a",
		SandboxID:         "sb-1",
		ConfinedSandboxID: "sb-1",
	}); err != nil {
		t.Fatalf("initial Upsert: %v", err)
	}

	// Conflicting ClaimUID for the same PodUID must fail with ErrClaimConflict
	// and leave both memory and BoltDB state untouched.
	err = st.Upsert(PodConfig{
		PodUID:    podUID,
		ClaimUID:  claimB,
		ClaimName: "net-b",
	})
	if !errors.Is(err, ErrClaimConflict) {
		t.Fatalf("conflicting Upsert err = %v, want ErrClaimConflict", err)
	}

	// Conflicting PodUID for an already-bound ClaimUID must also fail with ErrClaimConflict.
	err = st.Upsert(PodConfig{
		PodUID:    types.UID("pod-other-uid"),
		ClaimUID:  claimA,
		ClaimName: "net-a",
	})
	if !errors.Is(err, ErrClaimConflict) {
		t.Fatalf("duplicate ClaimUID across pods err = %v, want ErrClaimConflict", err)
	}
	if _, ok := st.Get("pod-other-uid"); ok {
		t.Fatal("pod-other-uid was inserted despite ClaimUID conflict")
	}

	got, ok := st.Get(podUID)
	if !ok || got.ClaimUID != claimA || got.ClaimName != "net-a" || got.ConfinedSandboxID != "sb-1" {
		t.Fatalf("pod config mutated after conflict: ok=%v got=%+v", ok, got)
	}
	if byA, ok := st.GetByClaimUID(claimA); !ok || byA.PodUID != podUID {
		t.Fatalf("claimA index evicted after conflict: ok=%v got=%+v", ok, byA)
	}
	if _, ok := st.GetByClaimUID(claimB); ok {
		t.Fatalf("claimB unexpectedly indexed after conflict")
	}

	// Idempotent retry for the same ClaimUID must succeed.
	if err := st.Upsert(PodConfig{
		PodUID:            podUID,
		ClaimUID:          claimA,
		ClaimName:         "net-a-updated",
		SandboxID:         "sb-1",
		ConfinedSandboxID: "sb-1",
	}); err != nil {
		t.Fatalf("idempotent retry Upsert failed: %v", err)
	}
	got, ok = st.Get(podUID)
	if !ok || got.ClaimName != "net-a-updated" || got.ConfinedSandboxID != "sb-1" {
		t.Fatalf("idempotent retry not reflected: ok=%v got=%+v", ok, got)
	}
	if _, ok := st.GetByClaimName("", "net-a"); ok {
		t.Fatalf("stale claim name net-a still indexed after update")
	}
	if byUpdated, ok := st.GetByClaimName("", "net-a-updated"); !ok || byUpdated.PodUID != podUID {
		t.Fatalf("updated claim name net-a-updated not indexed: ok=%v got=%+v", ok, byUpdated)
	}

	// Reload from BoltDB and verify conflict did not corrupt persisted checkpoint.
	reloaded, err := New(backend)
	if err != nil {
		t.Fatalf("New reload: %v", err)
	}
	gotReloaded, ok := reloaded.Get(podUID)
	if !ok || gotReloaded.ClaimUID != claimA || gotReloaded.ClaimName != "net-a-updated" || gotReloaded.ConfinedSandboxID != "sb-1" {
		t.Fatalf("reloaded pod config = (ok=%v, %+v), want claimA/net-a-updated/sb-1", ok, gotReloaded)
	}
}
