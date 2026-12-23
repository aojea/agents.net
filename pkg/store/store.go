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

// Package store provides the in-memory and BoltDB tmpfs checkpoint store that
// bridges DRA slow-path PrepareResourceClaims and NRI fast-path hooks across
// dra-agents-net DaemonSet restarts.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/aojea/agents.net/pkg/catrust"
	"github.com/aojea/agents.net/pkg/params"
)

// ErrClaimConflict is returned by Upsert when a PodUID is already bound to a
// different non-empty DRA ResourceClaim UID.
var ErrClaimConflict = errors.New("pod already bound to a different claim UID")

// SocketPaths holds the per-Pod host directories and Unix socket paths created
// during DRA PrepareResourceClaims and bind-mounted by NRI CreateContainer.
type SocketPaths struct {
	PodRootDir       string `json:"podRootDir"`
	EgressDir        string `json:"egressDir"`
	EgressSocketPath string `json:"egressSocketPath"`
	ResolvConfPath   string `json:"resolvConfPath,omitempty"`
}

// PodConfig holds the checkpointed plumbing state for one sandbox Pod on this node.
type PodConfig struct {
	PodUID            types.UID                  `json:"podUID"`
	PodName           string                     `json:"podName,omitempty"`
	PodNamespace      string                     `json:"podNamespace,omitempty"`
	ServiceAccount    string                     `json:"serviceAccount,omitempty"`
	ClaimUID          types.UID                  `json:"claimUID"`
	ClaimNamespace    string                     `json:"claimNamespace"`
	ClaimName         string                     `json:"claimName"`
	DeviceName        string                     `json:"deviceName"`
	PoolName          string                     `json:"poolName"`
	ShareID           string                     `json:"shareID,omitempty"`
	SandboxID         string                     `json:"sandboxID,omitempty"`
	ConfinedSandboxID string                     `json:"confinedSandboxID,omitempty"`
	NetNS             string                     `json:"netNS,omitempty"`
	NetNSDev          uint64                     `json:"netNSDev,omitempty"`
	NetNSIno          uint64                     `json:"netNSIno,omitempty"`
	GuestIP           string                     `json:"guestIP,omitempty"`
	Parameters        params.NetworkParameters   `json:"parameters"`
	SocketPaths       SocketPaths                `json:"socketPaths"`
	CABundle          catrust.MaterializedBundle `json:"caBundle,omitzero"`
	LastNRIActivity   time.Time                  `json:"lastNRIActivity,omitzero"`
}

// Backend abstracts persistent checkpoint storage (BoltDB on tmpfs in production, nil in memory-only tests).
type Backend interface {
	Put(podUID types.UID, data []byte) error
	Delete(podUID types.UID) error
	LoadAll() (map[types.UID][]byte, error)
	Close() error
}

type claimNameKey struct {
	namespace string
	name      string
}

// PodConfigStore is a concurrency-safe cache of active sandbox Pod plumbing state
// backed by an optional persistent checkpoint Backend.
type PodConfigStore struct {
	mu          sync.RWMutex
	byPod       map[types.UID]PodConfig
	byClaim     map[types.UID]types.UID
	byClaimName map[claimNameKey]types.UID
	backend     Backend
}

// New creates a PodConfigStore and hydrates any checkpointed records from backend.
func New(backend Backend) (*PodConfigStore, error) {
	s := &PodConfigStore{
		byPod:       make(map[types.UID]PodConfig),
		byClaim:     make(map[types.UID]types.UID),
		byClaimName: make(map[claimNameKey]types.UID),
		backend:     backend,
	}
	if backend != nil {
		raws, err := backend.LoadAll()
		if err != nil {
			return nil, fmt.Errorf("load checkpointed pod configs: %w", err)
		}
		for uid, data := range raws {
			var cfg PodConfig
			if err := json.Unmarshal(data, &cfg); err != nil {
				return nil, fmt.Errorf("unmarshal checkpoint for pod %s: %w", uid, err)
			}
			if cfg.PodUID == "" {
				cfg.PodUID = uid
			}
			s.byPod[cfg.PodUID] = cfg
			if cfg.ClaimUID != "" {
				s.byClaim[cfg.ClaimUID] = cfg.PodUID
			}
			if cfg.ClaimName != "" {
				s.byClaimName[claimNameKey{namespace: cfg.ClaimNamespace, name: cfg.ClaimName}] = cfg.PodUID
			}
		}
	}
	return s, nil
}

// Upsert stores cfg in memory and persists it to the checkpoint backend.
func (s *PodConfigStore) Upsert(cfg PodConfig) error {
	if cfg.PodUID == "" {
		return fmt.Errorf("podUID is required")
	}
	cloned := clonePodConfig(cfg)

	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.byPod[cloned.PodUID]; ok && prev.ClaimUID != "" && cloned.ClaimUID != "" && prev.ClaimUID != cloned.ClaimUID {
		return fmt.Errorf("%w: pod %s already bound to claim %s, rejecting claim %s", ErrClaimConflict, cloned.PodUID, prev.ClaimUID, cloned.ClaimUID)
	}
	if cloned.ClaimUID != "" {
		if prevPod, ok := s.byClaim[cloned.ClaimUID]; ok && prevPod != cloned.PodUID {
			return fmt.Errorf("%w: claim %s already bound to pod %s, rejecting pod %s", ErrClaimConflict, cloned.ClaimUID, prevPod, cloned.PodUID)
		}
	}
	if s.backend != nil {
		data, err := json.Marshal(cloned)
		if err != nil {
			return fmt.Errorf("marshal pod config: %w", err)
		}
		if err := s.backend.Put(cloned.PodUID, data); err != nil {
			return fmt.Errorf("checkpoint pod config %s: %w", cloned.PodUID, err)
		}
	}
	if prev, ok := s.byPod[cloned.PodUID]; ok {
		if prev.ClaimUID != "" && prev.ClaimUID != cloned.ClaimUID && s.byClaim[prev.ClaimUID] == cloned.PodUID {
			delete(s.byClaim, prev.ClaimUID)
		}
		prevKey := claimNameKey{namespace: prev.ClaimNamespace, name: prev.ClaimName}
		newKey := claimNameKey{namespace: cloned.ClaimNamespace, name: cloned.ClaimName}
		if prev.ClaimName != "" && prevKey != newKey && s.byClaimName[prevKey] == cloned.PodUID {
			delete(s.byClaimName, prevKey)
		}
	}
	s.byPod[cloned.PodUID] = cloned
	if cloned.ClaimUID != "" {
		s.byClaim[cloned.ClaimUID] = cloned.PodUID
	}
	if cloned.ClaimName != "" {
		s.byClaimName[claimNameKey{namespace: cloned.ClaimNamespace, name: cloned.ClaimName}] = cloned.PodUID
	}
	return nil
}

// Get returns a defensive copy of the PodConfig for podUID.
func (s *PodConfigStore) Get(podUID types.UID) (PodConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg, ok := s.byPod[podUID]
	if !ok {
		return PodConfig{}, false
	}
	return clonePodConfig(cfg), true
}

// GetByClaimUID looks up a PodConfig using its DRA ResourceClaim UID.
func (s *PodConfigStore) GetByClaimUID(claimUID types.UID) (PodConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	podUID, ok := s.byClaim[claimUID]
	if !ok {
		return PodConfig{}, false
	}
	cfg, ok := s.byPod[podUID]
	if !ok {
		return PodConfig{}, false
	}
	return clonePodConfig(cfg), true
}

// GetByClaimName looks up a PodConfig using its DRA ResourceClaim namespace and name.
func (s *PodConfigStore) GetByClaimName(namespace, name string) (PodConfig, bool) {
	if name == "" {
		return PodConfig{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	podUID, ok := s.byClaimName[claimNameKey{namespace: namespace, name: name}]
	if !ok {
		return PodConfig{}, false
	}
	cfg, ok := s.byPod[podUID]
	if !ok {
		return PodConfig{}, false
	}
	return clonePodConfig(cfg), true
}

// UpdateNetNS records the Pod network namespace path and optionally updates the
// NRI activity timestamp when now is non-zero.
func (s *PodConfigStore) UpdateNetNS(podUID types.UID, netNS string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, ok := s.byPod[podUID]
	if !ok {
		return nil
	}
	cfg.NetNS = netNS
	if !now.IsZero() {
		cfg.LastNRIActivity = now
	}
	if err := s.persistLocked(podUID, cfg); err != nil {
		return err
	}
	s.byPod[podUID] = cfg
	return nil
}

// UpdateSandbox records the current CRI PodSandbox ID and network namespace path
// (or clears both on RemovePodSandbox) and optionally updates LastNRIActivity.
func (s *PodConfigStore) UpdateSandbox(podUID types.UID, sandboxID, netNS string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, ok := s.byPod[podUID]
	if !ok {
		return nil
	}
	cfg.SandboxID = sandboxID
	cfg.NetNS = netNS
	if sandboxID == "" || (cfg.ConfinedSandboxID != "" && cfg.ConfinedSandboxID != sandboxID) {
		cfg.ConfinedSandboxID = ""
		cfg.NetNSDev = 0
		cfg.NetNSIno = 0
	}
	if !now.IsZero() {
		cfg.LastNRIActivity = now
	}
	if err := s.persistLocked(podUID, cfg); err != nil {
		return err
	}
	s.byPod[podUID] = cfg
	return nil
}

// UpdateConfinedSandbox records the CRI PodSandbox ID whose network namespace
// confinement succeeded (or clears it when sandboxID is empty).
func (s *PodConfigStore) UpdateConfinedSandbox(podUID types.UID, sandboxID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, ok := s.byPod[podUID]
	if !ok {
		return nil
	}
	cfg.ConfinedSandboxID = sandboxID
	if err := s.persistLocked(podUID, cfg); err != nil {
		return err
	}
	s.byPod[podUID] = cfg
	return nil
}

// UpdateNetNSIdentity records the verified Linux nsfs (dev, ino) identity of
// the Pod's network namespace so later dials can detect path or PID reuse.
func (s *PodConfigStore) UpdateNetNSIdentity(podUID types.UID, dev, ino uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, ok := s.byPod[podUID]
	if !ok {
		return nil
	}
	cfg.NetNSDev = dev
	cfg.NetNSIno = ino
	if err := s.persistLocked(podUID, cfg); err != nil {
		return err
	}
	s.byPod[podUID] = cfg
	return nil
}

// UpdateGuestIP records the sandbox guest IP used for L2 inbound delivery
// (for example a gVisor or microVM Pod attached to kube-netstack over L2).
func (s *PodConfigStore) UpdateGuestIP(podUID types.UID, guestIP string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, ok := s.byPod[podUID]
	if !ok {
		return nil
	}
	cfg.GuestIP = guestIP
	if err := s.persistLocked(podUID, cfg); err != nil {
		return err
	}
	s.byPod[podUID] = cfg
	return nil
}

// UpdateIdentity refreshes the attested Pod metadata for podUID.
func (s *PodConfigStore) UpdateIdentity(podUID types.UID, podName, podNamespace, sa string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, ok := s.byPod[podUID]
	if !ok {
		return nil
	}
	if podName != "" {
		cfg.PodName = podName
	}
	if podNamespace != "" {
		cfg.PodNamespace = podNamespace
	}
	if sa != "" {
		cfg.ServiceAccount = sa
	}
	if err := s.persistLocked(podUID, cfg); err != nil {
		return err
	}
	s.byPod[podUID] = cfg
	return nil
}

func (s *PodConfigStore) persistLocked(podUID types.UID, cfg PodConfig) error {
	if s.backend == nil {
		return nil
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.backend.Put(podUID, data)
}

// TouchNRIActivity updates the in-memory NRI activity timestamp for podUID.
func (s *PodConfigStore) TouchNRIActivity(podUID types.UID, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg, ok := s.byPod[podUID]; ok {
		cfg.LastNRIActivity = now
		s.byPod[podUID] = cfg
	}
}

// GetPodNRIActivities returns a snapshot mapping every tracked Pod UID to its
// most recent NRI activity timestamp (zero if PrepareResourceClaims ran but no
// NRI hook has executed for the Pod yet).
func (s *PodConfigStore) GetPodNRIActivities() map[types.UID]time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[types.UID]time.Time, len(s.byPod))
	for uid, cfg := range s.byPod {
		out[uid] = cfg.LastNRIActivity
	}
	return out
}

// Delete removes podUID from memory and the checkpoint backend.
func (s *PodConfigStore) Delete(podUID types.UID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.backend != nil {
		if err := s.backend.Delete(podUID); err != nil {
			return fmt.Errorf("delete checkpoint for pod %s: %w", podUID, err)
		}
	}
	cfg, existed := s.byPod[podUID]
	delete(s.byPod, podUID)
	if existed {
		if cfg.ClaimUID != "" && s.byClaim[cfg.ClaimUID] == podUID {
			delete(s.byClaim, cfg.ClaimUID)
		}
		if cfg.ClaimName != "" {
			key := claimNameKey{namespace: cfg.ClaimNamespace, name: cfg.ClaimName}
			if s.byClaimName[key] == podUID {
				delete(s.byClaimName, key)
			}
		}
	}
	return nil
}

// ListPodUIDs returns all tracked Pod UIDs.
func (s *PodConfigStore) ListPodUIDs() []types.UID {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]types.UID, 0, len(s.byPod))
	for uid := range s.byPod {
		out = append(out, uid)
	}
	return out
}

// Close closes the underlying checkpoint backend if configured.
func (s *PodConfigStore) Close() error {
	if s.backend == nil {
		return nil
	}
	return s.backend.Close()
}

func clonePodConfig(cfg PodConfig) PodConfig {
	out := cfg
	if dp := cfg.Parameters.DeepCopy(); dp != nil {
		out.Parameters = *dp
	}
	return out
}
