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

//go:build linux

package driver

import (
	"errors"
	"net"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/aojea/agents.net/internal/testutils"
	"github.com/aojea/agents.net/pkg/socketat"
)

func TestHasLeadingMatchAllDrop(t *testing.T) {
	dropAt := func(prio uint16, proto uint16) *netlink.MatchAll {
		return &netlink.MatchAll{
			FilterAttrs: netlink.FilterAttrs{
				Priority: prio,
				Protocol: proto,
			},
			Actions: []netlink.Action{
				&netlink.GenericAction{ActionAttrs: netlink.ActionAttrs{Action: netlink.TC_ACT_SHOT}},
			},
		}
	}
	u32At := func(prio uint16) *netlink.U32 {
		return &netlink.U32{
			FilterAttrs: netlink.FilterAttrs{
				Priority: prio,
				Protocol: unix.ETH_P_ALL,
			},
		}
	}

	tests := []struct {
		name    string
		filters []netlink.Filter
		want    bool
	}{
		{
			name:    "empty",
			filters: nil,
			want:    false,
		},
		{
			name:    "single matchall drop",
			filters: []netlink.Filter{dropAt(1, unix.ETH_P_ALL)},
			want:    true,
		},
		{
			name:    "matchall drop precedes higher-numbered filter",
			filters: []netlink.Filter{dropAt(1, unix.ETH_P_ALL), u32At(10)},
			want:    true,
		},
		{
			name:    "matchall drop at lower priority number wins over higher-numbered filter listed first",
			filters: []netlink.Filter{u32At(10), dropAt(1, unix.ETH_P_ALL)},
			want:    true,
		},
		{
			name:    "non-drop filter preceding matchall drop at same minPrio is rejected",
			filters: []netlink.Filter{u32At(1), dropAt(1, unix.ETH_P_ALL)},
			want:    false,
		},
		{
			name:    "non-drop filter at lower priority number precedes matchall drop",
			filters: []netlink.Filter{u32At(1), dropAt(2, unix.ETH_P_ALL)},
			want:    false,
		},
		{
			name:    "protocol not ETH_P_ALL is rejected",
			filters: []netlink.Filter{dropAt(1, unix.ETH_P_IP), dropAt(1, unix.ETH_P_ALL)},
			want:    false,
		},
		{
			name: "non-drop action before TC_ACT_SHOT is rejected",
			filters: []netlink.Filter{
				&netlink.MatchAll{
					FilterAttrs: netlink.FilterAttrs{Priority: 1, Protocol: unix.ETH_P_ALL},
					Actions: []netlink.Action{
						&netlink.GenericAction{ActionAttrs: netlink.ActionAttrs{Action: netlink.TC_ACT_OK}},
						&netlink.GenericAction{ActionAttrs: netlink.ActionAttrs{Action: netlink.TC_ACT_SHOT}},
					},
				},
			},
			want: false,
		},
		{
			name: "matchall drop on non-zero chain is ignored",
			filters: []netlink.Filter{
				&netlink.MatchAll{
					FilterAttrs: netlink.FilterAttrs{Priority: 1, Protocol: unix.ETH_P_ALL, Chain: new(uint32(1))},
					Actions: []netlink.Action{
						&netlink.GenericAction{ActionAttrs: netlink.ActionAttrs{Action: netlink.TC_ACT_SHOT}},
					},
				},
			},
			want: false,
		},
		{
			name: "matchall drop on explicit chain 0 is accepted",
			filters: []netlink.Filter{
				&netlink.MatchAll{
					FilterAttrs: netlink.FilterAttrs{Priority: 1, Protocol: unix.ETH_P_ALL, Chain: new(uint32(0))},
					Actions: []netlink.Action{
						&netlink.GenericAction{ActionAttrs: netlink.ActionAttrs{Action: netlink.TC_ACT_SHOT}},
					},
				},
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasLeadingMatchAllDrop(tc.filters); got != tc.want {
				t.Fatalf("hasLeadingMatchAllDrop() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestShouldSkipLinkForIsolation(t *testing.T) {
	lo := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "lo", Flags: net.FlagLoopback | net.FlagUp}}
	tun0 := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: hostTunDeviceName, Flags: net.FlagUp}}
	tun1 := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "tun1", Flags: net.FlagUp}}
	eth0 := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth0", Flags: net.FlagUp}}
	fakeTun0Veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: hostTunDeviceName, Flags: net.FlagUp}}

	if !shouldSkipLinkForIsolation(nil, lo, false) {
		t.Fatal("loopback link must always be skipped")
	}
	if !shouldSkipLinkForIsolation(nil, tun0, true) {
		t.Fatal("tun0 tuntap link must be skipped when allowHostTun=true")
	}
	if shouldSkipLinkForIsolation(nil, tun0, false) {
		t.Fatal("tun0 tuntap link must NOT be skipped when allowHostTun=false")
	}
	if shouldSkipLinkForIsolation(nil, tun1, true) {
		t.Fatal("arbitrary tuntap link tun1 must NOT be skipped even when allowHostTun=true")
	}
	if shouldSkipLinkForIsolation(nil, eth0, true) {
		t.Fatal("veth eth0 must NOT be skipped")
	}
	if shouldSkipLinkForIsolation(nil, fakeTun0Veth, true) {
		t.Fatal("veth named tun0 must NOT be skipped")
	}
}

func TestRouteUsesAnyLinkMultipath(t *testing.T) {
	targets := map[int]struct{}{4: {}, 5: {}}
	if !routeUsesAnyLink(netlink.Route{LinkIndex: 4}, targets) {
		t.Fatal("expected single-path route on target link 4 to match")
	}
	if routeUsesAnyLink(netlink.Route{LinkIndex: 2}, targets) {
		t.Fatal("unexpected match for non-target link 2")
	}
	ecmp := netlink.Route{
		LinkIndex: 0,
		MultiPath: []*netlink.NexthopInfo{
			{LinkIndex: 2},
			{LinkIndex: 5},
		},
	}
	if !routeUsesAnyLink(ecmp, targets) {
		t.Fatal("expected multipath route referencing target link 5 to match")
	}
	ecmpSafe := netlink.Route{
		LinkIndex: 0,
		MultiPath: []*netlink.NexthopInfo{
			{LinkIndex: 1},
			{LinkIndex: 2},
		},
	}
	if routeUsesAnyLink(ecmpSafe, targets) {
		t.Fatal("unexpected match for multipath route referencing only non-target links")
	}
}

func TestLinuxNetNSManagerRejectsHostNetNS(t *testing.T) {
	mgr := NewLinuxNetNSManager()
	t.Cleanup(func() {
		if closer, ok := mgr.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	})

	const hostNS = "/proc/self/ns/net"

	if err := mgr.VerifyLoopbackOnly(hostNS, true); !errors.Is(err, socketat.ErrHostNetNS) {
		t.Errorf("VerifyLoopbackOnly(host) = %v, want ErrHostNetNS", err)
	}
	if err := mgr.FlushNonLoopbackRoutes(hostNS); !errors.Is(err, socketat.ErrHostNetNS) {
		t.Errorf("FlushNonLoopbackRoutes(host) = %v, want ErrHostNetNS", err)
	}
	if _, err := mgr.HasNonLoopbackRoutes(hostNS); !errors.Is(err, socketat.ErrHostNetNS) {
		t.Errorf("HasNonLoopbackRoutes(host) = %v, want ErrHostNetNS", err)
	}
	if err := mgr.BlockNonLoopbackNICs(hostNS, true); !errors.Is(err, socketat.ErrHostNetNS) {
		t.Errorf("BlockNonLoopbackNICs(host) = %v, want ErrHostNetNS", err)
	}
	if _, err := mgr.VerifyNonLoopbackNICsBlocked(hostNS, true); !errors.Is(err, socketat.ErrHostNetNS) {
		t.Errorf("VerifyNonLoopbackNICsBlocked(host) = %v, want ErrHostNetNS", err)
	}
	if _, _, err := mgr.StartHostTun(HostTunRequest{PodUID: "host-test", NetNSPath: hostNS}); !errors.Is(err, socketat.ErrHostNetNS) {
		t.Errorf("StartHostTun(host) = %v, want ErrHostNetNS", err)
	}
	if _, _, err := mgr.StartHostTun(HostTunRequest{PodUID: "host-test-gv", NetNSPath: hostNS, RuntimeHandler: "runsc"}); !errors.Is(err, socketat.ErrHostNetNS) {
		t.Errorf("StartHostTun(runsc, host) = %v, want ErrHostNetNS", err)
	}
	if err := mgr.CleanupHostTun(hostNS, ""); !errors.Is(err, socketat.ErrHostNetNS) {
		t.Errorf("CleanupHostTun(host) = %v, want ErrHostNetNS", err)
	}
}

func TestIntegrationMultipathRouteFlushAndGVisorMultiNICReject(t *testing.T) {
	testutils.Run(t, testIntegrationMultipathRouteFlushAndGVisorMultiNICReject, syscall.CLONE_NEWNET, syscall.CLONE_NEWNS)
}

func testIntegrationMultipathRouteFlushAndGVisorMultiNICReject(t *testing.T) {
	podNSPath, podNS := createNamedPodNetNS(t, "mp-gvisor")
	podHandle, err := netlink.NewHandleAt(podNS)
	if err != nil {
		t.Fatalf("pod netlink handle: %v", err)
	}
	defer podHandle.Close()

	// Create two veth pairs into the Pod netns (eth0 + net1).
	for _, spec := range []struct {
		hostName, podName, cidr string
	}{
		{"mphost0", "eth0", "192.0.2.2/30"},
		{"mphost1", "net1", "198.51.100.2/30"},
	} {
		veth := &netlink.Veth{
			LinkAttrs:     netlink.LinkAttrs{Name: spec.hostName},
			PeerName:      spec.podName,
			PeerNamespace: netlink.NsFd(int(podNS)),
		}
		if err := netlink.LinkAdd(veth); err != nil {
			t.Fatalf("LinkAdd %s/%s: %v", spec.hostName, spec.podName, err)
		}
		if hostLink, err := netlink.LinkByName(spec.hostName); err == nil {
			_ = netlink.LinkSetUp(hostLink)
		}
		link, err := podHandle.LinkByName(spec.podName)
		if err != nil {
			t.Fatalf("lookup %s: %v", spec.podName, err)
		}
		addr, _ := netlink.ParseAddr(spec.cidr)
		if err := podHandle.AddrAdd(link, addr); err != nil {
			t.Fatalf("AddrAdd %s: %v", spec.podName, err)
		}
		if err := podHandle.LinkSetUp(link); err != nil {
			t.Fatalf("LinkSetUp %s: %v", spec.podName, err)
		}
	}

	// 1. gVisor inspectPodVeth MUST fail closed when multiple non-loopback interfaces exist.
	if _, err := inspectPodVeth(podNSPath); err == nil {
		t.Fatal("expected inspectPodVeth to fail closed when multiple veth interfaces exist")
	}

	// 2. Add a real kernel ECMP multipath route across eth0 + net1 and prove both
	// HasNonLoopbackRoutes and FlushNonLoopbackRoutes catch and remove it.
	eth0, _ := podHandle.LinkByName("eth0")
	net1, _ := podHandle.LinkByName("net1")
	_, dstNet, _ := net.ParseCIDR("203.0.113.0/24")
	mpRoute := &netlink.Route{
		Dst: dstNet,
		MultiPath: []*netlink.NexthopInfo{
			{LinkIndex: eth0.Attrs().Index, Gw: net.ParseIP("192.0.2.1")},
			{LinkIndex: net1.Attrs().Index, Gw: net.ParseIP("198.51.100.1")},
		},
	}
	if err := podHandle.RouteAdd(mpRoute); err != nil {
		t.Fatalf("RouteAdd multipath: %v", err)
	}

	mgr := NewLinuxNetNSManager()
	defer func() {
		if closer, ok := mgr.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	}()

	has, err := mgr.HasNonLoopbackRoutes(podNSPath)
	if err != nil || !has {
		t.Fatalf("HasNonLoopbackRoutes before flush = (%v, %v), want (true, nil)", has, err)
	}
	if err := mgr.FlushNonLoopbackRoutes(podNSPath); err != nil {
		t.Fatalf("FlushNonLoopbackRoutes: %v", err)
	}
	has, err = mgr.HasNonLoopbackRoutes(podNSPath)
	if err != nil || has {
		t.Fatalf("HasNonLoopbackRoutes after flush = (%v, %v), want (false, nil)", has, err)
	}

	// 3. Remove net1 and add a non-veth dummy interface -> inspectPodVeth MUST still fail closed.
	if err := podHandle.LinkDel(net1); err != nil {
		t.Fatalf("LinkDel net1: %v", err)
	}
	if err := podHandle.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "dummy0"}}); err != nil {
		t.Fatalf("LinkAdd dummy0: %v", err)
	}
	if _, err := inspectPodVeth(podNSPath); err == nil {
		t.Fatal("expected inspectPodVeth to fail closed when a non-veth interface exists")
	}
}
