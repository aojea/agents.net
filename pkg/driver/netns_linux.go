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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/klog/v2"

	"github.com/aojea/agents.net/pkg/hosttun"
	"github.com/aojea/agents.net/pkg/socketat"
	"github.com/aojea/agents.net/pkg/tun2connect"
)

type linuxNetNSManager struct {
	hostTun     *hosttun.Manager
	ownsHostTun bool
}

// NewLinuxNetNSManager returns a NetNSManager backed by socketat, Linux netlink,
// and an isolated unprivileged HostTun worker manager (shared mode by default).
func NewLinuxNetNSManager() NetNSManager {
	return &linuxNetNSManager{
		hostTun:     hosttun.NewManager(hosttun.ManagerConfig{Isolation: hosttun.IsolationShared}),
		ownsHostTun: true,
	}
}

// NewLinuxNetNSManagerWithHostTun returns a NetNSManager that delegates HostTun
// packet processing to the caller-owned unprivileged hosttun.Manager.
func NewLinuxNetNSManagerWithHostTun(mgr *hosttun.Manager) NetNSManager {
	if mgr == nil {
		return NewLinuxNetNSManager()
	}
	return &linuxNetNSManager{
		hostTun:     mgr,
		ownsHostTun: false,
	}
}

// Close stops the internally-owned hosttun.Manager, if any.
func (m *linuxNetNSManager) Close() error {
	if m.ownsHostTun && m.hostTun != nil {
		return m.hostTun.Close()
	}
	return nil
}

// FlushDNS clears cached synthetic DNS mappings for podUID in the unprivileged
// HostTun userspace stack worker.
func (m *linuxNetNSManager) FlushDNS(podUID types.UID) error {
	if m.hostTun == nil {
		return nil
	}
	return m.hostTun.FlushDNS(podUID)
}

const (
	maxNetlinkDumpRetries = 5

	// tc filter priority and handle for dra-agents-net's non-loopback NIC blocker.
	// Priority 1 runs ahead of higher-numbered clsact filters on both ingress and egress.
	nicBlockFilterPriority uint16 = 1
	nicBlockFilterHandle   uint32 = 1

	hostTunDeviceName         = "tun0"
	hostTunMTU                = 1500
	hostTunReturnTable        = 100
	hostTunReturnRulePriority = 1000
)

func retryNetlinkDump[T any](fn func() (T, error)) (T, error) {
	var zero T
	for attempt := range maxNetlinkDumpRetries {
		res, err := fn()
		if err == nil {
			return res, nil
		}
		if !errors.Is(err, netlink.ErrDumpInterrupted) || attempt == maxNetlinkDumpRetries-1 {
			return zero, err
		}
	}
	return zero, netlink.ErrDumpInterrupted
}

func isFamilyUnsupported(err error) bool {
	return errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP)
}

func isKernelFallbackTunnelType(linkType string) bool {
	switch linkType {
	case "sit", "ipip", "ip6tnl", "gre", "gretap", "ip6gre", "ip6gretap", "erspan", "ip6erspan":
		return true
	default:
		return false
	}
}

func isHostTunLink(link netlink.Link) bool {
	return link != nil && link.Type() == "tuntap" && link.Attrs().Name == hostTunDeviceName
}

// shouldSkipLinkForIsolation reports whether link should be excluded from
// loopback-only checks and tc NIC blocking: loopback itself, the host-side
// tun0 tuntap device when allowHostTun is true, and administratively DOWN
// address-less kernel auto-created fallback tunnel devices (sit0, tunl0, etc.).
func shouldSkipLinkForIsolation(handle *netlink.Handle, link netlink.Link, allowHostTun bool) bool {
	attrs := link.Attrs()
	if attrs.Flags&net.FlagLoopback != 0 {
		return true
	}
	if allowHostTun && isHostTunLink(link) {
		return true
	}
	if attrs.Flags&net.FlagUp == 0 && isKernelFallbackTunnelType(link.Type()) {
		addrs, addrErr := retryNetlinkDump(func() ([]netlink.Addr, error) {
			return handle.AddrList(link, netlink.FAMILY_ALL)
		})
		if addrErr == nil && len(addrs) == 0 {
			return true
		}
	}
	return false
}

func (*linuxNetNSManager) VerifyLoopbackOnly(netnsPath string, allowHostTun bool) error {
	return socketat.DoAtNonHostNSPath(netnsPath, func() error {
		handle, err := netlink.NewHandle()
		if err != nil {
			return fmt.Errorf("open netlink handle in pod netns: %w", err)
		}
		defer handle.Close()

		links, err := retryNetlinkDump(handle.LinkList)
		if err != nil {
			return fmt.Errorf("list links in pod netns: %w", err)
		}
		for _, link := range links {
			if shouldSkipLinkForIsolation(handle, link, allowHostTun) {
				continue
			}
			return fmt.Errorf("non-loopback network interface %q (%s) present in PodNetworkIsolated netns", link.Attrs().Name, link.Type())
		}
		return nil
	})
}

type vethBlockTarget struct {
	podIfIndex int
	peerIdx    int
	name       string
}

func resolvePodNetNSID(hostHandle *netlink.Handle, netnsPath string) (int, error) {
	fd, err := unix.Open(netnsPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, fmt.Errorf("open pod netns %q for netnsid lookup: %w", netnsPath, err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := socketat.VerifyNonHostNetNSFD(fd); err != nil {
		return -1, fmt.Errorf("verify pod netns %q for netnsid lookup: %w", netnsPath, err)
	}
	return hostHandle.GetNetNsIdByFd(fd)
}

func isConfirmedHostVethPeer(peer netlink.Link, podIfIndex, podNSID int) bool {
	if peer == nil || peer.Type() != "veth" || podNSID < 0 {
		return false
	}
	attrs := peer.Attrs()
	return attrs.ParentIndex == podIfIndex && attrs.NetNsID == podNSID
}

// BlockNonLoopbackNICs attaches a tc clsact qdisc with matchall gact DROP filters
// on both ingress and egress of every non-loopback NIC inside the Pod netns and
// on each confirmed host-side veth peer via pure netlink (zero exec, zero
// iptables/nftables). Blocking on the host veth peer stops AF_PACKET sockets
// using PACKET_QDISC_BYPASS (which skips the Pod-side egress qdisc) and drops
// inbound frames before they enter the Pod netns. Non-veth links, or veth links
// whose peer cannot be confirmed in the host netns via IFLA_LINK_NETNSID or
// blocked with leading Chain 0 filters, are additionally brought administratively
// DOWN so dev_direct_xmit fails closed.
func (*linuxNetNSManager) BlockNonLoopbackNICs(netnsPath string, allowHostTun bool) error {
	var vethTargets []vethBlockTarget
	err := socketat.DoAtNonHostNSPath(netnsPath, func() error {
		handle, err := netlink.NewHandle()
		if err != nil {
			return fmt.Errorf("open netlink handle in pod netns: %w", err)
		}
		defer handle.Close()

		links, err := retryNetlinkDump(handle.LinkList)
		if err != nil {
			return fmt.Errorf("list links in pod netns: %w", err)
		}
		for _, link := range links {
			if shouldSkipLinkForIsolation(handle, link, allowHostTun) {
				continue
			}
			if err := attachDropAllTC(handle, link); err != nil {
				return err
			}
			podLeading, err := hasLeadingDropOnBothHooks(handle, link)
			if err != nil {
				return fmt.Errorf("verify pod link %q drop filters: %w", link.Attrs().Name, err)
			}
			attrs := link.Attrs()
			if podLeading && link.Type() == "veth" && attrs.ParentIndex > 0 {
				vethTargets = append(vethTargets, vethBlockTarget{
					podIfIndex: attrs.Index,
					peerIdx:    attrs.ParentIndex,
					name:       attrs.Name,
				})
				continue
			}
			if attrs.Flags&net.FlagUp != 0 {
				if err := handle.LinkSetDown(link); err != nil {
					return fmt.Errorf("bring link %q down: %w", attrs.Name, err)
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(vethTargets) == 0 {
		return nil
	}

	hostHandle, err := netlink.NewHandle()
	if err != nil {
		return fmt.Errorf("open host netlink handle for veth peer blocking: %w", err)
	}
	defer hostHandle.Close()

	podNSID, err := resolvePodNetNSID(hostHandle, netnsPath)
	if err != nil {
		return err
	}

	var fallbackDownIfIndices []int
	for _, target := range vethTargets {
		peer, err := hostHandle.LinkByIndex(target.peerIdx)
		if err != nil || !isConfirmedHostVethPeer(peer, target.podIfIndex, podNSID) {
			fallbackDownIfIndices = append(fallbackDownIfIndices, target.podIfIndex)
			continue
		}
		if err := attachDropAllTC(hostHandle, peer); err != nil {
			return fmt.Errorf("block host veth peer %q for pod link %q: %w", peer.Attrs().Name, target.name, err)
		}
		leading, err := hasLeadingDropOnBothHooks(hostHandle, peer)
		if err != nil {
			return fmt.Errorf("verify host veth peer %q drop filters: %w", peer.Attrs().Name, err)
		}
		if !leading {
			fallbackDownIfIndices = append(fallbackDownIfIndices, target.podIfIndex)
		}
	}
	if len(fallbackDownIfIndices) == 0 {
		return nil
	}

	return socketat.DoAtNonHostNSPath(netnsPath, func() error {
		handle, err := netlink.NewHandle()
		if err != nil {
			return fmt.Errorf("open netlink handle in pod netns for fallback link down: %w", err)
		}
		defer handle.Close()

		for _, ifIdx := range fallbackDownIfIndices {
			link, err := handle.LinkByIndex(ifIdx)
			if err != nil {
				if _, ok := errors.AsType[netlink.LinkNotFoundError](err); ok || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENOENT) {
					continue
				}
				return fmt.Errorf("lookup pod link index %d for fallback link down: %w", ifIdx, err)
			}
			if link.Attrs().Flags&net.FlagUp != 0 {
				if err := handle.LinkSetDown(link); err != nil {
					return fmt.Errorf("bring pod link %q down: %w", link.Attrs().Name, err)
				}
			}
		}
		return nil
	})
}

func attachDropAllTC(handle *netlink.Handle, link netlink.Link) error {
	idx := link.Attrs().Index
	name := link.Attrs().Name

	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: idx,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}
	if err := handle.QdiscAdd(qdisc); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("add clsact qdisc on %q: %w", name, err)
	}

	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		existing, err := retryNetlinkDump(func() ([]netlink.Filter, error) {
			return handle.FilterList(link, parent)
		})
		if err == nil && hasLeadingMatchAllDrop(existing) {
			continue
		}
		filter := &netlink.MatchAll{
			FilterAttrs: netlink.FilterAttrs{
				LinkIndex: idx,
				Handle:    nicBlockFilterHandle,
				Parent:    parent,
				Priority:  nicBlockFilterPriority,
				Protocol:  unix.ETH_P_ALL,
			},
			Actions: []netlink.Action{
				&netlink.GenericAction{
					ActionAttrs: netlink.ActionAttrs{
						Action: netlink.TC_ACT_SHOT,
					},
				},
			},
		}
		if err := handle.FilterReplace(filter); err != nil {
			return fmt.Errorf("install tc matchall drop filter (parent=%#x) on %q: %w", parent, name, err)
		}
	}
	return nil
}

func hasLeadingDropOnBothHooks(handle *netlink.Handle, link netlink.Link) (bool, error) {
	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		filters, err := retryNetlinkDump(func() ([]netlink.Filter, error) {
			return handle.FilterList(link, parent)
		})
		if err != nil {
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EINVAL) {
				return false, nil
			}
			return false, fmt.Errorf("list tc filters (parent=%#x) on %q: %w", parent, link.Attrs().Name, err)
		}
		if !hasLeadingMatchAllDrop(filters) {
			return false, nil
		}
	}
	return true, nil
}

// VerifyNonLoopbackNICsBlocked reports whether every non-loopback NIC in netnsPath
// has a leading tc clsact matchall DROP filter installed on both ingress and egress,
// and either is administratively DOWN or has a confirmed host veth peer with leading
// tc clsact matchall DROP filters on both ingress and egress.
func (*linuxNetNSManager) VerifyNonLoopbackNICsBlocked(netnsPath string, allowHostTun bool) (bool, error) {
	allBlocked := true
	var vethTargets []vethBlockTarget
	err := socketat.DoAtNonHostNSPath(netnsPath, func() error {
		handle, err := netlink.NewHandle()
		if err != nil {
			return fmt.Errorf("open netlink handle in pod netns: %w", err)
		}
		defer handle.Close()

		links, err := retryNetlinkDump(handle.LinkList)
		if err != nil {
			return fmt.Errorf("list links in pod netns: %w", err)
		}
		for _, link := range links {
			if shouldSkipLinkForIsolation(handle, link, allowHostTun) {
				continue
			}
			leading, ferr := hasLeadingDropOnBothHooks(handle, link)
			if ferr != nil {
				return ferr
			}
			if !leading {
				allBlocked = false
				return nil
			}
			attrs := link.Attrs()
			if attrs.Flags&net.FlagUp == 0 {
				continue
			}
			if link.Type() != "veth" || attrs.ParentIndex <= 0 {
				allBlocked = false
				return nil
			}
			vethTargets = append(vethTargets, vethBlockTarget{
				podIfIndex: attrs.Index,
				peerIdx:    attrs.ParentIndex,
				name:       attrs.Name,
			})
		}
		return nil
	})
	if err != nil || !allBlocked || len(vethTargets) == 0 {
		return allBlocked, err
	}

	hostHandle, err := netlink.NewHandle()
	if err != nil {
		return false, fmt.Errorf("open host netlink handle to verify veth peer filters: %w", err)
	}
	defer hostHandle.Close()

	podNSID, err := resolvePodNetNSID(hostHandle, netnsPath)
	if err != nil {
		return false, err
	}
	if podNSID < 0 {
		return false, nil
	}

	for _, target := range vethTargets {
		peer, err := hostHandle.LinkByIndex(target.peerIdx)
		if err != nil || !isConfirmedHostVethPeer(peer, target.podIfIndex, podNSID) {
			return false, nil
		}
		leading, err := hasLeadingDropOnBothHooks(hostHandle, peer)
		if err != nil {
			return false, err
		}
		if !leading {
			return false, nil
		}
	}
	return true, nil
}

func isMatchAllDrop(f netlink.Filter) bool {
	ma, ok := f.(*netlink.MatchAll)
	if !ok || ma.Protocol != unix.ETH_P_ALL || len(ma.Actions) == 0 {
		return false
	}
	gact, ok := ma.Actions[0].(*netlink.GenericAction)
	return ok && gact.Action == netlink.TC_ACT_SHOT
}

// hasLeadingMatchAllDrop reports whether the first Chain 0 filter at the
// highest precedence (lowest Priority) among Chain 0 filters is an ETH_P_ALL
// matchall filter whose first action is TC_ACT_SHOT, ensuring no other filter
// at <= minPrio precedes it on Chain 0 of the hook.
func hasLeadingMatchAllDrop(filters []netlink.Filter) bool {
	var (
		found      bool
		minPrio    uint16
		firstAtMin netlink.Filter
	)
	for _, f := range filters {
		attrs := f.Attrs()
		if attrs.Chain != nil && *attrs.Chain != 0 {
			continue
		}
		if !found || attrs.Priority < minPrio {
			found = true
			minPrio = attrs.Priority
			firstAtMin = f
		}
	}
	if !found {
		return false
	}
	return isMatchAllDrop(firstAtMin)
}

func routeUsesAnyLink(r netlink.Route, linkIndices map[int]struct{}) bool {
	if r.LinkIndex > 0 {
		if _, ok := linkIndices[r.LinkIndex]; ok {
			return true
		}
	}
	for _, nh := range r.MultiPath {
		if nh != nil && nh.LinkIndex > 0 {
			if _, ok := linkIndices[nh.LinkIndex]; ok {
				return true
			}
		}
	}
	return false
}

func collectNonLoopbackRouteLinkIndices(handle *netlink.Handle) (map[int]struct{}, error) {
	links, err := retryNetlinkDump(handle.LinkList)
	if err != nil {
		return nil, fmt.Errorf("list links in pod netns: %w", err)
	}
	indices := make(map[int]struct{}, len(links))
	for _, link := range links {
		if link.Attrs().Flags&net.FlagLoopback != 0 {
			continue
		}
		// Ignore the persistent tun0 device owned by kube-netstack.
		if isHostTunLink(link) {
			continue
		}
		indices[link.Attrs().Index] = struct{}{}
	}
	return indices, nil
}

func (*linuxNetNSManager) FlushNonLoopbackRoutes(netnsPath string) error {
	return socketat.DoAtNonHostNSPath(netnsPath, func() error {
		handle, err := netlink.NewHandle()
		if err != nil {
			return fmt.Errorf("open netlink handle in pod netns: %w", err)
		}
		defer handle.Close()

		targetIndices, err := collectNonLoopbackRouteLinkIndices(handle)
		if err != nil {
			return err
		}
		if len(targetIndices) == 0 {
			return nil
		}
		filter := &netlink.Route{
			Table: unix.RT_TABLE_UNSPEC,
		}
		// List routes without RT_FILTER_OIF so ECMP/multipath routes (where
		// r.LinkIndex == 0 and nexthops carry LinkIndex) are also caught.
		for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			routes, err := retryNetlinkDump(func() ([]netlink.Route, error) {
				return handle.RouteListFiltered(family, filter, netlink.RT_FILTER_TABLE)
			})
			if err != nil {
				if family == netlink.FAMILY_V6 && isFamilyUnsupported(err) {
					continue
				}
				return fmt.Errorf("list routes (family=%d): %w", family, err)
			}
			for i := range routes {
				if routes[i].Table == unix.RT_TABLE_LOCAL {
					continue
				}
				if !routeUsesAnyLink(routes[i], targetIndices) {
					continue
				}
				if err := handle.RouteDel(&routes[i]); err != nil && !errors.Is(err, unix.ESRCH) {
					return fmt.Errorf("delete route %v: %w", routes[i], err)
				}
			}
		}
		return nil
	})
}

func (*linuxNetNSManager) HasNonLoopbackRoutes(netnsPath string) (bool, error) {
	var found bool
	err := socketat.DoAtNonHostNSPath(netnsPath, func() error {
		handle, err := netlink.NewHandle()
		if err != nil {
			return fmt.Errorf("open netlink handle in pod netns: %w", err)
		}
		defer handle.Close()

		targetIndices, err := collectNonLoopbackRouteLinkIndices(handle)
		if err != nil {
			return err
		}
		if len(targetIndices) == 0 {
			return nil
		}
		filter := &netlink.Route{
			Table: unix.RT_TABLE_UNSPEC,
		}
		for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			routes, err := retryNetlinkDump(func() ([]netlink.Route, error) {
				return handle.RouteListFiltered(family, filter, netlink.RT_FILTER_TABLE)
			})
			if err != nil {
				if family == netlink.FAMILY_V6 && isFamilyUnsupported(err) {
					continue
				}
				return fmt.Errorf("list routes (family=%d): %w", family, err)
			}
			for i := range routes {
				if routes[i].Table == unix.RT_TABLE_LOCAL {
					continue
				}
				if !routeUsesAnyLink(routes[i], targetIndices) {
					continue
				}
				found = true
				return nil
			}
		}
		return nil
	})
	return found, err
}

const (
	vethIsoNetNSFile = "veth-netns"
	vethAddrsFile    = "veth-addrs"
)

// StartHostTun attaches a sandbox Pod to kube-netstack.
//
// For standard containers, it creates or re-attaches a persistent L3 tun0
// device inside req.NetNSPath. For L2 runtimes such as gVisor runsc, it moves
// the host veth peer into an empty isolated netns and hands an AF_PACKET
// descriptor to kube-netstack in TAP mode, returning the guest's primary IP.
func (m *linuxNetNSManager) StartHostTun(req HostTunRequest) (io.Closer, string, error) {
	if isL2VethRuntime(req.RuntimeHandler) {
		return m.startL2VethHostTun(req)
	}
	fd, err := openAndConfigureHostTun(req.NetNSPath, req.PreserveNICReturn)
	if err != nil {
		return nil, "", err
	}
	podID := string(req.PodUID)
	if podID == "" {
		podID = req.NetNSPath
	}
	closer, err := m.hostTun.Attach(hosttun.AttachConfig{
		PodID:              podID,
		TunFD:              fd,
		MTU:                hostTunMTU,
		MaxConnections:     req.MaxConnections,
		IdleTimeoutSeconds: req.IdleTimeoutSeconds,
		AllowLiteralIPs:    req.AllowLiteralIPs,
		EnableUDP:          true,
		DNSMode:            req.DNSMode,
		ServeEgress:        req.ServeEgress,
		EgressSocketPath:   req.EgressSocketPath,
		ReopenTun: func() (int, error) {
			return openAndConfigureHostTun(req.NetNSPath, req.PreserveNICReturn)
		},
	})
	return closer, "", err
}

// CleanupHostTun deletes the persistent tun0 interface from netnsPath and any
// persisted L2 isolated veth netns under podRootDir when the sandbox is removed.
func (*linuxNetNSManager) CleanupHostTun(netnsPath, podRootDir string) error {
	var errs []error
	if podRootDir != "" {
		isoPath := filepath.Join(podRootDir, vethIsoNetNSFile)
		if _, err := os.Stat(isoPath); err == nil {
			_ = unix.Unmount(isoPath, unix.MNT_DETACH)
			if err := os.Remove(isoPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		_ = os.Remove(filepath.Join(podRootDir, vethAddrsFile))
	}
	if netnsPath != "" {
		if _, err := os.Stat(netnsPath); !errors.Is(err, os.ErrNotExist) {
			err := socketat.DoAtNonHostNSPath(netnsPath, func() error {
				handle, err := netlink.NewHandle()
				if err != nil {
					return fmt.Errorf("open netlink handle in pod netns: %w", err)
				}
				defer handle.Close()
				link, err := handle.LinkByName(hostTunDeviceName)
				if err != nil {
					if _, ok := errors.AsType[netlink.LinkNotFoundError](err); ok || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENOENT) {
						return nil
					}
					return err
				}
				if err := handle.LinkDel(link); err != nil && !errors.Is(err, unix.ENODEV) && !errors.Is(err, unix.ENOENT) {
					return err
				}
				return nil
			})
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

type podVethInfo struct {
	podIfIndex int
	peerIdx    int
	mtu        int
	guestIP    string
	addresses  []string
}

func inspectPodVeth(podNetNSPath string) (podVethInfo, error) {
	var info podVethInfo
	err := socketat.DoAtNonHostNSPath(podNetNSPath, func() error {
		handle, err := netlink.NewHandle()
		if err != nil {
			return fmt.Errorf("open netlink handle in pod netns: %w", err)
		}
		defer handle.Close()

		links, lerr := retryNetlinkDump(handle.LinkList)
		if lerr != nil {
			return fmt.Errorf("list links in pod netns: %w", lerr)
		}
		var link netlink.Link
		for _, l := range links {
			if shouldSkipLinkForIsolation(handle, l, false) {
				continue
			}
			if l.Type() != "veth" {
				return fmt.Errorf("unexpected non-veth interface %q (%s) in L2 veth pod netns", l.Attrs().Name, l.Type())
			}
			if link != nil {
				return fmt.Errorf("multiple non-loopback interfaces (%q and %q) in L2 veth pod netns; only a single veth is allowed", link.Attrs().Name, l.Attrs().Name)
			}
			link = l
		}
		if link == nil {
			return errors.New("no veth interface found in pod netns")
		}

		info.podIfIndex = link.Attrs().Index
		info.peerIdx = link.Attrs().ParentIndex
		info.mtu = link.Attrs().MTU
		if info.mtu <= 0 {
			info.mtu = hostTunMTU
		}

		var v4Subnets []*net.IPNet
		var v6Subnets []*net.IPNet
		var guestV4, guestV6 string
		for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			addrs, aerr := retryNetlinkDump(func() ([]netlink.Addr, error) {
				return handle.AddrList(link, family)
			})
			if aerr != nil {
				if family == netlink.FAMILY_V6 && isFamilyUnsupported(aerr) {
					continue
				}
				return fmt.Errorf("list addresses on %q: %w", link.Attrs().Name, aerr)
			}
			for _, a := range addrs {
				if a.IP == nil || a.IP.IsLoopback() || a.IP.IsLinkLocalUnicast() {
					continue
				}
				if ip4 := a.IP.To4(); ip4 != nil {
					if guestV4 == "" {
						guestV4 = ip4.String()
					}
					if a.IPNet != nil {
						v4Subnets = append(v4Subnets, a.IPNet)
					}
				} else if a.IP.To16() != nil {
					if guestV6 == "" {
						guestV6 = a.IP.String()
					}
					if a.IPNet != nil {
						v6Subnets = append(v6Subnets, a.IPNet)
					}
				}
			}
		}
		info.guestIP = guestV4
		if info.guestIP == "" {
			info.guestIP = guestV6
		}

		// Collect gateway addresses from the Pod's default routes so kube-netstack
		// answers ARP/NDP for the exact gateway the guest stack expects.
		filter := &netlink.Route{
			LinkIndex: link.Attrs().Index,
			Table:     unix.RT_TABLE_MAIN,
		}
		for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			routes, rerr := retryNetlinkDump(func() ([]netlink.Route, error) {
				return handle.RouteListFiltered(family, filter, netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
			})
			if rerr != nil {
				if family == netlink.FAMILY_V6 && isFamilyUnsupported(rerr) {
					continue
				}
				return fmt.Errorf("list routes on %q: %w", link.Attrs().Name, rerr)
			}
			for _, r := range routes {
				if !isDefaultRoute(r.Dst) || r.Gw == nil {
					continue
				}
				if gw4 := r.Gw.To4(); gw4 != nil {
					bits := 32
					for _, sub := range v4Subnets {
						if sub.Contains(gw4) {
							ones, _ := sub.Mask.Size()
							bits = ones
							break
						}
					}
					info.addresses = append(info.addresses, fmt.Sprintf("%s/%d", gw4.String(), bits))
				} else if r.Gw.To16() != nil {
					bits := 128
					for _, sub := range v6Subnets {
						if sub.Contains(r.Gw) {
							ones, _ := sub.Mask.Size()
							bits = ones
							break
						}
					}
					info.addresses = append(info.addresses, fmt.Sprintf("%s/%d", r.Gw.String(), bits))
				}
			}
		}
		return nil
	})
	return info, err
}

func firstNonLoopbackIP(ips []string) string {
	var fallbackV6 string
	for _, raw := range ips {
		ip := net.ParseIP(raw)
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String()
		}
		if fallbackV6 == "" {
			fallbackV6 = ip.String()
		}
	}
	return fallbackV6
}

// collectHostPeerAddresses reads IPv4/IPv6 gateway addresses from hostVeth
// (ptp CNI) or its master bridge (bridge CNI) before moving hostVeth out of
// the host netns. This recovers the gateway IP even when runsc already called
// AddrDel on eth0 inside the Pod netns before NRI RunPodSandbox ran.
func collectHostPeerAddresses(peer netlink.Link) []string {
	var out []string
	appendLinkAddrs := func(l netlink.Link) {
		for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			addrs, err := retryNetlinkDump(func() ([]netlink.Addr, error) {
				return netlink.AddrList(l, family)
			})
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if a.IP == nil || a.IP.IsLoopback() || a.IP.IsLinkLocalUnicast() || a.IPNet == nil {
					continue
				}
				ones, _ := a.IPNet.Mask.Size()
				if ip4 := a.IP.To4(); ip4 != nil {
					out = append(out, fmt.Sprintf("%s/%d", ip4.String(), ones))
				} else if a.IP.To16() != nil {
					out = append(out, fmt.Sprintf("%s/%d", a.IP.String(), ones))
				}
			}
		}
	}
	appendLinkAddrs(peer)
	if len(out) == 0 && peer.Attrs().MasterIndex > 0 {
		if master, err := netlink.LinkByIndex(peer.Attrs().MasterIndex); err == nil {
			appendLinkAddrs(master)
		}
	}
	return out
}

func (m *linuxNetNSManager) startL2VethHostTun(req HostTunRequest) (io.Closer, string, error) {
	info, err := inspectPodVeth(req.NetNSPath)
	if err != nil {
		return nil, "", fmt.Errorf("inspect pod veth in %q: %w", req.NetNSPath, err)
	}
	// gVisor runsc removes IP addresses from Linux eth0 (AddrDel) after copying
	// them into Sentry before NRI RunPodSandbox runs. Fall back to containerd's
	// NRI PodSandbox.Ips for the guest IP.
	if info.guestIP == "" {
		info.guestIP = firstNonLoopbackIP(req.PodIPs)
	}

	var (
		isoNSPath  string
		isoHandle  netns.NsHandle = -1
		persisted  bool
		packetFD   = -1
		hostMAC    string
		reopenFunc func() (int, error)
	)
	if req.PodRootDir != "" {
		isoNSPath = filepath.Join(req.PodRootDir, vethIsoNetNSFile)
	}

	// Re-attach if the host veth was already moved into a persisted isolated
	// netns (for example after a kube-net-driver DaemonSet restart).
	if isoNSPath != "" {
		if existingFD, mac, err := openPacketOnVethInNSPath(isoNSPath); err == nil {
			persisted = true
			packetFD = existingFD
			hostMAC = mac
			if len(info.addresses) == 0 {
				if raw, rerr := os.ReadFile(filepath.Join(req.PodRootDir, vethAddrsFile)); rerr == nil {
					for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
						if line = strings.TrimSpace(line); line != "" {
							info.addresses = append(info.addresses, line)
						}
					}
				}
			}
		}
	}

	if packetFD < 0 {
		if info.peerIdx <= 0 || info.podIfIndex <= 0 {
			return nil, "", fmt.Errorf("pod veth in %q has invalid index/peer index (%d/%d)", req.NetNSPath, info.podIfIndex, info.peerIdx)
		}
		hostHandle, err := netlink.NewHandle()
		if err != nil {
			return nil, "", fmt.Errorf("open host netlink handle for L2 veth lookup: %w", err)
		}
		defer hostHandle.Close()

		podNSID, err := resolvePodNetNSID(hostHandle, req.NetNSPath)
		if err != nil {
			return nil, "", err
		}
		peer, err := hostHandle.LinkByIndex(info.peerIdx)
		if err != nil {
			return nil, "", fmt.Errorf("lookup host veth peer index %d: %w", info.peerIdx, err)
		}
		if !isConfirmedHostVethPeer(peer, info.podIfIndex, podNSID) {
			return nil, "", fmt.Errorf("host peer index %d (%s, type=%s, parent=%d, netnsid=%d) does not match pod veth (index=%d, netnsid=%d)",
				info.peerIdx, peer.Attrs().Name, peer.Type(), peer.Attrs().ParentIndex, peer.Attrs().NetNsID, info.podIfIndex, podNSID)
		}
		hostMAC = peer.Attrs().HardwareAddr.String()
		if len(info.addresses) == 0 {
			info.addresses = collectHostPeerAddresses(peer)
		}
		if req.PodRootDir != "" && len(info.addresses) > 0 {
			_ = writeFileNoFollowIfChanged(filepath.Join(req.PodRootDir, vethAddrsFile), []byte(strings.Join(info.addresses, "\n")+"\n"), 0o600)
		}

		nsHandle, bound, err := createIsolatedNetNS(isoNSPath)
		if err != nil {
			return nil, "", fmt.Errorf("create isolated veth netns: %w", err)
		}
		persisted = bound
		if err := socketat.VerifyNonHostNetNSFD(int(nsHandle)); err != nil {
			_ = nsHandle.Close()
			if bound {
				_ = unix.Unmount(isoNSPath, unix.MNT_DETACH)
				_ = os.Remove(isoNSPath)
			}
			return nil, "", fmt.Errorf("verify isolated veth netns: %w", err)
		}
		if err := netlink.LinkSetNsFd(peer, int(nsHandle)); err != nil {
			_ = nsHandle.Close()
			if bound {
				_ = unix.Unmount(isoNSPath, unix.MNT_DETACH)
				_ = os.Remove(isoNSPath)
			}
			return nil, "", fmt.Errorf("move host veth %q to isolated netns: %w", peer.Attrs().Name, err)
		}

		fd, _, err := bringUpAndOpenVethPacketFD(int(nsHandle))
		if err != nil {
			_ = nsHandle.Close()
			if bound {
				_ = unix.Unmount(isoNSPath, unix.MNT_DETACH)
				_ = os.Remove(isoNSPath)
			}
			return nil, "", err
		}
		packetFD = fd
		if bound {
			_ = nsHandle.Close()
		} else {
			isoHandle = nsHandle
		}
	}

	if len(info.addresses) == 0 {
		info.addresses = []string{
			fmt.Sprintf("%s/%d", tun2connect.DefaultResolverAddr, tun2connect.DefaultPool4Bits),
		}
	}

	if persisted {
		reopenFunc = func() (int, error) {
			fd, _, err := openPacketOnVethInNSPath(isoNSPath)
			return fd, err
		}
	} else {
		reopenFunc = func() (int, error) {
			fd, _, err := bringUpAndOpenVethPacketFD(int(isoHandle))
			return fd, err
		}
	}

	podID := string(req.PodUID)
	if podID == "" {
		podID = req.NetNSPath
	}
	htCloser, err := m.hostTun.Attach(hosttun.AttachConfig{
		PodID:              podID,
		TunFD:              packetFD,
		MTU:                info.mtu,
		MaxConnections:     req.MaxConnections,
		IdleTimeoutSeconds: req.IdleTimeoutSeconds,
		AllowLiteralIPs:    req.AllowLiteralIPs,
		EnableUDP:          true,
		DNSMode:            req.DNSMode,
		LinkMode:           hosttun.LinkModeTAP,
		MAC:                hostMAC,
		Addresses:          info.addresses,
		ServeEgress:        req.ServeEgress,
		EgressSocketPath:   req.EgressSocketPath,
		ReopenTun:          reopenFunc,
	})
	if err != nil {
		if isoHandle >= 0 {
			_ = isoHandle.Close()
		}
		return nil, "", err
	}
	klog.InfoS("attached L2 veth sandbox to kube-netstack",
		"podUID", req.PodUID, "guestIP", info.guestIP, "addresses", info.addresses, "mac", hostMAC)
	if isoHandle >= 0 {
		return &l2VethCloser{inner: htCloser, isoHandle: isoHandle}, info.guestIP, nil
	}
	return htCloser, info.guestIP, nil
}

type l2VethCloser struct {
	inner     io.Closer
	isoHandle netns.NsHandle
}

func (c *l2VethCloser) Close() error {
	var errs []error
	if c.inner != nil {
		if err := c.inner.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.isoHandle >= 0 {
		if err := c.isoHandle.Close(); err != nil {
			errs = append(errs, err)
		}
		c.isoHandle = -1
	}
	return errors.Join(errs...)
}

func createIsolatedNetNS(bindPath string) (netns.NsHandle, bool, error) {
	type result struct {
		handle    netns.NsHandle
		persisted bool
		err       error
	}
	resCh := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		switched := false
		restored := false
		res := result{handle: -1}
		defer func() {
			// Only unlock and return this OS thread to the Go runtime pool if it
			// is guaranteed to be in its original network namespace. If restoring
			// fails, exiting this goroutine without unlocking terminates the
			// tainted OS thread cleanly.
			if !switched || restored {
				runtime.UnlockOSThread()
			}
			resCh <- res
		}()

		orig, err := netns.Get()
		if err != nil {
			res.err = fmt.Errorf("get host netns: %w", err)
			return
		}
		defer func() { _ = orig.Close() }()

		iso, err := netns.New()
		if err != nil {
			res.err = fmt.Errorf("unshare CLONE_NEWNET: %w", err)
			return
		}
		switched = true

		persisted := false
		if bindPath != "" {
			if err := os.MkdirAll(filepath.Dir(bindPath), 0o711); err == nil {
				if f, ferr := openReadWriteNoFollow(bindPath, 0o600); ferr == nil {
					_ = f.Close()
					threadNS := fmt.Sprintf("/proc/%d/task/%d/ns/net", os.Getpid(), unix.Gettid())
					if merr := unix.Mount(threadNS, bindPath, "", unix.MS_BIND, ""); merr == nil {
						persisted = true
					} else {
						_ = os.Remove(bindPath)
					}
				}
			}
		}

		if err := netns.Set(orig); err != nil {
			_ = iso.Close()
			if persisted {
				_ = unix.Unmount(bindPath, unix.MNT_DETACH)
				_ = os.Remove(bindPath)
			}
			res.err = fmt.Errorf("restore host netns: %w", err)
			return
		}
		restored = true
		res.handle = iso
		res.persisted = persisted
	}()

	res := <-resCh
	return res.handle, res.persisted, res.err
}

func openPacketOnVethInNSPath(nsPath string) (int, string, error) {
	fd, err := unix.Open(nsPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, "", err
	}
	defer func() { _ = unix.Close(fd) }()
	return bringUpAndOpenVethPacketFD(fd)
}

func bringUpAndOpenVethPacketFD(nsFD int) (int, string, error) {
	if err := socketat.VerifyNonHostNetNSFD(nsFD); err != nil {
		return -1, "", fmt.Errorf("verify isolated veth netns: %w", err)
	}
	packetFD := -1
	var mac string
	err := socketat.DoAtNS(nsFD, func() error {
		// Prevent the isolated netns kernel from auto-configuring IPv6 link-local
		// addresses or emitting NDP/ICMPv6 traffic on the captured veth peer.
		_ = os.WriteFile("/proc/sys/net/ipv6/conf/all/disable_ipv6", []byte("1"), 0o644)

		handle, err := netlink.NewHandle()
		if err != nil {
			return fmt.Errorf("open netlink handle in isolated veth netns: %w", err)
		}
		defer handle.Close()

		links, err := retryNetlinkDump(handle.LinkList)
		if err != nil {
			return fmt.Errorf("list links in isolated veth netns: %w", err)
		}
		var vethLink netlink.Link
		for _, l := range links {
			if l.Type() == "veth" {
				vethLink = l
				break
			}
		}
		if vethLink == nil {
			return errors.New("no veth link found in isolated veth netns")
		}
		if err := handle.LinkSetUp(vethLink); err != nil {
			return fmt.Errorf("bring isolated veth %q up: %w", vethLink.Attrs().Name, err)
		}
		mac = vethLink.Attrs().HardwareAddr.String()

		proto := htons(unix.ETH_P_ALL)
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(proto))
		if err != nil {
			return fmt.Errorf("open AF_PACKET on isolated veth: %w", err)
		}
		cleanup := true
		defer func() {
			if cleanup {
				_ = unix.Close(fd)
			}
		}()

		// Ignore frames transmitted by this socket so kube-netstack never reads back its own TX traffic.
		if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1); err != nil {
			return fmt.Errorf("set PACKET_IGNORE_OUTGOING on isolated veth: %w", err)
		}
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{
			Protocol: proto,
			Ifindex:  vethLink.Attrs().Index,
		}); err != nil {
			return fmt.Errorf("bind AF_PACKET to isolated veth %q: %w", vethLink.Attrs().Name, err)
		}
		cleanup = false
		packetFD = fd
		return nil
	})
	if err != nil {
		return -1, "", err
	}
	return packetFD, mac, nil
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

func openAndConfigureHostTun(netnsPath string, preserveNICReturn bool) (int, error) {
	tunFD := -1
	err := socketat.DoAtNonHostNSPath(netnsPath, func() error {
		fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open /dev/net/tun: %w", err)
		}
		cleanupFD := true
		defer func() {
			if cleanupFD {
				_ = unix.Close(fd)
			}
		}()

		ifr, err := unix.NewIfreq(hostTunDeviceName)
		if err != nil {
			return err
		}
		ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
			return fmt.Errorf("TUNSETIFF %s: %w", hostTunDeviceName, err)
		}
		// Keep tun0 and its routes across dra-agents-net restarts so Synchronize can re-attach.
		if err := unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 1); err != nil {
			return fmt.Errorf("TUNSETPERSIST %s: %w", hostTunDeviceName, err)
		}
		if err := unix.SetNonblock(fd, true); err != nil {
			return fmt.Errorf("set nonblock on %s: %w", hostTunDeviceName, err)
		}

		handle, err := netlink.NewHandle()
		if err != nil {
			return fmt.Errorf("open netlink handle in pod netns: %w", err)
		}
		defer handle.Close()

		if lo, err := handle.LinkByName("lo"); err == nil {
			if err := handle.LinkSetUp(lo); err != nil {
				return fmt.Errorf("bring loopback up: %w", err)
			}
		}

		link, err := handle.LinkByName(hostTunDeviceName)
		if err != nil {
			return fmt.Errorf("lookup %s: %w", hostTunDeviceName, err)
		}
		if err := handle.LinkSetMTU(link, hostTunMTU); err != nil {
			return fmt.Errorf("set %s mtu %d: %w", hostTunDeviceName, hostTunMTU, err)
		}

		v4Addr, err := netlink.ParseAddr(fmt.Sprintf("%s/%d", tun2connect.DefaultGuestAddr4, tun2connect.DefaultPool4Bits))
		if err != nil {
			return err
		}
		if err := handle.AddrReplace(link, v4Addr); err != nil {
			return fmt.Errorf("set IPv4 address on %s: %w", hostTunDeviceName, err)
		}

		v6Addr, err := netlink.ParseAddr(fmt.Sprintf("%s/%d", tun2connect.DefaultGuestAddr6, tun2connect.DefaultPool6Bits))
		if err != nil {
			return err
		}
		if err := handle.AddrReplace(link, v6Addr); err != nil && !isFamilyUnsupported(err) {
			return fmt.Errorf("set IPv6 address on %s: %w", hostTunDeviceName, err)
		}

		if err := handle.LinkSetUp(link); err != nil {
			return fmt.Errorf("bring %s up: %w", hostTunDeviceName, err)
		}

		if preserveNICReturn {
			if err := preserveNICReturnRoutes(handle); err != nil {
				return fmt.Errorf("preserve NIC return routes: %w", err)
			}
		}

		v4Default := &netlink.Route{
			LinkIndex: link.Attrs().Index,
			Scope:     netlink.SCOPE_LINK,
			Dst:       &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		}
		if err := handle.RouteReplace(v4Default); err != nil {
			return fmt.Errorf("set IPv4 default route on %s: %w", hostTunDeviceName, err)
		}
		v6Default := &netlink.Route{
			LinkIndex: link.Attrs().Index,
			Scope:     netlink.SCOPE_LINK,
			Dst:       &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		}
		if err := handle.RouteReplace(v6Default); err != nil && !isFamilyUnsupported(err) {
			return fmt.Errorf("set IPv6 default route on %s: %w", hostTunDeviceName, err)
		}

		cleanupFD = false
		tunFD = fd
		return nil
	})
	if err != nil {
		return -1, err
	}
	return tunFD, nil
}

func isDefaultRoute(dst *net.IPNet) bool {
	if dst == nil {
		return true
	}
	ones, _ := dst.Mask.Size()
	return ones == 0 && dst.IP.IsUnspecified()
}

// preserveNICReturnRoutes copies non-loopback NIC routes (e.g. eth0 default and
// connected routes under nicBlockMode=Disabled) into hostTunReturnTable and
// installs source-IP policy rules for Pod IPs so replies to inbound connections
// (such as sandbox-router or kubelet probes) still exit eth0 while all new
// outbound flows route through tun0.
func preserveNICReturnRoutes(handle *netlink.Handle) error {
	links, err := retryNetlinkDump(handle.LinkList)
	if err != nil {
		return fmt.Errorf("list links: %w", err)
	}
	for _, link := range links {
		if link.Attrs().Flags&net.FlagLoopback != 0 || isHostTunLink(link) {
			continue
		}
		for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			routes, err := retryNetlinkDump(func() ([]netlink.Route, error) {
				return handle.RouteListFiltered(family, &netlink.Route{
					LinkIndex: link.Attrs().Index,
					Table:     unix.RT_TABLE_MAIN,
				}, netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
			})
			if err != nil {
				if family == netlink.FAMILY_V6 && isFamilyUnsupported(err) {
					continue
				}
				return fmt.Errorf("list routes on %q: %w", link.Attrs().Name, err)
			}
			// Copy connected/subnet routes into hostTunReturnTable before default/gateway
			// routes, constructing a clean Route struct so kernel-only dump flags such as
			// RTNH_F_LINKDOWN are never echoed back into RTM_NEWROUTE (which yields EINVAL).
			var defaultRoutes []netlink.Route
			for i := range routes {
				r := routes[i]
				if isDefaultRoute(r.Dst) {
					defaultRoutes = append(defaultRoutes, r)
					continue
				}
				copied := netlink.Route{
					LinkIndex: r.LinkIndex,
					Dst:       r.Dst,
					Src:       r.Src,
					Gw:        r.Gw,
					Scope:     r.Scope,
					Flags:     r.Flags & unix.RTNH_F_ONLINK,
					Priority:  r.Priority,
					Table:     hostTunReturnTable,
				}
				if err := handle.RouteReplace(&copied); err != nil {
					return fmt.Errorf("copy route %v to table %d: %w", r, hostTunReturnTable, err)
				}
			}
			for i := range defaultRoutes {
				r := defaultRoutes[i]
				copied := netlink.Route{
					LinkIndex: r.LinkIndex,
					Dst:       r.Dst,
					Src:       r.Src,
					Gw:        r.Gw,
					Scope:     r.Scope,
					Flags:     r.Flags & unix.RTNH_F_ONLINK,
					Priority:  r.Priority,
					Table:     hostTunReturnTable,
				}
				if err := handle.RouteReplace(&copied); err != nil {
					return fmt.Errorf("copy default route %v to table %d: %w", r, hostTunReturnTable, err)
				}
				if err := handle.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) {
					return fmt.Errorf("remove main default route on %q: %w", link.Attrs().Name, err)
				}
			}

			addrs, err := retryNetlinkDump(func() ([]netlink.Addr, error) {
				return handle.AddrList(link, family)
			})
			if err != nil {
				if family == netlink.FAMILY_V6 && isFamilyUnsupported(err) {
					continue
				}
				return fmt.Errorf("list addresses on %q: %w", link.Attrs().Name, err)
			}
			existingRules, err := retryNetlinkDump(func() ([]netlink.Rule, error) {
				return handle.RuleList(family)
			})
			if err != nil && (family != netlink.FAMILY_V6 || !isFamilyUnsupported(err)) {
				return fmt.Errorf("list ip rules: %w", err)
			}
			for _, a := range addrs {
				if a.IP == nil || a.IP.IsLoopback() || a.IP.IsLinkLocalUnicast() {
					continue
				}
				bits := 32
				ip := a.IP.To4()
				if ip == nil {
					bits = 128
					ip = a.IP.To16()
				}
				srcNet := &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
				if hasPolicyRule(existingRules, srcNet, hostTunReturnTable, hostTunReturnRulePriority) {
					continue
				}
				rule := netlink.NewRule()
				rule.Family = family
				rule.Src = srcNet
				rule.Table = hostTunReturnTable
				rule.Priority = hostTunReturnRulePriority
				if err := handle.RuleAdd(rule); err != nil && !errors.Is(err, unix.EEXIST) {
					return fmt.Errorf("add return-path rule for %s: %w", srcNet, err)
				}
			}
		}
	}
	return nil
}

func hasPolicyRule(rules []netlink.Rule, src *net.IPNet, table, priority int) bool {
	for _, r := range rules {
		if r.Table == table && r.Priority == priority && r.Src != nil && r.Src.String() == src.String() {
			return true
		}
	}
	return false
}
