//go:build linux

package tun2connect

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	virtioNetHdrSize          = 10
	virtioNetHdrFlagNeedsCsum = 1
	virtioNetHdrGSOTCPv4      = 1
	virtioNetHdrGSOTCPv6      = 4

	// Cap GSO packets so IPv4 total length and IPv6 payload length always fit
	// in their 16-bit header fields.
	tunGSOMaxSize   = 65535
	tunReadBufSize  = 65536 + 128
	tunTxQueueLen   = 4096
	tunMaxIovecs    = 1024
	tunReadBurstMax = 64
)

// OpenTUN opens a Linux TUN device and negotiates IFF_VNET_HDR (checksum and
// TSO offloads) and IFF_MULTI_QUEUE when queues > 1, falling back gracefully
// if the kernel rejects optional flags.
//
// All queue descriptors are opened up front so callers can drop CAP_NET_ADMIN
// immediately afterward.
func OpenTUN(name string, mtu uint32, queues int) (fds []int, vnetHdr bool, err error) {
	if queues < 1 {
		queues = 1
	}

	type attempt struct {
		queues     int
		vnetHdr    bool
		multiQueue bool
	}
	attempts := make([]attempt, 0, 4)
	if queues > 1 {
		attempts = append(attempts, attempt{queues: queues, vnetHdr: true, multiQueue: true})
	}
	attempts = append(attempts, attempt{queues: 1, vnetHdr: true, multiQueue: false})
	if queues > 1 {
		attempts = append(attempts, attempt{queues: queues, vnetHdr: false, multiQueue: true})
	}
	attempts = append(attempts, attempt{queues: 1, vnetHdr: false, multiQueue: false})

	var lastErr error
	for _, a := range attempts {
		fds, err = openTUNQueues(name, a.queues, a.vnetHdr, a.multiQueue)
		if err != nil {
			lastErr = err
			continue
		}
		if err := configureTUNLink(name, mtu); err != nil {
			closeFDs(fds)
			return nil, false, err
		}
		return fds, a.vnetHdr, nil
	}
	return nil, false, lastErr
}

func openTUNQueues(name string, queues int, vnetHdr, multiQueue bool) ([]int, error) {
	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if vnetHdr {
		flags |= unix.IFF_VNET_HDR
	}
	if multiQueue {
		flags |= unix.IFF_MULTI_QUEUE
	}

	fds := make([]int, 0, queues)
	for range queues {
		fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			closeFDs(fds)
			return nil, fmt.Errorf("open /dev/net/tun: %w (need root or CAP_NET_ADMIN)", err)
		}
		ifr, err := unix.NewIfreq(name)
		if err != nil {
			_ = unix.Close(fd)
			closeFDs(fds)
			return nil, err
		}
		ifr.SetUint16(flags)
		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
			_ = unix.Close(fd)
			closeFDs(fds)
			return nil, fmt.Errorf("TUNSETIFF %s (flags=0x%x): %w", name, flags, err)
		}
		if vnetHdr {
			if err := unix.IoctlSetPointerInt(fd, unix.TUNSETVNETHDRSZ, virtioNetHdrSize); err != nil {
				_ = unix.Close(fd)
				closeFDs(fds)
				return nil, fmt.Errorf("TUNSETVNETHDRSZ %s: %w", name, err)
			}
			const offloads = unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6
			if err := unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, offloads); err != nil {
				_ = unix.Close(fd)
				closeFDs(fds)
				return nil, fmt.Errorf("TUNSETOFFLOAD %s: %w", name, err)
			}
		}
		fds = append(fds, fd)
	}
	return fds, nil
}

func configureTUNLink(name string, mtu uint32) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetMTU(link, int(mtu)); err != nil {
		return fmt.Errorf("set %s mtu %d: %w", name, mtu, err)
	}
	// Raise txqueuelen above Linux's 500-packet default so bursts do not tail-drop.
	_ = netlink.LinkSetTxQLen(link, tunTxQueueLen)
	return nil
}

func closeFDs(fds []int) {
	for _, fd := range fds {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
}

// NewVnetTUNDevice wraps one or more raw L3 TUN descriptors as a gVisor
// stack.LinkEndpoint. When vnetHdr is true, it speaks the 10-byte Linux
// virtio_net_hdr framing so gVisor TCP can use host GSO/TSO and checksum
// offload over /dev/net/tun (which gVisor's fdbased currently restricts to
// Ethernet socket FDs).
func NewVnetTUNDevice(fds []int, mtu uint32, vnetHdr bool) (stack.LinkEndpoint, error) {
	if len(fds) == 0 {
		return nil, errors.New("tun2connect: at least one TUN descriptor is required")
	}
	copied := make([]int, len(fds))
	for i, fd := range fds {
		if err := unix.SetNonblock(fd, true); err != nil {
			return nil, fmt.Errorf("tun2connect: set fd %d non-blocking: %w", fd, err)
		}
		copied[i] = fd
	}
	ep := &tunEndpoint{
		fds:     copied,
		mtu:     mtu,
		vnetHdr: vnetHdr,
		stopFD:  -1,
	}
	if vnetHdr {
		// Advertise RX checksum offload (validated/partial from local Linux
		// kernel) and HostGSO (which sets NeedsCsum for TCP GSO packets while
		// still letting gVisor compute checksums on small non-GSO/UDP packets).
		ep.caps = stack.CapabilityRXChecksumOffload
		ep.gsoKind = stack.HostGSOSupported
		ep.gsoMax = tunGSOMaxSize
	}
	return ep, nil
}

var (
	_ stack.LinkEndpoint = (*tunEndpoint)(nil)
	_ stack.GSOEndpoint  = (*tunEndpoint)(nil)
)

type tunEndpoint struct {
	fds     []int
	vnetHdr bool
	caps    stack.LinkEndpointCapabilities
	gsoKind stack.SupportedGSO
	gsoMax  uint32

	mu            sync.RWMutex
	mtu           uint32
	addr          tcpip.LinkAddress
	dispatcher    stack.NetworkDispatcher
	stopFD        int
	onCloseAction func()

	wg sync.WaitGroup
}

func (e *tunEndpoint) MTU() uint32 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.mtu
}

func (e *tunEndpoint) SetMTU(mtu uint32) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.mtu = mtu
}

func (e *tunEndpoint) MaxHeaderLength() uint16 { return 0 }

func (e *tunEndpoint) LinkAddress() tcpip.LinkAddress {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.addr
}

func (e *tunEndpoint) SetLinkAddress(addr tcpip.LinkAddress) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.addr = addr
}

func (e *tunEndpoint) Capabilities() stack.LinkEndpointCapabilities { return e.caps }
func (e *tunEndpoint) ARPHardwareType() header.ARPHardwareType      { return header.ARPHardwareNone }
func (e *tunEndpoint) AddHeader(*stack.PacketBuffer)                {}
func (e *tunEndpoint) ParseHeader(*stack.PacketBuffer) bool         { return true }
func (e *tunEndpoint) GSOMaxSize() uint32                           { return e.gsoMax }
func (e *tunEndpoint) SupportedGSO() stack.SupportedGSO             { return e.gsoKind }

func (e *tunEndpoint) IsAttached() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.dispatcher != nil
}

func (e *tunEndpoint) Wait() { e.wg.Wait() }

func (e *tunEndpoint) SetOnCloseAction(action func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onCloseAction = action
}

func (e *tunEndpoint) Close() {
	e.mu.Lock()
	action := e.onCloseAction
	e.onCloseAction = nil
	e.mu.Unlock()
	if action != nil {
		action()
	}
	e.Attach(nil)
}

func (e *tunEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.mu.Lock()
	if dispatcher == nil {
		if e.dispatcher == nil {
			e.mu.Unlock()
			return
		}
		e.dispatcher = nil
		stopFD := e.stopFD
		e.stopFD = -1
		if stopFD >= 0 {
			var one [8]byte
			one[0] = 1
			_, _ = unix.Write(stopFD, one[:])
		}
		// Unlock before Wait so reader goroutines cannot deadlock on e.mu.
		e.mu.Unlock()
		e.wg.Wait()
		if stopFD >= 0 {
			_ = unix.Close(stopFD)
		}
		return
	}

	if e.dispatcher != nil {
		e.mu.Unlock()
		return
	}
	stopFD, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		e.mu.Unlock()
		return
	}
	e.dispatcher = dispatcher
	e.stopFD = stopFD
	for _, fd := range e.fds {
		e.wg.Add(1)
		go func(tunFD int) {
			defer e.wg.Done()
			e.readLoop(tunFD, stopFD, dispatcher)
		}(fd)
	}
	e.mu.Unlock()
}

func (e *tunEndpoint) readLoop(tunFD, stopFD int, dispatcher stack.NetworkDispatcher) {
	epfd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return
	}
	defer unix.Close(epfd)

	if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, tunFD, &unix.EpollEvent{
		Events: unix.EPOLLIN,
		Fd:     int32(tunFD),
	}); err != nil {
		return
	}
	if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, stopFD, &unix.EpollEvent{
		Events: unix.EPOLLIN,
		Fd:     int32(stopFD),
	}); err != nil {
		return
	}

	var (
		vnetBuf [virtioNetHdrSize]byte
		readBuf = make([]byte, tunReadBufSize)
		events  [4]unix.EpollEvent
		iovs    [2]unix.Iovec
	)
	if e.vnetHdr {
		iovs[0] = unix.Iovec{Base: &vnetBuf[0], Len: virtioNetHdrSize}
		iovs[1] = unix.Iovec{Base: &readBuf[0], Len: uint64(len(readBuf))}
	}

	for {
		// Drain ready packets in a burst before returning to epoll_wait.
		for range tunReadBurstMax {
			var (
				n     int
				errno syscall.Errno
			)
			if e.vnetHdr {
				r1, _, en := unix.RawSyscall(unix.SYS_READV, uintptr(tunFD), uintptr(unsafe.Pointer(&iovs[0])), 2)
				runtime.KeepAlive(&vnetBuf)
				runtime.KeepAlive(readBuf)
				n, errno = int(r1), en
			} else {
				r1, _, en := unix.RawSyscall(unix.SYS_READ, uintptr(tunFD), uintptr(unsafe.Pointer(&readBuf[0])), uintptr(len(readBuf)))
				runtime.KeepAlive(readBuf)
				n, errno = int(r1), en
			}
			if errno != 0 {
				if errno == unix.EINTR {
					continue
				}
				if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
					break
				}
				return
			}
			ipLen := n
			if e.vnetHdr {
				if n <= virtioNetHdrSize {
					continue
				}
				ipLen = n - virtioNetHdrSize
			}
			if ipLen < 1 {
				continue
			}
			ip := readBuf[:ipLen]
			var proto tcpip.NetworkProtocolNumber
			switch ip[0] >> 4 {
			case 4:
				proto = header.IPv4ProtocolNumber
				// Linux TSO packets may leave total length zero; fill it so gVisor accepts the frame.
				if ipLen >= header.IPv4MinimumSize && ip[2] == 0 && ip[3] == 0 && ipLen <= tunGSOMaxSize {
					binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
				}
			case 6:
				proto = header.IPv6ProtocolNumber
				if ipLen >= header.IPv6MinimumSize && ip[4] == 0 && ip[5] == 0 && ipLen-header.IPv6MinimumSize <= tunGSOMaxSize {
					binary.BigEndian.PutUint16(ip[4:6], uint16(ipLen-header.IPv6MinimumSize))
				}
			default:
				continue
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(ip),
			})
			dispatcher.DeliverNetworkPacket(proto, pkt)
			pkt.DecRef()
		}

		// Check stopFD or wait until either tunFD or stopFD becomes readable.
		nev, err := unix.EpollWait(epfd, events[:], -1)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		for i := range nev {
			if int(events[i].Fd) == stopFD {
				return
			}
		}
	}
}

func (e *tunEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	written := 0
	for _, pkt := range pkts.AsSlice() {
		if err := e.writePacket(pkt); err != nil {
			return written, err
		}
		written++
	}
	return written, nil
}

func (e *tunEndpoint) writePacket(pkt *stack.PacketBuffer) tcpip.Error {
	fd := e.fds[pkt.Hash%uint32(len(e.fds))]

	var vnetHdr [virtioNetHdrSize]byte
	if e.vnetHdr {
		vnetHdr = encodeVirtioNetHdr(pkt)
	}

	var iovsArr [64]unix.Iovec
	iovs := iovsArr[:0]
	if e.vnetHdr {
		iovs = append(iovs, unix.Iovec{Base: &vnetHdr[0], Len: virtioNetHdrSize})
	}

	vl, offset := pkt.AsViewList()
	for v := vl.Front(); v != nil; v = v.Next() {
		s := v.AsSlice()
		if offset >= len(s) {
			offset -= len(s)
			continue
		}
		s = s[offset:]
		offset = 0
		if len(s) == 0 {
			continue
		}
		iovs = append(iovs, unix.Iovec{Base: &s[0], Len: uint64(len(s))})
	}

	if len(iovs) > tunMaxIovecs {
		flat := pkt.ToView()
		defer flat.Release()
		iovs = iovsArr[:0]
		if e.vnetHdr {
			iovs = append(iovs, unix.Iovec{Base: &vnetHdr[0], Len: virtioNetHdrSize})
		}
		if s := flat.AsSlice(); len(s) > 0 {
			iovs = append(iovs, unix.Iovec{Base: &s[0], Len: uint64(len(s))})
		}
		return writeIovecs(fd, iovs, &vnetHdr, flat)
	}

	return writeIovecs(fd, iovs, &vnetHdr, pkt)
}

func writeIovecs(fd int, iovs []unix.Iovec, keepA, keepB any) tcpip.Error {
	if len(iovs) == 0 {
		return nil
	}
	_, _, errno := unix.RawSyscall(unix.SYS_WRITEV, uintptr(fd), uintptr(unsafe.Pointer(&iovs[0])), uintptr(len(iovs)))
	runtime.KeepAlive(iovs)
	runtime.KeepAlive(keepA)
	runtime.KeepAlive(keepB)
	if errno != 0 {
		return tcpip.TranslateErrno(errno)
	}
	return nil
}

// encodeVirtioNetHdr builds the 10-byte Linux virtio_net_hdr for an outbound
// L3 TUN packet. Unlike Ethernet/TAP endpoints, csum_start is measured from
// the start of the IP header with no 14-byte Ethernet offset.
func encodeVirtioNetHdr(pkt *stack.PacketBuffer) [virtioNetHdrSize]byte {
	var hdr [virtioNetHdrSize]byte
	if pkt.GSOOptions.Type == stack.GSONone {
		return hdr
	}
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(pkt.HeaderSize()))
	if pkt.GSOOptions.NeedsCsum {
		hdr[0] = virtioNetHdrFlagNeedsCsum
		csumStart := uint16(len(pkt.NetworkHeader().Slice()))
		if csumStart == 0 {
			csumStart = pkt.GSOOptions.L3HdrLen
		}
		binary.LittleEndian.PutUint16(hdr[6:8], csumStart)
		binary.LittleEndian.PutUint16(hdr[8:10], pkt.GSOOptions.CsumOffset)
	}
	if pkt.GSOOptions.MSS > 0 && pkt.Data().Size() > int(pkt.GSOOptions.MSS) {
		switch pkt.GSOOptions.Type {
		case stack.GSOTCPv4:
			hdr[1] = virtioNetHdrGSOTCPv4
		case stack.GSOTCPv6:
			hdr[1] = virtioNetHdrGSOTCPv6
		}
		binary.LittleEndian.PutUint16(hdr[4:6], pkt.GSOOptions.MSS)
	}
	return hdr
}
