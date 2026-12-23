// Launcher mode: `tun2connect run <boundary-socket> [<cmd> [args...]]`
// builds the sandbox's only route (a TUN terminated in userspace, every
// flow leaving as an HTTP CONNECT tunnel on the boundary socket),
// then runs the agent as its child with the PID 1 duties: reap orphans,
// forward signals, exit with the agent's status. With no command it just
// serves, so it can run as a sidecar next to the agent.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/mdlayher/vsock"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/aojea/agents.net/pkg/tun2connect"
)

// Guest addresses sit at the TOP of the synthetic pools, inside the /24
// and /120 that VirtualDNS reserves and never hands out, so they cannot
// collide with an invented answer. The /15 and /64 prefix lengths make
// the kernel install the connected routes that cover every synthetic
// address, and the resolver needs no route of its own -- any pool address
// works, because the engine answers port 53 locally wherever the query is
// sent. The device is also made the default route; see configureTUN for why.
const (
	guestAddr4     = tun2connect.DefaultGuestAddr4
	pool4PrefixLen = tun2connect.DefaultPool4Bits
	resolverAddr   = tun2connect.DefaultResolverAddr
	guestAddr6     = tun2connect.DefaultGuestAddr6
	pool6PrefixLen = tun2connect.DefaultPool6Bits
)

func runUsage(fs *flag.FlagSet) func() {
	return func() {
		fmt.Fprintf(os.Stderr, `Usage: tun2connect run [flags] <boundary-socket> [<command> [args...]]

Runs <command> in a sandbox whose only network path is a TUN device
terminated in userspace; every flow reaches the boundary socket as a
HTTP CONNECT tunnel with a hostname or IP target. Flags stop at the first positional argument:
everything after the boundary socket belongs to the command.

With no command, it sets up the device the same way and serves until
SIGINT or SIGTERM, for a sidecar or system service that shares the
sandbox's network namespace with the agent.

The boundary socket is a Unix socket path (or unix:///path, tcp://host:port).

Flags:
`)
		fs.PrintDefaults()
	}
}

func runLauncher(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	device := fs.String("device", "tun0", "TUN device name to create")
	mtu := fs.Uint("mtu", 1500, "TUN MTU")
	udp := fs.Bool("udp", false, "tunnel UDP sessions via connect-udp (DNS is always answered locally)")
	h2 := fs.Bool("h2", false, "multiplex flows over one HTTP/2 (prior-knowledge) session to the boundary")
	doh := fs.Bool("doh", false, "forward DNS queries via RFC 8484 DoH over the boundary channel (preserves NXDOMAIN)")
	dnsTTL := fs.Duration("dns-ttl", tun2connect.DefaultTTL, "TTL on synthetic DNS answers, in whole seconds (0 asks clients not to cache)")
	ingress := fs.String("ingress-socket", "", "serve the ingress channel (HTTP CONNECT 127.0.0.1:<port> or [::1]:<port>) on this Unix socket path or vsock://PORT; requires -ingress-port")
	ingressPorts := fs.String("ingress-port", "", "comma-separated ports or ranges ingress streams may be joined to, e.g. 8081 or 443,8000-9000 (1-65535); nothing else is reachable")
	joinTarget := fs.String("ingress-target", ingressTargetLoopback, "where ingress streams are joined: \"loopback\" (the requested loopback address) or \"tun\" (the device's own address, so services listening only on loopback stay unreachable)")
	fs.Usage = runUsage(fs)
	fs.Parse(args)
	boundary, argv, ok := parseRunArgs(fs.Args())
	if !ok {
		fs.Usage()
		os.Exit(2)
	}
	pinned, err := parsePinnedPorts(*ingressPorts)
	if *ingress != "" && (err != nil || pinned.empty()) {
		log.Fatal("-ingress-socket requires -ingress-port listing one or more ports in the range 1-65535: the controller, not the caller, chooses which local services ingress reaches")
	}
	if *joinTarget != ingressTargetLoopback && *joinTarget != ingressTargetTUN {
		log.Fatalf("-ingress-target must be %q or %q", ingressTargetLoopback, ingressTargetTUN)
	}
	dns := virtualDNS(*dnsTTL)

	// Refuse to start if the namespace has any interface besides loopback,
	// unless the runtime explicitly marks CNI-compat isolation (AGENTS_NET_COMPAT_ISOLATED=1).
	if os.Getenv("AGENTS_NET_COMPAT_ISOLATED") != "1" {
		ifaces, err := net.Interfaces()
		if err != nil {
			log.Fatalf("listing interfaces: %v", err)
		}
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagLoopback != 0 || ifc.Name == *device {
				continue
			}
			log.Fatalf("refusing to start: unexpected interface %q (the sandbox must have loopback only)", ifc.Name)
		}
	}

	dial, err := boundaryDialer(boundary)
	if err != nil {
		log.Fatal(err)
	}
	var ingressListener net.Listener
	if *ingress != "" {
		if ingressListener, err = listenIngress(*ingress); err != nil {
			log.Fatalf("ingress listener %s: %v", *ingress, err)
		}
	}
	fd, err := openTUN(*device, uint32(*mtu))
	if err != nil {
		log.Fatal(err)
	}
	if err := configureTUN(*device); err != nil {
		log.Fatalf("configuring %s: %v", *device, err)
	}
	if err := os.WriteFile("/etc/resolv.conf", []byte("nameserver "+resolverAddr+"\n"), 0o644); err != nil {
		log.Printf("[!] writing /etc/resolv.conf: %v (lookups may not reach the virtual DNS)", err)
	}
	if err := dropNetAdmin(); err != nil {
		log.Fatalf("dropping CAP_NET_ADMIN after TUN setup: %v", err)
	}
	dev, err := tun2connect.NewTUNDevice(fd, uint32(*mtu))
	if err != nil {
		log.Fatalf("link endpoint: %v", err)
	}
	var (
		dialer      tun2connect.Dialer
		dnsHandler  tun2connect.DNSHandler = dns
		closeClient func() error
	)
	if *h2 {
		c := &tun2connect.BoundaryClientH2{DialBoundary: dial}
		closeClient = c.Close
		defer func() { _ = c.Close() }()
		dialer = c
		if *doh {
			dnsHandler = tun2connect.NewDoHVirtualDNS(dns, c.QueryDoH)
		}
	} else {
		c := &tun2connect.BoundaryClient{DialBoundary: dial}
		dialer = c
		if *doh {
			dnsHandler = tun2connect.NewDoHVirtualDNS(dns, c.QueryDoH)
		}
	}
	eng, err := tun2connect.New(tun2connect.Config{
		Device:     dev,
		Dialer:     dialer,
		DNS:        dns,
		DNSHandler: dnsHandler,
		EnableUDP:  *udp,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer eng.Close()

	ingressCtx, cancelIngress := context.WithCancel(context.Background())
	var ingressWG sync.WaitGroup
	if ingressListener != nil {
		defer func() {
			cancelIngress()
			_ = ingressListener.Close()
			ingressWG.Wait()
		}()
		ingressWG.Add(1)
		go func() {
			defer ingressWG.Done()
			serveIngress(ingressCtx, ingressListener, pinned, *joinTarget == ingressTargetTUN)
		}()
	} else {
		defer cancelIngress()
	}

	if len(argv) == 0 {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		log.Printf("launcher up: device=%s boundary=%s, no agent: serving until SIGINT or SIGTERM", *device, boundary)
		<-sig
		return
	}
	log.Printf("launcher up: device=%s boundary=%s agent=%q", *device, boundary, argv)
	code := runChild(argv)
	cancelIngress()
	if ingressListener != nil {
		_ = ingressListener.Close()
		ingressWG.Wait()
	}
	eng.Close()
	if closeClient != nil {
		_ = closeClient()
	}
	os.Exit(code)
}

func parseRunArgs(args []string) (boundary string, command []string, ok bool) {
	if len(args) == 0 {
		return "", nil, false
	}
	boundary, command = args[0], args[1:]
	if !strings.Contains(boundary, "://") {
		boundary = "unix://" + boundary
	}
	return boundary, command, true
}

// dropNetAdmin removes CAP_NET_ADMIN and CAP_SETPCAP, which only TUN setup and
// bounding-set drops needed, from every launcher thread, the bounding set, and
// ambient capabilities, and marks the process non-dumpable so neither a
// compromised launcher nor the agent can reconfigure networking or inspect memory.
func dropNetAdmin() error {
	// Drop CAP_NET_ADMIN from the bounding set first (requires CAP_SETPCAP),
	// then drop CAP_SETPCAP itself from the bounding set.
	if _, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, unix.CAP_NET_ADMIN, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("bounding set CAP_NET_ADMIN: %w (needs CAP_SETPCAP and CGO_ENABLED=0)", errno)
	}
	if _, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, unix.CAP_SETPCAP, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("bounding set CAP_SETPCAP: %w", errno)
	}
	if _, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0, 0); errno != 0 && errno != unix.EINVAL {
		return fmt.Errorf("clear ambient caps: %w", errno)
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}
	const mask = ^uint32((1 << unix.CAP_NET_ADMIN) | (1 << unix.CAP_SETPCAP))
	data[0].Effective &= mask
	data[0].Permitted &= mask
	data[0].Inheritable &= mask
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
		return fmt.Errorf("capset: %w", errno)
	}
	if kept, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, unix.CAP_NET_ADMIN, 0, 0, 0); err != nil || kept != 0 {
		return fmt.Errorf("CAP_NET_ADMIN still in bounding set (%d, %v)", kept, err)
	}
	if kept, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, unix.CAP_SETPCAP, 0, 0, 0); err != nil || kept != 0 {
		return fmt.Errorf("CAP_SETPCAP still in bounding set (%d, %v)", kept, err)
	}
	if _, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_DUMPABLE, 0, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("set non-dumpable: %w", errno)
	}
	return nil
}

// configureTUN gives the device the guest addresses, brings it up, and
// installs default routes through it.
//
// The /10 and /64 prefixes already give the kernel connected routes that
// cover the synthetic pools, so normal traffic does not need the default
// routes. They exist so that everything else also reaches the engine: an
// agent that hardcodes its own DNS server (say 8.8.8.8) still gets an
// answer, because the engine serves port 53 on any address routed to it,
// and a dial to a literal IP reaches the boundary for authorization.
func configureTUN(name string) error {
	// As a VM init nothing else brings loopback up; left down, the default
	// route below would send 127.0.0.1 into the TUN instead of the guest stack.
	if lo, err := netlink.LinkByName("lo"); err == nil {
		if err := netlink.LinkSetUp(lo); err != nil {
			return fmt.Errorf("loopback up: %w", err)
		}
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	for _, cidr := range []string{
		fmt.Sprintf("%s/%d", guestAddr4, pool4PrefixLen),
		fmt.Sprintf("%s/%d", guestAddr6, pool6PrefixLen),
	} {
		addr, err := netlink.ParseAddr(cidr)
		if err != nil {
			return err
		}
		if err := netlink.AddrAdd(link, addr); err != nil {
			return fmt.Errorf("address %s: %w", cidr, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("link up: %w", err)
	}
	// Device routes with no gateway: there is nothing to name on the other
	// side of the tun. Dst must be set explicitly because netlink treats a
	// nil Dst as "no route given".
	for _, dst := range []*net.IPNet{
		{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
	} {
		if err := netlink.RouteAdd(&netlink.Route{
			LinkIndex: link.Attrs().Index,
			Scope:     netlink.SCOPE_LINK,
			Dst:       dst,
		}); err != nil {
			return fmt.Errorf("default route for %s: %w", dst, err)
		}
	}
	return nil
}

// runChild runs argv as this process's child and does the PID 1 duties:
// reap whatever re-parents to us, forward the fatal signals to the
// child's process group, and return the child's exit status.
func runChild(argv []string) int {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		log.Fatalf("starting %q: %v", argv[0], err)
	}
	child := cmd.Process.Pid

	sig := make(chan os.Signal, 16)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT, syscall.SIGCHLD)
	for s := range sig {
		if s != syscall.SIGCHLD {
			unix.Kill(-child, s.(syscall.Signal)) // whole process group
			continue
		}
		for {
			var ws unix.WaitStatus
			pid, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil)
			if pid <= 0 || err != nil {
				break
			}
			if pid == child {
				if ws.Signaled() {
					return 128 + int(ws.Signal())
				}
				return ws.ExitStatus()
			}
		}
	}
	return 0
}

// listenIngress opens the reverse channel: a Unix socket path, or
// vsock://PORT for a VM whose VMM delivers host connections to a guest
// AF_VSOCK listener (Firecracker performs its own CONNECT/OK exchange on
// the host side before handing the stream to this port).
func listenIngress(spec string) (net.Listener, error) {
	if rawPort, ok := strings.CutPrefix(spec, "vsock://"); ok {
		port, err := strconv.ParseUint(strings.TrimPrefix(rawPort, ":"), 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid vsock port %q: %w", rawPort, err)
		}
		// vsock.Listen looks up the guest's address in /dev/vsock, which containers
		// often don't have. Listening on any address needs no lookup.
		return vsock.ListenContextID(unix.VMADDR_CID_ANY, uint32(port), nil)
	}
	path := strings.TrimPrefix(spec, "unix://")
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod ingress socket %q: %w", path, err)
	}
	return ln, nil
}

// Values of -ingress-target.
const (
	ingressTargetLoopback = "loopback"
	ingressTargetTUN      = "tun"
)

// portSet holds the ports ingress may reach, one bit per port.
type portSet [65536 / 64]uint64

func (p *portSet) add(port uint16)      { p[port/64] |= 1 << (port % 64) }
func (p *portSet) has(port uint16) bool { return p[port/64]&(1<<(port%64)) != 0 }

func (p *portSet) empty() bool {
	for _, word := range p {
		if word != 0 {
			return false
		}
	}
	return true
}

// parsePinnedPorts reads the -ingress-port value: comma-separated ports
// and inclusive ranges such as 8000-9000.
func parsePinnedPorts(value string) (*portSet, error) {
	pinned := &portSet{}
	if value == "" {
		return pinned, nil
	}
	for _, field := range strings.Split(value, ",") {
		field = strings.TrimSpace(field)
		low, high, isRange := strings.Cut(field, "-")
		first, err := parsePort(low)
		if err != nil {
			return nil, fmt.Errorf("invalid ingress port %q", field)
		}
		last := first
		if isRange {
			if last, err = parsePort(high); err != nil || last < first {
				return nil, fmt.Errorf("invalid ingress port range %q", field)
			}
		}
		for port := uint32(first); port <= uint32(last); port++ {
			pinned.add(uint16(port))
		}
	}
	return pinned, nil
}

func parsePort(value string) (uint16, error) {
	number, err := strconv.ParseUint(value, 10, 16)
	if err != nil || number == 0 {
		return 0, fmt.Errorf("invalid port %q", value)
	}
	return uint16(number), nil
}

// joinAddress returns the address to dial for a checked loopback target.
// With viaTUN it keeps the port and swaps the loopback address for the
// device's own address of the same family, so only services listening on
// all addresses are reachable, as they would be through a NIC.
func joinAddress(target string, viaTUN bool) string {
	if !viaTUN {
		return target
	}
	addr, port, err := net.SplitHostPort(target)
	if err != nil {
		return target
	}
	if addr == "::1" {
		return net.JoinHostPort(guestAddr6, port)
	}
	return net.JoinHostPort(guestAddr4, port)
}

const (
	maxIngressConns    = 256
	ingressIdleTimeout = 5 * time.Minute
)

func verifyIngressPeer(conn net.Conn) error {
	if ra, ok := conn.RemoteAddr().(*vsock.Addr); ok {
		if ra.ContextID != vsock.Host {
			return fmt.Errorf("rejecting vsock ingress from non-host CID %d", ra.ContextID)
		}
		return nil
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		raw, err := uc.SyscallConn()
		if err != nil {
			return fmt.Errorf("unix ingress SyscallConn: %w", err)
		}
		var ucred *unix.Ucred
		var credErr error
		if ctrlErr := raw.Control(func(fd uintptr) {
			ucred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		}); ctrlErr != nil {
			return ctrlErr
		}
		if credErr != nil {
			return credErr
		}
		selfUID := uint32(os.Geteuid())
		if ucred.Uid != 0 && ucred.Uid != selfUID {
			return fmt.Errorf("rejecting unix ingress from unexpected peer uid %d (want 0 or %d)", ucred.Uid, selfUID)
		}
	}
	return nil
}

// serveIngress answers HTTP CONNECT on the reverse channel
// (SPEC.md) and joins each accepted stream to the
// agent's listener, so the host can deliver inbound requests without the
// sandbox exposing any port. Only the pinned ports are reachable: the
// request names one, it does not choose another. With viaTUN the stream
// is joined on the device's own address instead of loopback.
func serveIngress(ctx context.Context, ln net.Listener, pinned *portSet, viaTUN bool) {
	sem := make(chan struct{}, maxIngressConns)
	var (
		mu     sync.Mutex
		active = make(map[net.Conn]struct{})
		wg     sync.WaitGroup
	)
	stopWatch := context.AfterFunc(ctx, func() {
		_ = ln.Close()
		mu.Lock()
		for c := range active {
			_ = c.Close()
		}
		mu.Unlock()
	})
	defer func() {
		stopWatch()
		wg.Wait()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if err := verifyIngressPeer(conn); err != nil {
			log.Printf("ingress rejected unauthorized peer: %v", err)
			_ = conn.Close()
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		mu.Lock()
		if ctx.Err() != nil {
			mu.Unlock()
			<-sem
			_ = conn.Close()
			return
		}
		active[conn] = struct{}{}
		mu.Unlock()

		wg.Add(1)
		go func(conn net.Conn) {
			defer wg.Done()
			defer func() {
				mu.Lock()
				delete(active, conn)
				mu.Unlock()
				<-sem
			}()
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			br := bufio.NewReader(io.LimitReader(conn, maxIngressHead))
			target, status, reason := ingressTarget(br, pinned)
			if reason != "" {
				fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nProxy-Status: %s\r\nContent-Length: 0\r\n\r\n",
					status, http.StatusText(status), tun2connect.ProxyStatus("ingress", reason))
				return
			}
			upstream, err := net.DialTimeout("tcp", joinAddress(target, viaTUN), 5*time.Second)
			if err != nil {
				fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\nProxy-Status: %s\r\nContent-Length: 0\r\n\r\n",
					tun2connect.ProxyStatus("ingress", "dial-failed"))
				return
			}
			defer upstream.Close()
			conn.SetDeadline(time.Time{})
			if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
				return
			}
			relayIngressBidirectional(io.MultiReader(bufferedBytes(br), conn), conn, upstream, ingressIdleTimeout)
		}(conn)
	}
}

type ingressActivityReader struct {
	io.Reader
	touch func()
}

func (r ingressActivityReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		r.touch()
	}
	return n, err
}

func relayIngressBidirectional(clientR io.Reader, clientConn, upstream net.Conn, idle time.Duration) {
	var lastActivity atomic.Int64
	startTime := time.Now()
	touch := func() { lastActivity.Store(int64(time.Since(startTime))) }

	stopIdle := make(chan struct{})
	if idle > 0 {
		go func() {
			timer := time.NewTimer(idle)
			defer timer.Stop()
			for {
				select {
				case <-stopIdle:
					return
				case <-timer.C:
					elapsed := time.Since(startTime) - time.Duration(lastActivity.Load())
					if elapsed >= idle {
						_ = clientConn.Close()
						_ = upstream.Close()
						return
					}
					timer.Reset(idle - elapsed)
				}
			}
		}()
	}
	defer close(stopIdle)

	var copyWG sync.WaitGroup
	copyWG.Add(1)
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(upstream, ingressActivityReader{Reader: clientR, touch: touch})
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = upstream.Close()
		}
	}()
	_, _ = io.Copy(clientConn, ingressActivityReader{Reader: upstream, touch: touch})
	_ = clientConn.Close()
	_ = upstream.Close()
	copyWG.Wait()
}

// maxIngressHead bounds the request head read from the gateway.
const maxIngressHead = 8 << 10

// bufferedBytes returns a reader over what br has already buffered.
func bufferedBytes(br *bufio.Reader) io.Reader {
	buffered, _ := br.Peek(br.Buffered())
	return strings.NewReader(string(buffered))
}

// ingressTarget parses one HTTP/1.1 CONNECT head and checks that it names
// a loopback address and a pinned port. It returns the address to dial, or
// a refusal token and its HTTP status (SPEC.md).
// The head is read here rather than with net/http, which discards the Host
// field before it can be compared with the request-target.
func ingressTarget(br *bufio.Reader, pinned *portSet) (target string, status int, reason string) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", http.StatusBadRequest, "malformed-request-line"
	}
	fields := strings.Split(strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), " ")
	if len(fields) != 3 || fields[0] == "" || fields[1] == "" {
		return "", http.StatusBadRequest, "malformed-request-line"
	}
	method, target, version := fields[0], fields[1], fields[2]
	if version != "HTTP/1.1" && version != "HTTP/1.0" {
		if strings.HasPrefix(version, "HTTP/") {
			return "", http.StatusHTTPVersionNotSupported, "unsupported-version"
		}
		return "", http.StatusBadRequest, "malformed-request-line"
	}
	var host string
	hosts := 0
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", http.StatusBadRequest, "malformed-header"
		}
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			return "", http.StatusBadRequest, "malformed-header"
		}
		if strings.EqualFold(name, "Host") {
			hosts++
			host = strings.TrimSpace(value)
		}
	}
	if hosts > 1 {
		return "", http.StatusBadRequest, "duplicate-host"
	}
	if method != http.MethodConnect {
		return "", http.StatusMethodNotAllowed, "connect-only"
	}
	if version == "HTTP/1.1" && hosts == 0 {
		return "", http.StatusBadRequest, "missing-host"
	}
	addr, port, err := net.SplitHostPort(target)
	if err != nil || (addr != "127.0.0.1" && addr != "::1") {
		return "", http.StatusBadRequest, "malformed-target"
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return "", http.StatusBadRequest, "malformed-port"
	}
	if hosts == 1 && host != target {
		return "", http.StatusBadRequest, "authority-mismatch"
	}
	if !pinned.has(uint16(number)) {
		return "", http.StatusForbidden, "port-not-permitted"
	}
	return target, 0, ""
}
