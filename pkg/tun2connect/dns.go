package tun2connect

import (
	"container/list"
	"context"
	"errors"
	"math"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNSHandler resolves a raw wire-format DNS query (RFC 1035) into a wire-format
// DNS response. Implementations pair with VirtualDNS to keep synthetic address
// mapping (198.18.0.0/15, 100::/64) and reverse lookup consistent.
type DNSHandler interface {
	HandleQueryContext(ctx context.Context, query []byte) ([]byte, error)
}

// Synthetic address pool constants shared across adapters (in-guest tun2connect,
// host-side dra-agents-net HostTun, etc.).
//
// IPv4 uses RFC 2544 benchmarking space (198.18.0.0/15) rather than RFC 6598
// CGNAT (100.64.0.0/10) so synthetic DNS answers do not collide with real cloud,
// VPC, EKS, or Tailscale addresses. IPv6 uses the RFC 6666 discard-only prefix
// (100::/64), which is non-routable and disjoint from all real IPv6 space. The
// top /24 (v4) and /120 (v6) of each pool are never handed out: adapters place
// their own interface and resolver addresses there.
const (
	DefaultGuestAddr4   = "198.19.255.254"
	DefaultPool4Bits    = 15
	DefaultResolverAddr = "198.19.255.253"
	DefaultGuestAddr6   = "100::ffff:ffff:ffff:fffe"
	DefaultPool6Bits    = 64
)

var (
	v4Pool     = netip.MustParsePrefix("198.18.0.0/15")
	v6Pool     = netip.MustParsePrefix("100::/64")
	v4Reserved = netip.MustParsePrefix("198.19.255.0/24")
	v6Reserved = netip.MustParsePrefix("100::ffff:ffff:ffff:ff00/120")
)

// maxSyntheticNames bounds the names remembered per address family. The
// guest chooses the names, and in namespace mode this state lives outside
// the sandbox, so its size must not depend on guest behavior. The least
// recently resolved or dialed name is forgotten first.
const maxSyntheticNames = 4096

// DefaultTTL is short so clients soon drop an address that went stale,
// either because its name was forgotten or because the resolver restarted.
const DefaultTTL = 30 * time.Second

var (
	// ErrPoolExhausted is returned when a pool has no addresses left; the
	// DNS codec turns it into SERVFAIL, which fails closed.
	ErrPoolExhausted = errors.New("tun2connect: synthetic address pool exhausted")
	// ErrInvalidHostname is returned when a query name violates RFC 1035/1123
	// hostname syntax or is an IP literal.
	ErrInvalidHostname = errors.New("tun2connect: invalid hostname")
)

// VirtualDNS is the name-preservation contract. It never resolves
// upstream: it invents one synthetic address per (name, family) and
// remembers the pairing so the engine can recover the name at dial time.
//
// Evicted IPv4 synthetic addresses enter a quarantine queue and are only
// eligible for reuse once strictly more than 2*TTL has elapsed since eviction,
// preventing stale guest caches from reaching a different hostname while
// letting long-lived Pods recover without hitting ErrPoolExhausted.
type VirtualDNS struct {
	// TTL is sent in whole seconds. Set it before the first query.
	TTL time.Duration

	mu      sync.Mutex
	v4, v6  family
	reverse map[netip.Addr]*list.Element
	clock   func() time.Time
}

type quarantinedAddr struct {
	addr      netip.Addr
	evictedAt time.Time
}

type family struct {
	pool, reserved netip.Prefix
	last           netip.Addr
	names          map[string]*list.Element
	order          list.List // front is most recently used
	quarantine     []quarantinedAddr
	qHead          int
}

func (f *family) pushQuarantine(addr netip.Addr, evictedAt time.Time) {
	f.quarantine = append(f.quarantine, quarantinedAddr{addr: addr, evictedAt: evictedAt})
}

func (f *family) popExpired(now time.Time, window time.Duration) (netip.Addr, bool) {
	if f.qHead >= len(f.quarantine) {
		return netip.Addr{}, false
	}
	head := f.quarantine[f.qHead]
	if now.Sub(head.evictedAt) <= window {
		return netip.Addr{}, false
	}
	f.qHead++
	if f.qHead == len(f.quarantine) {
		f.quarantine = f.quarantine[:0]
		f.qHead = 0
	} else if f.qHead*2 >= len(f.quarantine) {
		remaining := copy(f.quarantine, f.quarantine[f.qHead:])
		f.quarantine = f.quarantine[:remaining]
		f.qHead = 0
	}
	return head.addr, true
}

type binding struct {
	name string
	addr netip.Addr
}

func NewVirtualDNS() *VirtualDNS {
	return &VirtualDNS{
		TTL:     DefaultTTL,
		v4:      family{pool: v4Pool, reserved: v4Reserved, last: v4Pool.Addr(), names: make(map[string]*list.Element)},
		v6:      family{pool: v6Pool, reserved: v6Reserved, last: v6Pool.Addr(), names: make(map[string]*list.Element)},
		reverse: make(map[netip.Addr]*list.Element),
		clock:   time.Now,
	}
}

func (d *VirtualDNS) now() time.Time {
	if d.clock != nil {
		return d.clock()
	}
	return time.Now()
}

func (d *VirtualDNS) quarantineWindow() time.Duration {
	ttl := d.TTL
	if ttl <= 0 {
		ttl = time.Second
	}
	return 2 * ttl
}

func canonical(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// validHostname validates RFC 1035/1123 LDH hostname syntax on a canonicalized
// name and rejects IP literals and numeric/0x-hex final labels (RFC 3696 §2).
func validHostname(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return !isNumericDNSLabel(labels[len(labels)-1])
}

func isNumericDNSLabel(label string) bool {
	if label == "" {
		return false
	}
	allDigits := true
	for i := range len(label) {
		if label[i] < '0' || label[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	if strings.HasPrefix(label, "0x") {
		for i := 2; i < len(label); i++ {
			c := label[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return true
	}
	return false
}

// Resolve4 returns the synthetic IPv4 address for name, allocating one
// if the name is new. The mapping holds while the name stays among the
// most recently used maxSyntheticNames names of its family.
func (d *VirtualDNS) Resolve4(name string) (netip.Addr, error) {
	return d.resolve(name, false)
}

// Resolve6 is Resolve4 for the IPv6 pool.
func (d *VirtualDNS) Resolve6(name string) (netip.Addr, error) {
	return d.resolve(name, true)
}

func (d *VirtualDNS) resolve(name string, v6 bool) (netip.Addr, error) {
	name = canonical(name)
	if !validHostname(name) {
		return netip.Addr{}, ErrInvalidHostname
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	f := &d.v4
	if v6 {
		f = &d.v6
	}
	if element, ok := f.names[name]; ok {
		f.order.MoveToFront(element)
		return element.Value.(*binding).addr, nil
	}
	now := d.now()
	var (
		addr   netip.Addr
		reused bool
	)
	if !v6 {
		addr, reused = f.popExpired(now, d.quarantineWindow())
	}
	if !reused {
		next := f.last.Next()
		if !f.pool.Contains(next) || f.reserved.Contains(next) {
			return netip.Addr{}, ErrPoolExhausted
		}
		addr = next
	}
	if f.order.Len() >= maxSyntheticNames {
		oldest := f.order.Back()
		evicted := oldest.Value.(*binding)
		delete(f.names, evicted.name)
		delete(d.reverse, evicted.addr)
		f.order.Remove(oldest)
		if !v6 {
			f.pushQuarantine(evicted.addr, now)
		}
	}
	if !reused {
		f.last = addr
	}
	element := f.order.PushFront(&binding{name: name, addr: addr})
	f.names[name] = element
	d.reverse[addr] = element
	return addr, nil
}

// Flush clears all active synthetic DNS mappings (for example, when rebinding
// a warm-pool sandbox to a new tenant). Active IPv4 synthetic addresses are
// moved into the TTL quarantine queue so recently-flushed addresses are not
// reassigned before >2*TTL has elapsed.
func (d *VirtualDNS) Flush() {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	for e := d.v4.order.Front(); e != nil; e = e.Next() {
		d.v4.pushQuarantine(e.Value.(*binding).addr, now)
	}
	d.v4.names = make(map[string]*list.Element)
	d.v4.order.Init()
	d.v6.names = make(map[string]*list.Element)
	d.v6.order.Init()
	d.reverse = make(map[netip.Addr]*list.Element)
}

// Reverse recovers the name behind a synthetic address and marks it as
// recently used. ok=false means the address was never handed out by this
// resolver or its name has since been forgotten.
func (d *VirtualDNS) Reverse(addr netip.Addr) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	element, ok := d.reverse[addr.Unmap()]
	if !ok {
		return "", false
	}
	b := element.Value.(*binding)
	f := &d.v4
	if b.addr.Is6() {
		f = &d.v6
	}
	f.order.MoveToFront(element)
	return b.name, true
}

// InSyntheticPool reports whether addr lies inside the synthetic IPv4 or IPv6
// DNS pool. Callers must fail closed when Reverse misses for an address in
// these ranges rather than forwarding it as a literal IP destination.
func (d *VirtualDNS) InSyntheticPool(addr netip.Addr) bool {
	a := addr.Unmap()
	return d.v4.pool.Contains(a) || d.v6.pool.Contains(a)
}

// HandleQueryContext implements DNSHandler by delegating to local synthetic
// resolution (HandleQuery).
func (d *VirtualDNS) HandleQueryContext(_ context.Context, query []byte) ([]byte, error) {
	return d.HandleQuery(query)
}

// HandleQuery answers one guest DNS query from the synthetic pools.
// A/AAAA get an invented address; every other type gets an empty
// authoritative answer, so no record type becomes a side channel.
func (d *VirtualDNS) HandleQuery(query []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}

	rcode := dnsmessage.RCodeSuccess
	var addr netip.Addr
	answer := false
	if q.Class == dnsmessage.ClassINET {
		switch q.Type {
		case dnsmessage.TypeA:
			addr, err = d.Resolve4(q.Name.String())
			answer = err == nil
		case dnsmessage.TypeAAAA:
			addr, err = d.Resolve6(q.Name.String())
			answer = err == nil
		}
		if err != nil {
			if errors.Is(err, ErrInvalidHostname) {
				rcode = dnsmessage.RCodeFormatError
			} else {
				rcode = dnsmessage.RCodeServerFailure
			}
		}
	}

	b := dnsmessage.NewBuilder(make([]byte, 0, 512), dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		OpCode:             hdr.OpCode,
		Authoritative:      true,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if answer {
		if err := b.StartAnswers(); err != nil {
			return nil, err
		}
		rh := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: ttlSeconds(d.TTL)}
		if q.Type == dnsmessage.TypeA {
			err = b.AResource(rh, dnsmessage.AResource{A: addr.As4()})
		} else {
			err = b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: addr.As16()})
		}
		if err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

// RFC 2181 caps a DNS TTL at 2^31-1 seconds.
func ttlSeconds(ttl time.Duration) uint32 {
	return uint32(min(max(ttl/time.Second, 0), math.MaxInt32))
}
