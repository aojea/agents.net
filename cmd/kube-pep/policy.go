package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"golang.org/x/net/idna"
)

// descriptor is the reference JSON policy descriptor (conformance/schema/policy.schema.json).
type descriptor struct {
	Schema                 int              `json:"agents_net_policy"`
	Version                string           `json:"version"`
	Sandbox                string           `json:"sandbox"`
	Default                string           `json:"default"`
	AllowedNamespaces      []string         `json:"allowed_namespaces,omitempty"`
	AllowedServiceAccounts []string         `json:"allowed_service_accounts,omitempty"`
	Rules                  []descriptorRule `json:"rules"`
	ResolvedAddresses      []descriptorRule `json:"resolved_addresses"`
	Features               struct {
		UDP bool `json:"udp"`
		H2  bool `json:"h2"`
		DoH bool `json:"doh"`
	} `json:"features"`
}

type descriptorRule struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Suffix     string   `json:"suffix"`
	Depth      int      `json:"depth"`
	IP         string   `json:"ip"`
	CIDR       string   `json:"cidr"`
	Ports      []any    `json:"ports"`
	Transports []string `json:"transports"`
	Resolve    []string `json:"resolve"`
}

// portSet is the set of ports a rule permits; any covers every port.
type portSet struct {
	any    bool
	ranges [][2]uint16
}

func (p *portSet) permits(port uint16) bool {
	if p.any {
		return true
	}
	for _, r := range p.ranges {
		if r[0] <= port && port <= r[1] {
			return true
		}
	}
	return false
}

// parsePorts reads a descriptor "ports" list: integers, "n", or "a-b".
// An absent list permits every port.
func parsePorts(values []any) (portSet, error) {
	if values == nil {
		return portSet{any: true}, nil
	}
	if len(values) == 0 {
		return portSet{}, errors.New("empty ports list")
	}
	var set portSet
	for _, value := range values {
		var text string
		switch v := value.(type) {
		case float64:
			if v != float64(int64(v)) {
				return portSet{}, fmt.Errorf("port %v is not an integer", v)
			}
			text = strconv.FormatInt(int64(v), 10)
		case string:
			text = v
		default:
			return portSet{}, fmt.Errorf("port %v has type %T", value, value)
		}
		lo, hi, isRange := strings.Cut(text, "-")
		first, err := parsePort(lo)
		if err != nil {
			return portSet{}, err
		}
		last := first
		if isRange {
			if last, err = parsePort(hi); err != nil {
				return portSet{}, err
			}
			if last < first {
				return portSet{}, fmt.Errorf("port range %q is reversed", text)
			}
		}
		set.ranges = append(set.ranges, [2]uint16{first, last})
	}
	return set, nil
}

type transportSet struct{ tcp, udp bool }

func (t transportSet) has(network string) bool {
	return network == "tcp" && t.tcp || network == "udp" && t.udp
}

func parseTransports(values []string) (transportSet, error) {
	if values == nil {
		return transportSet{tcp: true}, nil
	}
	if len(values) == 0 {
		return transportSet{}, errors.New("empty transports list")
	}
	var set transportSet
	for _, value := range values {
		switch value {
		case "tcp":
			set.tcp = true
		case "udp":
			set.udp = true
		default:
			return transportSet{}, fmt.Errorf("unknown transport %q", value)
		}
	}
	return set, nil
}

// rule is one loaded descriptor rule. Name rules carry an optional
// static resolution list; literal rules carry a prefix.
type rule struct {
	id         string
	ports      portSet
	transports transportSet
	resolve    []netip.Addr
	prefix     netip.Prefix
}

type suffixRule struct {
	suffix string
	depth  int // maximum labels before the suffix; 0 means unlimited
	rule   *rule
}

// policy is a loaded descriptor bound to one listener.
type policy struct {
	version, sandbox, generation string
	udp, h2, doh                 bool
	allowedNamespaces            map[string]struct{}
	allowedServiceAccounts       map[string]struct{}
	names                        map[string][]*rule
	suffixes                     []suffixRule
	wildcard                     []*rule
	literals                     []*rule
	exceptions                   []*rule
}

// current is the listener's policy; nil answers policy-unavailable.
// Handlers from an earlier test may still read it while a test replaces it.
var current atomic.Pointer[policy]

// rootedLookup wraps r.LookupNetIP so hostnames are always queried as rooted
// FQDNs (trailing dot), preventing resolv.conf search-domain expansion.
func rootedLookup(r *net.Resolver) func(context.Context, string, string) ([]netip.Addr, error) {
	return func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if host != "" && !strings.HasSuffix(host, ".") {
			host += "."
		}
		return r.LookupNetIP(ctx, network, host)
	}
}

// lookupNetIP resolves permitted hostnames; tests substitute it.
var lookupNetIP = rootedLookup(net.DefaultResolver)

// pinnedResolver returns a resolver that sends every query to server,
// bypassing resolv.conf, hosts files, and search domains.
func pinnedResolver(server string) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, server)
		},
	}
}

func loadPolicyFile(path, generation string) (*policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return loadDescriptor(data, generation)
}

// loadDescriptor parses and validates a descriptor. Unknown fields,
// unknown schema versions, and any rule the schema forbids are errors.
func loadDescriptor(data []byte, generation string) (*policy, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var d descriptor
	if err := decoder.Decode(&d); err != nil {
		return nil, fmt.Errorf("policy descriptor: %w", err)
	}
	if decoder.More() {
		return nil, errors.New("policy descriptor: trailing data")
	}
	if d.Schema != 1 {
		return nil, fmt.Errorf("policy descriptor: unsupported agents_net_policy %d", d.Schema)
	}
	if d.Version == "" || len(d.Version) > 256 {
		return nil, errors.New("policy descriptor: version is required")
	}
	if d.Sandbox == "" || len(d.Sandbox) > 256 {
		return nil, errors.New("policy descriptor: sandbox is required")
	}
	if d.Default != "deny" {
		return nil, fmt.Errorf("policy descriptor: default must be \"deny\", got %q", d.Default)
	}
	p := &policy{
		version:    d.Version,
		sandbox:    d.Sandbox,
		generation: generation,
		udp:        d.Features.UDP,
		h2:         d.Features.H2,
		doh:        d.Features.DoH,
		names:      map[string][]*rule{},
	}
	if len(d.AllowedNamespaces) > 0 {
		p.allowedNamespaces = make(map[string]struct{}, len(d.AllowedNamespaces))
		for i, ns := range d.AllowedNamespaces {
			if !isValidK8sNamespace(ns) {
				return nil, fmt.Errorf("policy descriptor: allowed_namespaces %d: invalid namespace %q", i, ns)
			}
			p.allowedNamespaces[ns] = struct{}{}
		}
	}
	if len(d.AllowedServiceAccounts) > 0 {
		p.allowedServiceAccounts = make(map[string]struct{}, len(d.AllowedServiceAccounts))
		for i, raw := range d.AllowedServiceAccounts {
			ns, sa, ok := strings.Cut(raw, "/")
			if !ok || !isValidK8sNamespace(ns) || !isValidK8sServiceAccount(sa) {
				return nil, fmt.Errorf("policy descriptor: allowed_service_accounts %d: want <namespace>/<service-account>, got %q", i, raw)
			}
			p.allowedServiceAccounts[ns+"/"+sa] = struct{}{}
		}
	}
	for i, dr := range d.Rules {
		if err := p.addRule(dr); err != nil {
			return nil, fmt.Errorf("policy descriptor: rule %d: %w", i, err)
		}
	}
	for i, dr := range d.ResolvedAddresses {
		if dr.CIDR == "" || dr.Name != "" || dr.Suffix != "" || dr.IP != "" || dr.Transports != nil || dr.Resolve != nil || dr.ID != "" || dr.Depth != 0 {
			return nil, fmt.Errorf("policy descriptor: resolved_addresses %d: only cidr and ports are allowed", i)
		}
		prefix, err := parsePrefix(dr.CIDR)
		if err != nil {
			return nil, fmt.Errorf("policy descriptor: resolved_addresses %d: %w", i, err)
		}
		if !specialPurpose(prefix) {
			return nil, fmt.Errorf("policy descriptor: resolved_addresses %d: %s is not within a special-purpose range", i, prefix)
		}
		ports, err := parsePorts(dr.Ports)
		if err != nil {
			return nil, fmt.Errorf("policy descriptor: resolved_addresses %d: %w", i, err)
		}
		p.exceptions = append(p.exceptions, &rule{prefix: prefix, ports: ports})
	}
	return p, nil
}

func (p *policy) addRule(dr descriptorRule) error {
	kinds := 0
	for _, field := range []string{dr.Name, dr.Suffix, dr.IP, dr.CIDR} {
		if field != "" {
			kinds++
		}
	}
	if kinds != 1 {
		return errors.New("exactly one of name, suffix, ip, cidr is required")
	}
	if len(dr.ID) > 64 {
		return errors.New("id longer than 64 characters")
	}
	ports, err := parsePorts(dr.Ports)
	if err != nil {
		return err
	}
	transports, err := parseTransports(dr.Transports)
	if err != nil {
		return err
	}
	r := &rule{id: dr.ID, ports: ports, transports: transports}
	if dr.Resolve != nil {
		if dr.Name == "" || dr.Name == "*" {
			return errors.New("resolve requires a name other than \"*\"")
		}
		if len(dr.Resolve) == 0 {
			return errors.New("empty resolve list")
		}
		for _, raw := range dr.Resolve {
			address, err := netip.ParseAddr(raw)
			if err != nil || address.Zone() != "" {
				return fmt.Errorf("resolve address %q", raw)
			}
			r.resolve = append(r.resolve, address.Unmap())
		}
	}
	if dr.Depth != 0 && (dr.Suffix == "" || dr.Depth < 0 || dr.Depth > 126) {
		return errors.New("depth requires a suffix and a value from 1 to 126")
	}
	switch {
	case dr.Name == "*":
		p.wildcard = append(p.wildcard, r)
	case dr.Name != "":
		name, ok := normalizeName(dr.Name)
		if !ok {
			return fmt.Errorf("name %q is not a hostname", dr.Name)
		}
		p.names[name] = append(p.names[name], r)
	case dr.Suffix != "":
		suffix, ok := normalizeName(dr.Suffix)
		if !ok {
			return fmt.Errorf("suffix %q is not a hostname", dr.Suffix)
		}
		p.suffixes = append(p.suffixes, suffixRule{suffix: suffix, depth: dr.Depth, rule: r})
	case dr.IP != "":
		address, err := netip.ParseAddr(dr.IP)
		if err != nil || address.Zone() != "" {
			return fmt.Errorf("ip %q", dr.IP)
		}
		address = address.Unmap()
		r.prefix = netip.PrefixFrom(address, address.BitLen())
		p.literals = append(p.literals, r)
	default:
		if r.prefix, err = parsePrefix(dr.CIDR); err != nil {
			return err
		}
		p.literals = append(p.literals, r)
	}
	return nil
}

// parsePrefix reads a CIDR, mapping an IPv4-mapped IPv6 prefix to IPv4.
func parsePrefix(text string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("cidr %q", text)
	}
	if prefix.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("cidr %q has a zone", text)
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("cidr %q: IPv4-mapped prefix shorter than /96", text)
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), nil
}

// nameProfile maps U-labels to A-labels for lookup without the STD3 ASCII
// rules, which would reject the underscore that validName permits.
var nameProfile = idna.New(idna.MapForLookup(), idna.StrictDomainName(false), idna.BidiRule())

// normalizeName lowercases a hostname, removes one trailing dot, converts
// U-labels to A-labels, and checks the result against the label syntax
// (SPEC.md). Addresses (including post-IDNA literals) are not names.
func normalizeName(host string) (string, bool) {
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	if name == "" {
		return "", false
	}
	ascii, err := nameProfile.ToASCII(name)
	if err != nil {
		return "", false
	}
	if _, err := netip.ParseAddr(ascii); err == nil {
		return "", false
	}
	return ascii, validName(ascii)
}

// validName accepts a normalized hostname: dot-separated non-empty labels
// of letters, digits, hyphens, and underscores, within DNS length limits,
// rejecting numeric and 0x-hex final labels (RFC 3696 Section 2).
func validName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return !isNumericLabel(labels[len(labels)-1])
}

func isNumericLabel(label string) bool {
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

func parsePort(value string) (uint16, error) {
	number, err := strconv.ParseUint(value, 10, 16)
	if err != nil || number == 0 {
		return 0, fmt.Errorf("invalid port %q", value)
	}
	return uint16(number), nil
}

// nonPublic lists special-purpose ranges that netip's classifiers do not
// cover. Together with loopback, private, link-local, multicast, and
// unspecified addresses they are denied for resolved hostnames unless the
// policy lists them (SPEC.md).
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::ffff:0:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

func publicAddress(address netip.Addr) bool {
	if !address.IsGlobalUnicast() || address.IsPrivate() {
		return false
	}
	for _, prefix := range nonPublic {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

// specialPurpose reports whether every address in prefix is special-purpose
// (SPEC.md): the prefix lies within one nonPublic
// range or within one of the classifier ranges netip provides.
func specialPurpose(prefix netip.Prefix) bool {
	ranges := append([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("::/128"), netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
	}, nonPublic...)
	for _, r := range ranges {
		if r.Addr().Is4() == prefix.Addr().Is4() && r.Bits() <= prefix.Bits() && r.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

// selectRule returns the first rule permitting port and network. When none
// does, reason says why the closest candidate failed: "" when no rule
// matched the destination at all.
func selectRule(candidates []*rule, port uint16, network string) (selected *rule, reason string) {
	for _, r := range candidates {
		switch {
		case !r.ports.permits(port):
			if reason == "" {
				reason = "port-not-allowed"
			}
		case !r.transports.has(network):
			reason = "transport-not-allowed"
		default:
			return r, ""
		}
	}
	return nil, reason
}

// literalRule returns a literal rule covering address on port and network:
// a literal permission only admits the address as a resolution result for
// the same port and transport.
func (p *policy) literalRule(address netip.Addr, port uint16, network string) *rule {
	for _, r := range p.literals {
		if r.prefix.Contains(address) && r.ports.permits(port) && r.transports.has(network) {
			return r
		}
	}
	return nil
}

func (p *policy) excepted(address netip.Addr, port uint16) bool {
	for _, r := range p.exceptions {
		if r.prefix.Contains(address) && r.ports.permits(port) {
			return true
		}
	}
	return false
}

// verdict is the outcome of authorizing one destination.
type verdict struct {
	destination string // normalized host:port for the audit record
	addresses   []netip.Addr
	rule        string
	reason      string // "" when allowed
	status      int    // HTTP status for a non-empty reason
	err         error  // resolution failure
}

func (v verdict) deny(status int, reason string) verdict {
	v.status, v.reason = status, reason
	return v
}

// authorize applies the descriptor to a destination (SPEC.md)
// and returns the exact addresses the boundary may dial.
func (p *policy) authorize(ctx context.Context, host, port, network string) verdict {
	v := verdict{destination: net.JoinHostPort(host, port), status: 403}
	number, err := parsePort(port)
	if err != nil {
		return v.deny(400, "malformed-port")
	}
	if address, err := netip.ParseAddr(strings.ToLower(host)); err == nil {
		if address.Zone() != "" {
			return v.deny(403, "scoped-ip")
		}
		address = address.Unmap()
		v.destination = net.JoinHostPort(address.String(), port)
		var candidates []*rule
		for _, r := range p.literals {
			if r.prefix.Contains(address) {
				candidates = append(candidates, r)
			}
		}
		selected, reason := selectRule(candidates, number, network)
		switch {
		case selected != nil:
			v.addresses, v.rule = []netip.Addr{address}, selected.id
			return v
		case reason != "":
			return v.deny(403, reason)
		default:
			return v.deny(403, "ip-not-on-allowlist")
		}
	}
	name, ok := normalizeName(host)
	if !ok {
		return v.deny(400, "malformed-target")
	}
	v.destination = net.JoinHostPort(name, port)
	candidates := append([]*rule(nil), p.names[name]...)
	for _, s := range p.suffixes {
		if !strings.HasSuffix(name, "."+s.suffix) {
			continue
		}
		if s.depth > 0 && strings.Count(name[:len(name)-len(s.suffix)-1], ".")+1 > s.depth {
			continue
		}
		candidates = append(candidates, s.rule)
	}
	candidates = append(candidates, p.wildcard...)
	selected, reason := selectRule(candidates, number, network)
	switch {
	case selected != nil:
	case reason != "":
		return v.deny(403, reason)
	default:
		return v.deny(403, "not-on-allowlist")
	}
	v.rule = selected.id
	resolved := selected.resolve
	if resolved == nil {
		if resolved, err = lookupNetIP(ctx, "ip", name); err != nil {
			v.err = err
			return v
		}
	}
	for _, address := range resolved {
		address = address.Unmap()
		if address.Zone() != "" {
			continue
		}
		if listed(selected.resolve, address) || p.literalRule(address, number, network) != nil || p.excepted(address, number) || publicAddress(address) {
			v.addresses = append(v.addresses, address)
		}
	}
	if len(v.addresses) == 0 {
		return v.deny(403, "resolved-address-denied")
	}
	return v
}

func listed(addresses []netip.Addr, address netip.Addr) bool {
	for _, a := range addresses {
		if a == address {
			return true
		}
	}
	return false
}

// dnsVerdict is the outcome of authorizing and resolving one DNS query name.
type dnsVerdict struct {
	name      string
	addresses []netip.Addr
	rule      string
	reason    string // "" when allowed
	notFound  bool   // true when upstream DNS reported NXDOMAIN
	err       error
}

// authorizeDNS checks whether any policy rule allows hostname and resolves its
// permitted addresses without leaking unauthorized names to upstream DNS.
func (p *policy) authorizeDNS(ctx context.Context, host string) dnsVerdict {
	name, ok := normalizeName(host)
	if !ok {
		return dnsVerdict{name: host, reason: "malformed-target"}
	}
	v := dnsVerdict{name: name}
	candidates := append([]*rule(nil), p.names[name]...)
	for _, s := range p.suffixes {
		if !strings.HasSuffix(name, "."+s.suffix) {
			continue
		}
		if s.depth > 0 && strings.Count(name[:len(name)-len(s.suffix)-1], ".")+1 > s.depth {
			continue
		}
		candidates = append(candidates, s.rule)
	}
	candidates = append(candidates, p.wildcard...)
	if len(candidates) == 0 {
		v.reason = "not-on-allowlist"
		return v
	}
	selected := candidates[0]
	v.rule = selected.id

	resolved := selected.resolve
	if resolved == nil {
		var err error
		if resolved, err = lookupNetIP(ctx, "ip", name); err != nil {
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				v.notFound = true
				return v
			}
			v.err = err
			return v
		}
	}
	for _, address := range resolved {
		address = address.Unmap()
		if address.Zone() != "" {
			continue
		}
		if listed(selected.resolve, address) || p.anyLiteralOrException(address) || publicAddress(address) {
			v.addresses = append(v.addresses, address)
		}
	}
	if len(v.addresses) == 0 {
		v.reason = "resolved-address-denied"
		return v
	}
	return v
}

func (p *policy) anyLiteralOrException(address netip.Addr) bool {
	for _, r := range p.literals {
		if r.prefix.Contains(address) {
			return true
		}
	}
	for _, r := range p.exceptions {
		if r.prefix.Contains(address) {
			return true
		}
	}
	return false
}

// authorizeIdentity enforces policy.allowedNamespaces and
// policy.allowedServiceAccounts against the attested Agents-Net-Principal and
// Agents-Net-Attributes headers on s. When both lists are empty, every request
// is permitted.
func (p *policy) authorizeIdentity(s session) (string, bool) {
	needNS := len(p.allowedNamespaces) > 0
	needSA := len(p.allowedServiceAccounts) > 0
	if !needNS && !needSA {
		return "", true
	}
	if s.malformedIdentity {
		if needNS {
			return "namespace-not-allowed", false
		}
		return "service-account-not-allowed", false
	}
	var principalNS, principalSA string
	hasPrincipal := s.principal != ""
	if hasPrincipal {
		ns, sa, ok := parsePrincipalIdentity(s.principal)
		if !ok {
			if needNS {
				return "namespace-not-allowed", false
			}
			return "service-account-not-allowed", false
		}
		principalNS, principalSA = ns, sa
	}
	var (
		attrNS, attrSA   string
		hasAttrNS, hasSA bool
	)
	if s.attributes != "" {
		ns, pNS, sa, pSA, valid := parseAttributesIdentity(s.attributes)
		if !valid {
			if needNS {
				return "namespace-not-allowed", false
			}
			return "service-account-not-allowed", false
		}
		attrNS, hasAttrNS, attrSA, hasSA = ns, pNS, sa, pSA
	}
	var ns string
	switch {
	case hasPrincipal && hasAttrNS:
		if principalNS != attrNS {
			return "namespace-not-allowed", false
		}
		ns = principalNS
	case hasPrincipal:
		ns = principalNS
	case hasAttrNS:
		ns = attrNS
	default:
		if needNS {
			return "namespace-not-allowed", false
		}
		return "service-account-not-allowed", false
	}
	if needNS {
		if _, allowed := p.allowedNamespaces[ns]; !allowed {
			return "namespace-not-allowed", false
		}
	}
	// If the mTLS client certificate carries a Kubernetes SPIFFE URI SAN
	// (spiffe://<trust-domain>/ns/<ns>/sa/<sa>), require any attested identity
	// headers to agree with the cryptographic SPIFFE workload identity.
	if peerNS, peerSA, isSPIFFE := parseSPIFFEIdentity(s.peer); isSPIFFE {
		if ns != peerNS {
			return "namespace-not-allowed", false
		}
		if hasPrincipal && principalSA != "" && principalSA != peerSA {
			return "service-account-not-allowed", false
		}
		if hasSA && attrSA != peerSA {
			return "service-account-not-allowed", false
		}
	}
	if needSA {
		var sa string
		hasPrincipalSA := principalSA != ""
		switch {
		case hasPrincipalSA && hasSA:
			if principalSA != attrSA {
				return "service-account-not-allowed", false
			}
			sa = principalSA
		case hasPrincipalSA:
			sa = principalSA
		case hasSA:
			sa = attrSA
		default:
			if _, peerSA, isSPIFFE := parseSPIFFEIdentity(s.peer); isSPIFFE {
				sa = peerSA
			} else {
				return "service-account-not-allowed", false
			}
		}
		if _, allowed := p.allowedServiceAccounts[ns+"/"+sa]; !allowed {
			return "service-account-not-allowed", false
		}
	}
	return "", true
}

func parseSPIFFEIdentity(peer string) (ns, sa string, ok bool) {
	rest, hasPrefix := strings.CutPrefix(peer, "spiffe://")
	if !hasPrefix {
		return "", "", false
	}
	_, path, found := strings.Cut(rest, "/")
	if !found {
		return "", "", false
	}
	parts := strings.Split(path, "/")
	if len(parts) != 4 || parts[0] != "ns" || parts[2] != "sa" {
		return "", "", false
	}
	if !isValidK8sNamespace(parts[1]) || !isValidK8sServiceAccount(parts[3]) {
		return "", "", false
	}
	return parts[1], parts[3], true
}

// isValidK8sNamespace validates a Kubernetes DNS-1123 namespace label.
func isValidK8sNamespace(ns string) bool {
	if len(ns) == 0 || len(ns) > 63 {
		return false
	}
	for i := range len(ns) {
		c := ns[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
		if !ok || ((i == 0 || i == len(ns)-1) && c == '-') {
			return false
		}
	}
	return true
}

// isValidK8sServiceAccount validates a Kubernetes DNS-1123 subdomain name used
// by ServiceAccounts (up to 253 bytes of dot-separated DNS-1123 labels).
func isValidK8sServiceAccount(sa string) bool {
	if len(sa) == 0 || len(sa) > 253 {
		return false
	}
	for label := range strings.SplitSeq(sa, ".") {
		if !isValidK8sNamespace(label) {
			return false
		}
	}
	return true
}

// parsePrincipalIdentity extracts (<ns>, <sa>) from k8s://<ns>/<sa>/<pod> (or
// (<ns>, "") from k8s://<ns>/<pod> when ServiceAccount is absent).
func parsePrincipalIdentity(principal string) (string, string, bool) {
	rest, ok := strings.CutPrefix(principal, "k8s://")
	if !ok {
		return "", "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || len(parts) > 3 {
		return "", "", false
	}
	ns := parts[0]
	if !isValidK8sNamespace(ns) {
		return "", "", false
	}
	for _, seg := range parts[1:] {
		if seg == "" {
			return "", "", false
		}
		for i := range len(seg) {
			c := seg[i]
			if c <= 0x20 || c >= 0x7f || c == '?' || c == '#' || c == '@' {
				return "", "", false
			}
		}
	}
	if len(parts) == 3 {
		sa := parts[1]
		if !isValidK8sServiceAccount(sa) {
			return "", "", false
		}
		return ns, sa, true
	}
	return ns, "", true
}

// parseAttributesIdentity parses an RFC 8941 Structured Fields dictionary and
// extracts the quoted string values of the "ns" and "sa" members. It rejects
// malformed syntax, duplicate "ns"/"sa" keys, non-string values, and invalid
// Kubernetes names so quoted commas inside other attributes cannot spoof them.
func parseAttributesIdentity(attrs string) (ns string, hasNS bool, sa string, hasSA bool, valid bool) {
	i := 0
	n := len(attrs)
	skipOWS := func() {
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t') {
			i++
		}
	}
	parseKey := func() (string, bool) {
		start := i
		if i >= n {
			return "", false
		}
		c := attrs[i]
		if !((c >= 'a' && c <= 'z') || c == '*') {
			return "", false
		}
		i++
		for i < n {
			c = attrs[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '*' {
				i++
				continue
			}
			break
		}
		return attrs[start:i], true
	}
	parseQuotedString := func() (string, bool) {
		if i >= n || attrs[i] != '"' {
			return "", false
		}
		i++
		var b strings.Builder
		for i < n {
			c := attrs[i]
			if c == '"' {
				i++
				return b.String(), true
			}
			if c == '\\' {
				i++
				if i >= n || (attrs[i] != '"' && attrs[i] != '\\') {
					return "", false
				}
				b.WriteByte(attrs[i])
				i++
				continue
			}
			if c < 0x20 || c >= 0x7f {
				return "", false
			}
			b.WriteByte(c)
			i++
		}
		return "", false
	}
	skipBareItem := func() bool {
		if i >= n {
			return false
		}
		if attrs[i] == '"' {
			_, ok := parseQuotedString()
			return ok
		}
		start := i
		for i < n {
			c := attrs[i]
			if c == ',' || c == ';' || c == ' ' || c == '\t' || c == ')' {
				break
			}
			if c < 0x20 || c >= 0x7f {
				return false
			}
			i++
		}
		return i > start
	}
	skipParams := func() bool {
		for i < n && attrs[i] == ';' {
			i++
			skipOWS()
			if _, ok := parseKey(); !ok {
				return false
			}
			if i < n && attrs[i] == '=' {
				i++
				if !skipBareItem() {
					return false
				}
			}
		}
		return true
	}
	skipInnerList := func() bool {
		if i >= n || attrs[i] != '(' {
			return false
		}
		i++
		for {
			skipOWS()
			if i >= n {
				return false
			}
			if attrs[i] == ')' {
				i++
				return true
			}
			if !skipBareItem() || !skipParams() {
				return false
			}
			if i < n && attrs[i] != ' ' && attrs[i] != ')' {
				return false
			}
		}
	}

	skipOWS()
	if i == n {
		return "", false, "", false, false
	}
	for {
		key, ok := parseKey()
		if !ok {
			return "", false, "", false, false
		}
		var (
			val      string
			isString bool
		)
		if i < n && attrs[i] == '=' {
			i++
			if i >= n {
				return "", false, "", false, false
			}
			switch attrs[i] {
			case '"':
				val, ok = parseQuotedString()
				if !ok {
					return "", false, "", false, false
				}
				isString = true
			case '(':
				if !skipInnerList() {
					return "", false, "", false, false
				}
			default:
				if !skipBareItem() {
					return "", false, "", false, false
				}
			}
		}
		if !skipParams() {
			return "", false, "", false, false
		}
		if key == "ns" {
			if hasNS || !isString || !isValidK8sNamespace(val) {
				return "", false, "", false, false
			}
			ns = val
			hasNS = true
		}
		if key == "sa" {
			if hasSA || !isString || !isValidK8sServiceAccount(val) {
				return "", false, "", false, false
			}
			sa = val
			hasSA = true
		}
		skipOWS()
		if i == n {
			return ns, hasNS, sa, hasSA, true
		}
		if attrs[i] != ',' {
			return "", false, "", false, false
		}
		i++
		skipOWS()
		if i == n {
			return "", false, "", false, false
		}
	}
}

// authorize applies the current policy to a TCP destination and reports
// the dialable addresses, the reason token of a denial, or a resolution
// error. It is the entry point tests and fuzzers exercise.
func authorize(ctx context.Context, host, port string) ([]netip.Addr, string, error) {
	p := current.Load()
	if p == nil {
		return nil, "policy-unavailable", nil
	}
	v := p.authorize(ctx, host, port, "tcp")
	return v.addresses, v.reason, v.err
}
