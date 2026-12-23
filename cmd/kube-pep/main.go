// Command kube-pep is the reference Policy Enforcement Point (PEP): CONNECT
// for TCP, connect-udp (RFC 9298) for UDP, and DoH (RFC 8484) for DNS,
// applying a deny-by-default policy descriptor on destination names, addresses,
// ports, and transports, with one JSON audit record per decision.
// Hostnames are resolved by the boundary and only public or explicitly
// listed resolved addresses are dialed, so an allowed name cannot reach
// loopback, private, link-local, or metadata addresses. Failures carry an
// RFC 9209 Proxy-Status field with the reason token.
// -h2 switches from HTTP/1.1 (one connection per flow) to a single
// multiplexed HTTP/2 session (HBONE-shaped): TCP flows are CONNECT streams,
// UDP sessions are extended CONNECT streams, and DoH queries are POST /dns-query
// streams on the same session.
//
// It pairs with kube-net-driver and kube-tun2connect, and is curl-testable
// alone (curl uses CONNECT through an HTTP proxy):
//
//	kube-pep -listen tcp://127.0.0.1:8080 -policy policy.json
//	curl --proxy http://127.0.0.1:8080 https://example.com
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"

	"github.com/aojea/agents.net/pkg/tun2connect"
)

const (
	dialTimeout       = 15 * time.Second
	perAttemptTimeout = 10 * time.Second
	maxDialCandidates = 8
	masqueUDPPrefix   = "/.well-known/masque/udp/"
	dohPath           = "/dns-query"
	dohMediaType      = "application/dns-message"
	maxDoHBodyBytes   = 64 * 1024

	// RFC 8914 Extended DNS Error option code and INFO-CODE 15 ("Blocked").
	edns0OptionCodeEDE uint16 = 15
	edeCodeBlocked     uint16 = 15

	headerPrincipal  = "Agents-Net-Principal"
	headerGeneration = "Agents-Net-Generation"
	headerAttributes = "Agents-Net-Attributes"
)

// atomicDuration is a timeout that tests change while handlers from an
// earlier test may still be running.
type atomicDuration struct{ ns atomic.Int64 }

func newDuration(d time.Duration) *atomicDuration {
	v := &atomicDuration{}
	v.Store(d)
	return v
}

func (d *atomicDuration) Load() time.Duration   { return time.Duration(d.ns.Load()) }
func (d *atomicDuration) Store(v time.Duration) { d.ns.Store(int64(v)) }

// headTimeout bounds how long a client may take to send a request head.
var headTimeout = newDuration(dialTimeout)

// idleTimeout closes a tunnel that has carried no data in either
// direction for this long; zero disables the check.
var idleTimeout = newDuration(time.Hour)

type fileStamp struct {
	mtime time.Time
	size  int64
	ino   uint64
}

func stampFromFileInfo(info os.FileInfo) fileStamp {
	st := fileStamp{mtime: info.ModTime(), size: info.Size()}
	if sys, ok := info.Sys().(*syscall.Stat_t); ok && sys != nil {
		st.ino = sys.Ino
	}
	return st
}

// aeadTLS12CipherSuites restricts TLS 1.2 to forward-secret AEAD suites;
// Go always negotiates TLS 1.3 suites automatically when supported by peers.
func aeadTLS12CipherSuites() []uint16 {
	return []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}
}

func parseAllowedClientSANs(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	var allowed []string
	for entry := range strings.SplitSeq(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry != "" {
			allowed = append(allowed, entry)
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("-tls-allowed-client-san contains no valid identities")
	}
	return allowed, nil
}

// verifyAllowedClientSAN enforces client certificate SAN pinning (DNS SANs,
// URI/SPIFFE SANs, or CN fallback only when all SAN extensions are absent).
func verifyAllowedClientSAN(allowed []string) func(tls.ConnectionState) error {
	allowedURIs := make(map[string]struct{})
	allowedNames := make(map[string]struct{})
	for _, entry := range allowed {
		if strings.Contains(entry, "://") {
			allowedURIs[entry] = struct{}{}
		} else {
			allowedNames[strings.ToLower(strings.TrimSuffix(entry, "."))] = struct{}{}
		}
	}
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("client certificate missing")
		}
		leaf := cs.PeerCertificates[0]
		hasSAN := len(leaf.URIs) > 0 || len(leaf.DNSNames) > 0 || len(leaf.IPAddresses) > 0 || len(leaf.EmailAddresses) > 0
		if hasSAN {
			for _, u := range leaf.URIs {
				if _, ok := allowedURIs[u.String()]; ok {
					return nil
				}
			}
			for _, dns := range leaf.DNSNames {
				if _, ok := allowedNames[strings.ToLower(strings.TrimSuffix(dns, "."))]; ok {
					return nil
				}
			}
		} else if cn := strings.TrimSpace(leaf.Subject.CommonName); cn != "" {
			if _, ok := allowedNames[strings.ToLower(strings.TrimSuffix(cn, "."))]; ok {
				return nil
			}
		}
		return fmt.Errorf("client certificate identity %q is not in -tls-allowed-client-san", peerIdentity(&cs))
	}
}

// boundaryTLSReloader hot-reloads the boundary server certificate, key, and
// optional client CA bundle whenever their mtime, size, or inode changes.
type boundaryTLSReloader struct {
	certPath     string
	keyPath      string
	clientCAPath string
	nextProtos   []string
	verifyConn   func(tls.ConnectionState) error

	mu        sync.Mutex
	cached    *tls.Config
	certStamp fileStamp
	keyStamp  fileStamp
	caStamp   fileStamp
}

func (r *boundaryTLSReloader) loadConfig() (*tls.Config, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	certInfo, err := os.Stat(r.certPath)
	if err != nil {
		return nil, fmt.Errorf("stat boundary certificate %q: %w", r.certPath, err)
	}
	keyInfo, err := os.Stat(r.keyPath)
	if err != nil {
		return nil, fmt.Errorf("stat boundary key %q: %w", r.keyPath, err)
	}
	cStamp := stampFromFileInfo(certInfo)
	kStamp := stampFromFileInfo(keyInfo)
	var caStamp fileStamp
	if r.clientCAPath != "" {
		caInfo, err := os.Stat(r.clientCAPath)
		if err != nil {
			return nil, fmt.Errorf("stat client CA %q: %w", r.clientCAPath, err)
		}
		caStamp = stampFromFileInfo(caInfo)
	}
	if r.cached != nil && cStamp == r.certStamp && kStamp == r.keyStamp && caStamp == r.caStamp {
		return r.cached, nil
	}

	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return nil, fmt.Errorf("load boundary certificate: %w", err)
	}
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CipherSuites:     aeadTLS12CipherSuites(),
		Certificates:     []tls.Certificate{cert},
		NextProtos:       slices.Clone(r.nextProtos),
		VerifyConnection: r.verifyConn,
	}
	if r.clientCAPath != "" {
		pemBytes, err := os.ReadFile(r.clientCAPath)
		if err != nil {
			return nil, fmt.Errorf("load client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no CA certificates in %s", r.clientCAPath)
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	r.cached = cfg
	r.certStamp = cStamp
	r.keyStamp = kStamp
	r.caStamp = caStamp
	return r.cached, nil
}

func (r *boundaryTLSReloader) getConfigForClient(_ *tls.ClientHelloInfo) (*tls.Config, error) {
	return r.loadConfig()
}

func boundaryTLSConfig(certPath, keyPath, clientCAPath, allowedClientSAN string, useH2 bool) (*tls.Config, error) {
	if certPath == "" && keyPath == "" && clientCAPath == "" && allowedClientSAN == "" {
		return nil, nil
	}
	if certPath == "" || keyPath == "" {
		return nil, errors.New("TLS requires both -tls-cert and -tls-key; -tls-client-ca and -tls-allowed-client-san cannot be used without them")
	}
	allowedSANs, err := parseAllowedClientSANs(allowedClientSAN)
	if err != nil {
		return nil, err
	}
	if len(allowedSANs) > 0 && clientCAPath == "" {
		return nil, errors.New("-tls-allowed-client-san requires -tls-client-ca")
	}
	nextProtos := []string{"http/1.1"}
	if useH2 {
		nextProtos = []string{"h2", "http/1.1"}
	}
	reloader := &boundaryTLSReloader{
		certPath:     certPath,
		keyPath:      keyPath,
		clientCAPath: clientCAPath,
		nextProtos:   nextProtos,
	}
	if len(allowedSANs) > 0 {
		reloader.verifyConn = verifyAllowedClientSAN(allowedSANs)
	}
	initial, err := reloader.loadConfig()
	if err != nil {
		return nil, err
	}
	cfg := initial.Clone()
	cfg.GetConfigForClient = reloader.getConfigForClient
	return cfg, nil
}

// auditRecord is one JSON line per decision (conformance/schema/audit.schema.json).
// Guest-supplied fields are JSON-encoded, so they cannot inject line
// breaks or additional fields.
type auditRecord struct {
	Time               string `json:"ts"`
	Listener           string `json:"listener,omitempty"`
	Sandbox            string `json:"sandbox,omitempty"`
	Generation         string `json:"generation,omitempty"`
	Policy             string `json:"policy,omitempty"`
	Wire               string `json:"wire,omitempty"`
	Transport          string `json:"transport,omitempty"`
	Destination        string `json:"destination,omitempty"`
	Address            string `json:"address,omitempty"`
	Peer               string `json:"peer,omitempty"`
	Principal          string `json:"principal,omitempty"`
	AttestedGeneration string `json:"attested_generation,omitempty"`
	Attributes         string `json:"attributes,omitempty"`
	Connection         string `json:"connection,omitempty"`
	Rule               string `json:"rule,omitempty"`
	Decision           string `json:"decision"`
	Reason             string `json:"reason,omitempty"`
}

var (
	auditMu  sync.Mutex
	auditOut io.Writer = os.Stdout
	// listenerName labels records with the listener the controller bound
	// this process to; identity and policy version come from the policy.
	listenerName string
)

func audit(r auditRecord) {
	r.Time = time.Now().UTC().Format(time.RFC3339Nano)
	r.Listener = listenerName
	if p := current.Load(); p != nil {
		r.Sandbox, r.Policy, r.Generation = p.sandbox, p.version, p.generation
	}
	line, err := json.Marshal(r)
	if err != nil {
		return
	}
	auditMu.Lock()
	defer auditMu.Unlock()
	auditOut.Write(append(line, '\n'))
}

// responder writes a non-tunnel response on either wire.
type responder interface {
	deny(status int, reason string)
}

// proxyStatus is the Proxy-Status field value for a refusal by this boundary.
func proxyStatus(reason string) string {
	return tun2connect.ProxyStatus("boundary", reason)
}

type h1Responder struct{ conn net.Conn }

func (r h1Responder) deny(status int, reason string) {
	// The connection ends after a refusal; a peer that never reads must
	// not hold the handler.
	r.conn.SetWriteDeadline(time.Now().Add(headTimeout.Load()))
	fmt.Fprintf(r.conn, "HTTP/1.1 %d %s\r\nProxy-Status: %s\r\nContent-Length: 0\r\n\r\n", status, http.StatusText(status), proxyStatus(reason))
}

type h2Responder struct{ w http.ResponseWriter }

func (r h2Responder) deny(status int, reason string) {
	r.w.Header().Set("Proxy-Status", proxyStatus(reason))
	r.w.WriteHeader(status)
}

// session labels every record of one accepted connection or HTTP/2
// stream: the channel-authenticated peer identity, per-request attested
// Agents-Net-* headers, and a boundary-local connection id for correlating requests.
type session struct {
	peer               string
	id                 string
	principal          string
	attestedGeneration string
	attributes         string
	malformedIdentity  bool
}

type headerValues interface {
	Values(string) []string
}

func (s session) withHeaders(h headerValues) session {
	if h == nil {
		return s
	}
	if vals := h.Values(headerPrincipal); len(vals) > 0 {
		if len(vals) > 1 {
			s.malformedIdentity = true
			s.principal = strings.Join(vals, ", ")
		} else {
			s.principal = strings.TrimSpace(vals[0])
			if s.principal == "" {
				s.malformedIdentity = true
			}
		}
	}
	if vals := h.Values(headerGeneration); len(vals) > 0 {
		if len(vals) == 1 {
			s.attestedGeneration = strings.TrimSpace(vals[0])
		} else {
			s.attestedGeneration = strings.Join(vals, ", ")
		}
	}
	if vals := h.Values(headerAttributes); len(vals) > 0 {
		trimmed := make([]string, 0, len(vals))
		for _, v := range vals {
			t := strings.TrimSpace(v)
			if t == "" {
				s.malformedIdentity = true
			}
			trimmed = append(trimmed, t)
		}
		s.attributes = strings.Join(trimmed, ", ")
	}
	return s
}

func (s session) record(wire, transport, destination string) auditRecord {
	return auditRecord{
		Wire:               wire,
		Transport:          transport,
		Destination:        destination,
		Peer:               s.peer,
		Principal:          s.principal,
		AttestedGeneration: s.attestedGeneration,
		Attributes:         s.attributes,
		Connection:         s.id,
	}
}

var connections atomic.Uint64

func newSession(peer string) session {
	return session{peer: peer, id: strconv.FormatUint(connections.Add(1), 10)}
}

// connectUpstream authorizes host:port and dials a checked address. It
// writes the refusal itself and returns nil when no tunnel may be opened.
func connectUpstream(ctx context.Context, r responder, wire, network, host, port string, s session) net.Conn {
	rec := s.record(wire, network, net.JoinHostPort(host, port))
	p := current.Load()
	if p == nil {
		rec.Decision, rec.Reason = "fail", "policy-unavailable"
		audit(rec)
		r.deny(http.StatusServiceUnavailable, "policy-unavailable")
		return nil
	}
	if reason, ok := p.authorizeIdentity(s); !ok {
		rec.Decision, rec.Reason = "block", reason
		audit(rec)
		r.deny(http.StatusForbidden, reason)
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	// features.udp false refuses every connect-udp request before rules.
	if network == "udp" && !p.udp {
		rec.Decision, rec.Reason = "block", "udp-disabled"
		audit(rec)
		r.deny(http.StatusForbidden, "udp-disabled")
		return nil
	}
	v := p.authorize(ctx, host, port, network)
	rec.Destination = v.destination
	switch {
	case v.reason != "":
		rec.Decision, rec.Reason = "block", v.reason
		audit(rec)
		r.deny(v.status, v.reason)
		return nil
	case v.err != nil:
		rec.Decision, rec.Reason = "fail", "resolve-failed"
		audit(rec)
		r.deny(http.StatusBadGateway, "resolve-failed")
		return nil
	}
	upstream, err := dialAuthorized(ctx, network, v.addresses, port)
	if err != nil {
		rec.Decision, rec.Reason = "fail", "dial-failed"
		audit(rec)
		r.deny(http.StatusBadGateway, "dial-failed")
		return nil
	}
	rec.Decision, rec.Address, rec.Rule = "allow", upstream.RemoteAddr().String(), v.rule
	audit(rec)
	return upstream
}

// dialAuthorized connects to the first reachable checked address without
// resolving the hostname again.
func dialAuthorized(ctx context.Context, network string, addresses []netip.Addr, port string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: perAttemptTimeout}
	return dialAuthorizedWith(ctx, dialer.DialContext, network, addresses, port)
}

func dialAuthorizedWith(
	ctx context.Context,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	network string,
	addresses []netip.Addr,
	port string,
) (net.Conn, error) {
	if len(addresses) > maxDialCandidates {
		addresses = addresses[:maxDialCandidates]
	}
	var err error
	for _, address := range addresses {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		var upstream net.Conn
		upstream, err = dialFn(ctx, network, net.JoinHostPort(address.String(), port))
		if err == nil {
			return upstream, nil
		}
	}
	if err == nil {
		return nil, errors.New("no addresses to dial")
	}
	return nil, err
}

// malformed records and refuses a request that never reached policy.
func malformed(r responder, wire, network, destination string, s session, reason string) {
	refuse(r, wire, network, destination, s, http.StatusBadRequest, reason)
}

// refuse records a block decision and writes the refusal.
func refuse(r responder, wire, network, destination string, s session, status int, reason string) {
	rec := s.record(wire, network, destination)
	rec.Decision, rec.Reason = "block", reason
	audit(rec)
	r.deny(status, reason)
}

type closeWriter interface{ CloseWrite() error }

type activityReader struct {
	io.Reader
	touch func()
}

func (a activityReader) Read(p []byte) (int, error) {
	n, err := a.Reader.Read(p)
	if n > 0 {
		a.touch()
	}
	return n, err
}

// idleWatch runs stop once no touch has occurred for idleTimeout, as
// configured when the tunnel starts. The returned cancel ends the watch
// and must be called exactly once.
func idleWatch(stop func()) (touch, cancel func()) {
	idle := idleTimeout.Load()
	if idle <= 0 {
		return func() {}, func() {}
	}
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		ticker := time.NewTicker(max(idle/4, time.Millisecond))
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if time.Since(time.Unix(0, last.Load())) >= idle {
					stop()
					return
				}
			}
		}
	}()
	return func() { last.Store(time.Now().UnixNano()) }, func() {
		close(done)
		<-exited
	}
}

// relay copies client<->upstream until upstream ends or the tunnel is
// idle. Client EOF is propagated to upstream as a half-close.
func relay(client io.ReadWriter, upstream net.Conn, closeClient func()) {
	touch, cancel := idleWatch(func() { upstream.Close(); closeClient() })
	defer cancel()
	go func() {
		io.Copy(upstream, activityReader{client, touch})
		if cw, ok := upstream.(closeWriter); ok {
			cw.CloseWrite()
		} else {
			upstream.Close()
		}
	}()
	io.Copy(client, activityReader{upstream, touch})
}

func handleConnect(conn net.Conn, br *bufio.Reader, h *head, s session) {
	host, port, reason := connectTarget(h)
	if reason != "" {
		malformed(h1Responder{conn}, "h1", "tcp", h.target, s, reason)
		return
	}
	upstream := connectUpstream(context.Background(), h1Responder{conn}, "h1", "tcp", host, port, s)
	if upstream == nil {
		return
	}
	defer upstream.Close()
	io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
	// br first: it may hold bytes the client sent after the request head.
	relay(struct {
		io.Reader
		io.Writer
	}{br, conn}, upstream, func() { conn.Close() })
}

func handleConnectUDP(conn net.Conn, br *bufio.Reader, h *head, s session) {
	path, ok := upgradeTarget(h)
	if !ok {
		malformed(h1Responder{conn}, "h1", "udp", h.target, s, "malformed-upgrade")
		return
	}
	if !capsuleProtocolValid(h.header.Values("Capsule-Protocol")) {
		malformed(h1Responder{conn}, "h1", "udp", h.target, s, "missing-capsule-protocol")
		return
	}
	host, port, ok := masqueTarget(path)
	if !ok {
		malformed(h1Responder{conn}, "h1", "udp", h.target, s, "malformed-template")
		return
	}
	upstream := connectUpstream(context.Background(), h1Responder{conn}, "h1", "udp", host, port, s)
	if upstream == nil {
		return
	}
	defer upstream.Close()
	io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n")
	pumpUDP(tun2connect.NewCapsuleStream(struct {
		io.Reader
		io.Writer
	}{br, conn}), upstream, func() { conn.Close() })
}

// maxHeadBytes bounds an HTTP/1.x request head. The limit is lifted for
// tunnel data once the head has been parsed.
const maxHeadBytes = 64 << 10

// headError is a request head the boundary refuses with an HTTP status.
type headError struct {
	status int
	reason string
}

func (e *headError) Error() string { return e.reason }

// boundedReader caps the bytes read while remaining is non-negative.
type boundedReader struct {
	r         io.Reader
	remaining int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.remaining < 0 {
		return b.r.Read(p)
	}
	if b.remaining == 0 {
		return 0, &headError{http.StatusRequestHeaderFieldsTooLarge, "head-too-large"}
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.r.Read(p)
	b.remaining -= int64(n)
	return n, err
}

// head is a parsed HTTP/1.x request head. It is parsed here rather than
// with http.ReadRequest because that reader discards the Host field,
// which Section 4.5 requires comparing against the CONNECT authority.
type head struct {
	method, target string
	major, minor   int
	header         textproto.MIMEHeader
}

// readHead parses the request line and header block. It rejects a
// request line without exactly three single-space-separated fields, a
// non-token method, an HTTP version other than 1.x, and more than one
// Host field. Content-Length and Transfer-Encoding are ignored on CONNECT
// (RFC 9110 Section 9.3.6): bytes after the head are tunnel data.
func readHead(br *bufio.Reader) (*head, error) {
	tp := textproto.NewReader(br)
	line, err := tp.ReadLine()
	if err != nil {
		return nil, err
	}
	method, rest, found := strings.Cut(line, " ")
	target, proto, foundProto := strings.Cut(rest, " ")
	if !found || !foundProto || target == "" || strings.Contains(proto, " ") || !httpguts.ValidHeaderFieldName(method) {
		return nil, &headError{http.StatusBadRequest, "malformed-request-line"}
	}
	major, minor, ok := http.ParseHTTPVersion(proto)
	if !ok || major != 1 {
		return nil, &headError{http.StatusHTTPVersionNotSupported, "unsupported-version"}
	}
	header, err := tp.ReadMIMEHeader()
	if err != nil {
		var he *headError
		if errors.As(err, &he) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, err
		}
		return nil, &headError{http.StatusBadRequest, "malformed-header"}
	}
	if len(header.Values("Host")) > 1 {
		return nil, &headError{http.StatusBadRequest, "duplicate-host"}
	}
	// textproto tolerates whitespace before the colon (go.dev/issue/34540);
	// RFC 9112 Section 5.1 requires rejecting it.
	for key := range header {
		if !httpguts.ValidHeaderFieldName(key) {
			return nil, &headError{http.StatusBadRequest, "malformed-header"}
		}
	}
	if minor >= 1 && len(header.Values("Host")) == 0 {
		return nil, &headError{http.StatusBadRequest, "missing-host"}
	}
	return &head{method: method, target: target, major: major, minor: minor, header: header}, nil
}

// connectTarget validates an authority-form CONNECT target: a host and an
// explicit numeric port, no userinfo, path, or query, and a Host field
// (when present) naming the same destination.
func connectTarget(h *head) (host, port, reason string) {
	if !httpguts.ValidHostHeader(h.target) {
		return "", "", "malformed-target"
	}
	host, port, err := net.SplitHostPort(h.target)
	if err != nil || host == "" {
		return "", "", "malformed-target"
	}
	if _, err := parsePort(port); err != nil {
		return "", "", "malformed-port"
	}
	if hostVals := h.header.Values("Host"); len(hostVals) == 1 {
		hostField := strings.TrimSpace(hostVals[0])
		if hostField == "" {
			return "", "", "missing-host"
		}
		if !sameAuthority(hostField, h.target) {
			return "", "", "authority-mismatch"
		}
	}
	return host, port, ""
}

// sameAuthority compares two host:port authorities after normalizing
// case, a trailing DNS dot, and IP address text.
func sameAuthority(a, b string) bool {
	hostA, portA, errA := net.SplitHostPort(a)
	hostB, portB, errB := net.SplitHostPort(b)
	if errA != nil || errB != nil || portA != portB {
		return false
	}
	if addrA, err := netip.ParseAddr(hostA); err == nil {
		addrB, err := netip.ParseAddr(hostB)
		return err == nil && addrA == addrB
	}
	return strings.EqualFold(strings.TrimSuffix(hostA, "."), strings.TrimSuffix(hostB, "."))
}

// upgradeTarget accepts a connect-udp upgrade (RFC 9298 Section 3.1) in
// origin or absolute form and returns its raw (percent-encoded) path without
// decoding it, rejecting queries and fragments.
func upgradeTarget(h *head) (path string, ok bool) {
	if !httpguts.HeaderValuesContainsToken(h.header.Values("Connection"), "Upgrade") ||
		!httpguts.HeaderValuesContainsToken(h.header.Values("Upgrade"), "connect-udp") {
		return "", false
	}
	if strings.ContainsAny(h.target, "?#") {
		return "", false
	}
	if strings.HasPrefix(h.target, "/") {
		return h.target, true
	}
	u, err := url.ParseRequestURI(h.target)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	return u.EscapedPath(), true
}

func isUpgrade(h *head) bool {
	return httpguts.HeaderValuesContainsToken(h.header.Values("Upgrade"), "connect-udp")
}

// capsuleProtocolValid checks RFC 9297/9298 Capsule-Protocol: ?1.
func capsuleProtocolValid(values []string) bool {
	if len(values) != 1 {
		return false
	}
	v := strings.TrimSpace(values[0])
	return v == "?1" || strings.HasPrefix(v, "?1;")
}

// masqueTarget parses the raw (escaped) connect-udp URI template
// /.well-known/masque/udp/{host}/{port}/ with exact prefix and single trailing
// slash, performing exactly one url.PathUnescape on the host segment.
func masqueTarget(escapedPath string) (host, port string, ok bool) {
	if strings.ContainsAny(escapedPath, "?#") {
		return "", "", false
	}
	if !strings.HasPrefix(escapedPath, masqueUDPPrefix) || !strings.HasSuffix(escapedPath, "/") {
		return "", "", false
	}
	rest := strings.TrimSuffix(strings.TrimPrefix(escapedPath, masqueUDPPrefix), "/")
	rawHost, rawPort, found := strings.Cut(rest, "/")
	if !found || rawHost == "" || rawPort == "" || strings.Contains(rawPort, "/") {
		return "", "", false
	}
	if strings.Contains(rawPort, "%") {
		return "", "", false
	}
	if _, err := parsePort(rawPort); err != nil {
		return "", "", false
	}
	host, err := url.PathUnescape(rawHost)
	if err != nil || host == "" || strings.ContainsAny(host, "/?#") {
		return "", "", false
	}
	return host, rawPort, true
}

func pumpUDP(cs *tun2connect.CapsuleStream, upstream net.Conn, closeClient func()) {
	touch, cancel := idleWatch(func() { upstream.Close(); closeClient() })
	defer cancel()
	go func() {
		defer upstream.Close()
		for {
			p, err := cs.ReadDatagram()
			if err != nil {
				return
			}
			touch()
			if _, err := upstream.Write(p); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, err := upstream.Read(buf)
		if err != nil {
			return
		}
		touch()
		if cs.WriteDatagram(buf[:n]) != nil {
			return
		}
	}
}

func serve(conn net.Conn) {
	defer conn.Close()
	peer, err := sessionPeer(conn)
	if err != nil {
		audit(auditRecord{Wire: "h1", Decision: "fail", Reason: "tls-failed"})
		return
	}
	s := newSession(peer)
	// Bound the request head in time and bytes so a stalled or oversized
	// head cannot hold the handler or its memory.
	conn.SetReadDeadline(time.Now().Add(headTimeout.Load()))
	limiter := &boundedReader{r: conn, remaining: maxHeadBytes}
	br := bufio.NewReader(limiter)
	h, err := readHead(br)
	if err != nil {
		var he *headError
		if errors.As(err, &he) {
			audit(auditRecord{Wire: "h1", Peer: s.peer, Connection: s.id, Decision: "block", Reason: he.reason})
			h1Responder{conn}.deny(he.status, he.reason)
		}
		return
	}
	conn.SetReadDeadline(time.Time{})
	limiter.remaining = -1
	s = s.withHeaders(h.header)
	switch {
	case h.method == http.MethodConnect:
		handleConnect(conn, br, h, s)
	case h.method == http.MethodGet && isUpgrade(h):
		handleConnectUDP(conn, br, h, s)
	case h.method == http.MethodPost && isDoHRequest(h.target, h.header.Get("Content-Type")):
		handleDoHH1(conn, br, h, s)
	default:
		refuse(h1Responder{conn}, "h1", "", "", s, http.StatusMethodNotAllowed, "connect-only")
	}
}

func isDoHRequest(target, contentType string) bool {
	if target != dohPath {
		return false
	}
	mediaType, _, _ := strings.Cut(contentType, ";")
	return strings.EqualFold(strings.TrimSpace(mediaType), dohMediaType)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func handleDoHH1(conn net.Conn, br *bufio.Reader, h *head, s session) {
	p := current.Load()
	if p == nil {
		rec := s.record("h1", "dns", dohPath)
		rec.Decision, rec.Reason = "fail", "policy-unavailable"
		audit(rec)
		h1Responder{conn}.deny(http.StatusServiceUnavailable, "policy-unavailable")
		return
	}
	if reason, ok := p.authorizeIdentity(s); !ok {
		refuse(h1Responder{conn}, "h1", "dns", dohPath, s, http.StatusForbidden, reason)
		return
	}
	if !p.doh {
		refuse(h1Responder{conn}, "h1", "dns", dohPath, s, http.StatusMethodNotAllowed, "doh-disabled")
		return
	}
	if len(h.header.Values("Transfer-Encoding")) > 0 {
		malformed(h1Responder{conn}, "h1", "dns", dohPath, s, "unsupported-transfer-encoding")
		return
	}
	clVals := h.header.Values("Content-Length")
	if len(clVals) != 1 {
		malformed(h1Responder{conn}, "h1", "dns", dohPath, s, "malformed-doh-length")
		return
	}
	clStr := strings.TrimSpace(clVals[0])
	if !allDigits(clStr) {
		malformed(h1Responder{conn}, "h1", "dns", dohPath, s, "malformed-doh-length")
		return
	}
	n, err := strconv.Atoi(clStr)
	if err != nil || n <= 0 || n > maxDoHBodyBytes {
		malformed(h1Responder{conn}, "h1", "dns", dohPath, s, "malformed-doh-length")
		return
	}
	conn.SetReadDeadline(time.Now().Add(headTimeout.Load()))
	query := make([]byte, n)
	if _, err := io.ReadFull(br, query); err != nil {
		return
	}
	conn.SetReadDeadline(time.Time{})

	reply, status, reason := resolveDoHQuery(context.Background(), p, "h1", query, s)
	if status != http.StatusOK {
		h1Responder{conn}.deny(status, reason)
		return
	}
	conn.SetWriteDeadline(time.Now().Add(headTimeout.Load()))
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", dohMediaType, len(reply))
	_, _ = conn.Write(reply)
}

func handleDoHH2(w http.ResponseWriter, r *http.Request, s session) {
	p := current.Load()
	if p == nil {
		rec := s.record("h2", "dns", dohPath)
		rec.Decision, rec.Reason = "fail", "policy-unavailable"
		audit(rec)
		h2Responder{w}.deny(http.StatusServiceUnavailable, "policy-unavailable")
		return
	}
	if reason, ok := p.authorizeIdentity(s); !ok {
		refuse(h2Responder{w}, "h2", "dns", dohPath, s, http.StatusForbidden, reason)
		return
	}
	if !p.doh {
		refuse(h2Responder{w}, "h2", "dns", dohPath, s, http.StatusMethodNotAllowed, "doh-disabled")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(headTimeout.Load()))
	query, err := io.ReadAll(io.LimitReader(r.Body, maxDoHBodyBytes+1))
	_ = rc.SetReadDeadline(time.Time{})
	if err != nil || len(query) == 0 || len(query) > maxDoHBodyBytes {
		malformed(h2Responder{w}, "h2", "dns", dohPath, s, "malformed-doh-body")
		return
	}
	reply, status, reason := resolveDoHQuery(r.Context(), p, "h2", query, s)
	if status != http.StatusOK {
		h2Responder{w}.deny(status, reason)
		return
	}
	w.Header().Set("Content-Type", dohMediaType)
	w.Header().Set("Content-Length", strconv.Itoa(len(reply)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(reply)
}

// resolveDoHQuery enforces the boundary policy on one RFC 1035 wire DNS query.
// Policy-denied names return NXDOMAIN with a zero-TTL SOA record and RFC 8914
// Extended DNS Error 15 (Blocked) without querying upstream DNS, so stub
// resolvers advance cleanly across search lists without negative caching or
// DNS exfiltration.
func resolveDoHQuery(ctx context.Context, p *policy, wire string, query []byte, s session) ([]byte, int, string) {
	var qp dnsmessage.Parser
	qhdr, err := qp.Start(query)
	if err != nil {
		rec := s.record(wire, "dns", dohPath)
		rec.Decision, rec.Reason = "block", "malformed-dns-query"
		audit(rec)
		return nil, http.StatusBadRequest, "malformed-dns-query"
	}
	if qhdr.Response || qhdr.OpCode != 0 {
		rec := s.record(wire, "dns", dohPath)
		rec.Decision, rec.Reason = "block", "malformed-dns-query"
		audit(rec)
		reply, err := buildDoHWireError(qhdr, dnsmessage.RCodeFormatError)
		if err != nil {
			return nil, http.StatusInternalServerError, "encode-dns-failed"
		}
		return reply, http.StatusOK, ""
	}
	q, err := qp.Question()
	if err != nil {
		rec := s.record(wire, "dns", dohPath)
		rec.Decision, rec.Reason = "block", "malformed-dns-query"
		audit(rec)
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			reply, encErr := buildDoHWireError(qhdr, dnsmessage.RCodeFormatError)
			if encErr != nil {
				return nil, http.StatusInternalServerError, "encode-dns-failed"
			}
			return reply, http.StatusOK, ""
		}
		return nil, http.StatusBadRequest, "malformed-dns-query"
	}
	if _, extraErr := qp.Question(); !errors.Is(extraErr, dnsmessage.ErrSectionDone) {
		rec := s.record(wire, "dns", dohPath)
		rec.Decision, rec.Reason = "block", "malformed-dns-query"
		audit(rec)
		reply, encErr := buildDoHWireError(qhdr, dnsmessage.RCodeFormatError)
		if encErr != nil {
			return nil, http.StatusInternalServerError, "encode-dns-failed"
		}
		return reply, http.StatusOK, ""
	}
	if q.Class != dnsmessage.ClassINET || (q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA) {
		rec := s.record(wire, "dns", q.Name.String())
		rec.Decision, rec.Reason = "block", "dns-query-refused"
		audit(rec)
		reply, encErr := buildDoHWireResponse(qhdr, q, dnsmessage.RCodeRefused, nil, false)
		if encErr != nil {
			return nil, http.StatusInternalServerError, "encode-dns-failed"
		}
		return reply, http.StatusOK, ""
	}

	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	v := p.authorizeDNS(ctx, q.Name.String())
	rec := s.record(wire, "dns", v.name)
	rec.Rule = v.rule

	var rcode dnsmessage.RCode
	var addrs []netip.Addr
	var blocked bool
	switch {
	case v.reason != "":
		rec.Decision, rec.Reason = "block", v.reason
		audit(rec)
		rcode = dnsmessage.RCodeNameError
		blocked = true
	case v.notFound:
		rec.Decision, rec.Reason = "allow", "nxdomain"
		audit(rec)
		rcode = dnsmessage.RCodeNameError
	case v.err != nil:
		rec.Decision, rec.Reason = "fail", "resolve-failed"
		audit(rec)
		rcode = dnsmessage.RCodeServerFailure
	default:
		rec.Decision = "allow"
		if len(v.addresses) > 0 {
			rec.Address = v.addresses[0].String()
		}
		audit(rec)
		rcode = dnsmessage.RCodeSuccess
		addrs = v.addresses
	}

	reply, err := buildDoHWireResponse(qhdr, q, rcode, addrs, blocked)
	if err != nil {
		return nil, http.StatusInternalServerError, "encode-dns-failed"
	}
	return reply, http.StatusOK, ""
}

func buildDoHWireError(qhdr dnsmessage.Header, rcode dnsmessage.RCode) ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 0, 64), dnsmessage.Header{
		ID:                 qhdr.ID,
		Response:           true,
		OpCode:             qhdr.OpCode,
		RecursionDesired:   qhdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	return b.Finish()
}

func buildDoHWireResponse(qhdr dnsmessage.Header, q dnsmessage.Question, rcode dnsmessage.RCode, addrs []netip.Addr, blocked bool) ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 0, 512), dnsmessage.Header{
		ID:                 qhdr.ID,
		Response:           true,
		OpCode:             qhdr.OpCode,
		RecursionDesired:   qhdr.RecursionDesired,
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
	if rcode == dnsmessage.RCodeSuccess && q.Class == dnsmessage.ClassINET && (q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeAAAA) {
		var matched []netip.Addr
		for _, a := range addrs {
			if (q.Type == dnsmessage.TypeA && a.Is4()) || (q.Type == dnsmessage.TypeAAAA && a.Is6()) {
				matched = append(matched, a)
			}
		}
		if len(matched) > 0 {
			if err := b.StartAnswers(); err != nil {
				return nil, err
			}
			rh := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 30}
			for _, a := range matched {
				if q.Type == dnsmessage.TypeA {
					if err := b.AResource(rh, dnsmessage.AResource{A: a.As4()}); err != nil {
						return nil, err
					}
				} else {
					if err := b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: a.As16()}); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	if blocked {
		if err := b.StartAuthorities(); err != nil {
			return nil, err
		}
		soaHdr := dnsmessage.ResourceHeader{
			Name:  dnsmessage.MustNewName("."),
			Type:  dnsmessage.TypeSOA,
			Class: dnsmessage.ClassINET,
			TTL:   0,
		}
		if err := b.SOAResource(soaHdr, dnsmessage.SOAResource{
			NS:     dnsmessage.MustNewName("blocked.agents.net."),
			MBox:   dnsmessage.MustNewName("hostmaster.agents.net."),
			Serial: 1,
			MinTTL: 0,
		}); err != nil {
			return nil, err
		}
		if err := b.StartAdditionals(); err != nil {
			return nil, err
		}
		var optHdr dnsmessage.ResourceHeader
		if err := optHdr.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
			return nil, err
		}
		if err := b.OPTResource(optHdr, dnsmessage.OPTResource{
			Options: []dnsmessage.Option{{
				Code: edns0OptionCodeEDE,
				Data: binary.BigEndian.AppendUint16(nil, edeCodeBlocked),
			}},
		}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

// flushWriter flushes each write so tunneled bytes are not buffered
// behind the h2 frame scheduler.
type flushWriter struct {
	w http.ResponseWriter
	f http.Flusher
}

func (fw flushWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	if err == nil {
		fw.f.Flush()
	}
	return n, err
}

// peerIdentity is whatever the client certificate asserts, PKI-agnostic:
// first URI SAN (SPIFFE in a mesh, but any scheme), else first DNS SAN,
// else the CN. Empty without mTLS.
func peerIdentity(cs *tls.ConnectionState) string {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return ""
	}
	leaf := cs.PeerCertificates[0]
	if len(leaf.URIs) > 0 {
		return leaf.URIs[0].String()
	}
	if len(leaf.DNSNames) > 0 {
		return leaf.DNSNames[0]
	}
	return leaf.Subject.CommonName
}

// sessionPeer extracts the mTLS identity at session level: CONNECT
// streams carry no :scheme, so x/net never populates r.TLS for them.
func sessionPeer(conn net.Conn) (string, error) {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return "", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		return "", err
	}
	cs := tc.ConnectionState()
	return peerIdentity(&cs), nil
}

// serveH2 handles one stream of the multiplexed session: CONNECT is a
// TCP tunnel, extended CONNECT (:protocol connect-udp) a UDP session.
// s carries the session's mTLS identity (audit-only) and connection id.
func serveH2(s session) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reqSession := s.withHeaders(r.Header)
		if p := current.Load(); p != nil && !p.h2 {
			refuse(h2Responder{w}, "h2", "", "", reqSession, http.StatusForbidden, "h2-disabled")
			return
		}
		if r.Host != "" && !httpguts.ValidHostHeader(r.Host) {
			malformed(h2Responder{w}, "h2", "", r.Host, reqSession, "malformed-target")
			return
		}
		if r.Method == http.MethodPost && r.URL.RawQuery == "" && !r.URL.ForceQuery && r.URL.Fragment == "" && isDoHRequest(r.URL.Path, r.Header.Get("Content-Type")) {
			handleDoHH2(w, r, reqSession)
			return
		}
		if r.Method != http.MethodConnect {
			refuse(h2Responder{w}, "h2", "", "", reqSession, http.StatusMethodNotAllowed, "connect-only")
			return
		}
		f, _ := w.(http.Flusher)
		rc := http.NewResponseController(w)
		abortH2Stream := func() {
			_ = rc.SetReadDeadline(time.Now())
			_ = rc.SetWriteDeadline(time.Now())
		}
		if proto := r.Header.Get(":protocol"); proto != "" {
			if proto != "connect-udp" {
				malformed(h2Responder{w}, "h2", "", r.URL.EscapedPath(), reqSession, "unsupported-protocol")
				return
			}
			if !capsuleProtocolValid(r.Header.Values("Capsule-Protocol")) {
				malformed(h2Responder{w}, "h2", "udp", r.URL.EscapedPath(), reqSession, "missing-capsule-protocol")
				return
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
				malformed(h2Responder{w}, "h2", "udp", r.URL.RequestURI(), reqSession, "malformed-template")
				return
			}
			escapedPath := r.URL.EscapedPath()
			host, port, ok := masqueTarget(escapedPath)
			if !ok {
				malformed(h2Responder{w}, "h2", "udp", escapedPath, reqSession, "malformed-template")
				return
			}
			upstream := connectUpstream(r.Context(), h2Responder{w}, "h2", "udp", host, port, reqSession)
			if upstream == nil {
				return
			}
			defer upstream.Close()
			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)
			f.Flush()
			pumpUDP(tun2connect.NewCapsuleStream(struct {
				io.Reader
				io.Writer
			}{r.Body, flushWriter{w, f}}), upstream, abortH2Stream)
			return
		}

		if !httpguts.ValidHostHeader(r.Host) {
			malformed(h2Responder{w}, "h2", "tcp", r.Host, reqSession, "malformed-target")
			return
		}
		host, port, err := net.SplitHostPort(r.Host)
		if err != nil || host == "" {
			malformed(h2Responder{w}, "h2", "tcp", r.Host, reqSession, "malformed-target")
			return
		}
		if _, err := parsePort(port); err != nil {
			malformed(h2Responder{w}, "h2", "tcp", r.Host, reqSession, "malformed-port")
			return
		}
		upstream := connectUpstream(r.Context(), h2Responder{w}, "h2", "tcp", host, port, reqSession)
		if upstream == nil {
			return
		}
		defer upstream.Close()
		w.WriteHeader(http.StatusOK)
		f.Flush()
		relay(struct {
			io.Reader
			io.Writer
		}{r.Body, flushWriter{w, f}}, upstream, abortH2Stream)
	}
}

// serveListener accepts connections within the connection budget. A
// connection over budget is refused with 503 before its request head is
// read, so a flood cannot hold handler goroutines.
func serveListener(ln net.Listener, useH2 bool, maxConnections, maxStreams int) error {
	slots := make(chan struct{}, maxConnections)
	h2s := &http2.Server{
		MaxConcurrentStreams: uint32(maxStreams),
		IdleTimeout:          idleTimeout.Load(),
		ReadIdleTimeout:      30 * time.Second,
		PingTimeout:          15 * time.Second,
		WriteByteTimeout:     headTimeout.Load(),
	}
	wire := "h1"
	if useH2 {
		wire = "h2"
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			audit(auditRecord{Wire: wire, Decision: "fail", Reason: "busy"})
			if _, isTLS := conn.(*tls.Conn); !isTLS {
				h1Responder{conn}.deny(http.StatusServiceUnavailable, "busy")
			}
			conn.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			if !useH2 {
				serve(conn)
				return
			}
			peer, err := sessionPeer(conn)
			if err != nil {
				audit(auditRecord{Wire: wire, Decision: "fail", Reason: "tls-failed"})
				conn.Close()
				return
			}
			h2s.ServeConn(conn, &http2.ServeConnOpts{Handler: serveH2(newSession(peer))})
		}()
	}
}

func main() {
	listen := flag.String("listen", "unix:///tmp/boundary.sock", "listen address (unix:///path or tcp://host:port)")
	policyPath := flag.String("policy", "", "policy descriptor file bound to this listener; required")
	generation := flag.String("generation", "", "controller-assigned sandbox generation recorded in every audit record")
	resolver := flag.String("resolver", "", "DNS server host:port the boundary resolves allowed hostnames with (default: the system resolver)")
	maxConnections := flag.Int("max-connections", 1024, "maximum concurrently accepted client connections or HTTP/2 sessions; further connections receive 503")
	maxStreams := flag.Int("max-streams", 256, "maximum concurrent streams per HTTP/2 session")
	idle := flag.Duration("idle-timeout", time.Hour, "close tunnels that carry no data in either direction for this long; 0 disables")
	h2 := flag.Bool("h2", false, "speak multiplexed cleartext HTTP/2 (prior knowledge) instead of HTTP/1.1")
	tlsCert := flag.String("tls-cert", "", "PEM server certificate; enables TLS (with -h2: the HBONE-style mTLS+h2 arrangement)")
	tlsKey := flag.String("tls-key", "", "PEM server key")
	clientCA := flag.String("tls-client-ca", "", "PEM CA bundle; when set, REQUIRE verified client certificates and audit their identity")
	allowedClientSAN := flag.String("tls-allowed-client-san", "", "comma-separated allowed client DNS SANs, URI/SPIFFE SANs, or CN fallback when SANs are absent; requires -tls-client-ca")
	flag.Parse()
	idleTimeout.Store(*idle)
	listenerName = *listen
	if *maxConnections <= 0 || *maxStreams <= 0 {
		log.Fatal("-max-connections and -max-streams must be positive")
	}
	if *policyPath == "" {
		log.Fatal("-policy is required: a boundary without a policy descriptor answers every request with policy-unavailable")
	}
	p, err := loadPolicyFile(*policyPath, *generation)
	if err != nil {
		log.Fatal(err)
	}
	current.Store(p)
	if *resolver != "" {
		lookupNetIP = rootedLookup(pinnedResolver(*resolver))
	}
	tlsConfig, err := boundaryTLSConfig(*tlsCert, *tlsKey, *clientCA, *allowedClientSAN, *h2)
	if err != nil {
		log.Fatal(err)
	}

	u, err := url.Parse(*listen)
	if err != nil {
		log.Fatal(err)
	}
	if u.Scheme == "tcp" && *clientCA == "" && (len(p.allowedNamespaces) > 0 || len(p.allowedServiceAccounts) > 0) {
		log.Fatal("tcp:// listener with allowed_namespaces or allowed_service_accounts requires -tls-client-ca (mTLS) to authenticate workload identity headers")
	}

	// x/net's h2 server only advertises extended CONNECT (UDP over h2)
	// under GODEBUG=http2xconnect=1 (golang/go#71128), read at init --
	// re-exec once with it set.
	if *h2 && !strings.Contains(os.Getenv("GODEBUG"), "http2xconnect=1") {
		env := withGoDebug(os.Environ(), "http2xconnect=1")
		if exe, err := os.Executable(); err == nil {
			syscall.Exec(exe, os.Args, env)
		}
		log.Print("[!] re-exec failed; UDP over h2 (extended CONNECT) will be refused")
	}
	var ln net.Listener
	switch u.Scheme {
	case "unix":
		os.Remove(u.Path)
		ln, err = net.Listen("unix", u.Path)
	case "tcp":
		ln, err = net.Listen("tcp", u.Host)
	default:
		log.Fatalf("unsupported listen scheme %q (want unix:// or tcp://)", u.Scheme)
	}
	if err != nil {
		log.Fatal(err)
	}
	if tlsConfig != nil {
		ln = tls.NewListener(ln, tlsConfig)
	}
	log.Printf("boundary listening on %s (policy=%s sandbox=%q version=%q generation=%q udp=%v h2=%v tls=%v mtls=%v max-connections=%d max-streams=%d idle-timeout=%s)",
		*listen, *policyPath, p.sandbox, p.version, p.generation, p.udp, *h2, *tlsCert != "", *clientCA != "", *maxConnections, *maxStreams, *idle)
	log.Fatal(serveListener(ln, *h2, *maxConnections, *maxStreams))
}

func withGoDebug(environ []string, kv string) []string {
	out := make([]string, 0, len(environ)+1)
	var existing string
	for _, entry := range environ {
		if val, ok := strings.CutPrefix(entry, "GODEBUG="); ok {
			existing = val
			continue
		}
		out = append(out, entry)
	}
	if existing != "" {
		return append(out, "GODEBUG="+existing+","+kv)
	}
	return append(out, "GODEBUG="+kv)
}
