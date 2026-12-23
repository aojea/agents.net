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

package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"k8s.io/apimachinery/pkg/types"

	"github.com/aojea/agents.net/pkg/apis"
	"github.com/aojea/agents.net/pkg/auth"
)

func makeTestDNSQuery(t *testing.T, id uint16, fqdn string, qtype dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatalf("StartQuestions: %v", err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(fqdn),
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatalf("Question: %v", err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return wire
}

func makeTestDNSAReply(t *testing.T, query []byte, ip [4]byte) []byte {
	t.Helper()
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	q, err := p.Question()
	if err != nil {
		t.Fatalf("parse question: %v", err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: ip})
	wire, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish reply: %v", err)
	}
	return wire
}

func TestDoHForwardingUnifiedAndSeparatePEP(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()
	caPEM, srvCertPEM, srvKeyPEM, cliCertPEM, cliKeyPEM, caPool := generateTestCerts(t)
	certDir, caPath := writeTestMTLSCertDir(t, caPEM, cliCertPEM, cliKeyPEM)
	srvCert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}
	srvTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		NextProtos:   []string{"h2"},
	}

	var mu sync.Mutex
	var gotUnifiedPrincipal string
	var gotUnifiedBody []byte

	// Unified HTTPS HTTP/2 mTLS PEP serving both CONNECT and /dns-query.
	var unifiedConnCount atomic.Int32
	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen unified pep: %v", err)
	}
	defer func() { _ = baseLn.Close() }()
	tlsLn := &countingListener{Listener: tls.NewListener(baseLn, srvTLS), count: &unifiedConnCount}
	protos := new(http.Protocols)
	protos.SetHTTP2(true)
	srv := &http.Server{
		Protocols: protos,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				w.WriteHeader(http.StatusOK)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				buf := make([]byte, 1024)
				for {
					n, rerr := r.Body.Read(buf)
					if n > 0 {
						_, _ = w.Write(buf[:n])
						if f, ok := w.(http.Flusher); ok {
							f.Flush()
						}
					}
					if rerr != nil {
						return
					}
				}
			}
			if r.Method != http.MethodPost || r.URL.Path != "/dns-query" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			gotUnifiedPrincipal = r.Header.Get(auth.HeaderPrincipal)
			gotUnifiedBody = append([]byte(nil), body...)
			mu.Unlock()
			reply := makeTestDNSAReply(t, body, [4]byte{10, 96, 0, 10})
			w.Header().Set("Content-Type", "application/dns-message")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(reply)
		}),
	}
	go func() { _ = srv.Serve(tlsLn) }()
	defer func() { _ = srv.Close() }()

	// Separate DNS PEP over unix:// socket.
	sepSock := filepath.Join(tmp, "sep-dns.sock")
	sepLn, err := net.Listen("unix", sepSock)
	if err != nil {
		t.Fatalf("listen separate dns pep: %v", err)
	}
	defer func() { _ = sepLn.Close() }()
	var gotSeparatePrincipal string
	go func() {
		for {
			c, err := sepLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				body, _ := io.ReadAll(req.Body)
				mu.Lock()
				gotSeparatePrincipal = req.Header.Get(auth.HeaderPrincipal)
				mu.Unlock()
				reply := makeTestDNSAReply(t, body, [4]byte{10, 96, 0, 20})
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: "+
					strconv.Itoa(len(reply))+"\r\nConnection: close\r\n\r\n")
				_, _ = conn.Write(reply)
			}(c)
		}
	}()

	mgr, err := NewManager(filepath.Join(tmp, "pods"), nil, WithAuditWriter(io.Discard), WithTimeouts(3*time.Second, 3*time.Second))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	trafficPEP := &apis.PolicyEnforcementPointConfig{
		URL: "https://" + baseLn.Addr().String(),
		TLS: &apis.PEPTLS{
			ServerName: "upstream.local",
			CACertificateRefs: []apis.CASource{
				{Type: apis.CASourceTypeHostPath, HostPath: caPath},
			},
		},
		Auth: &apis.PEPAuth{
			Type: apis.PEPAuthTypeMTLS,
			MTLS: &apis.MTLSAuth{CertDir: certDir},
		},
	}

	sendDoH := func(t *testing.T, podUID types.UID, body []byte) (int, string) {
		t.Helper()
		client, server := net.Pipe()
		defer func() { _ = client.Close() }()
		if err := mgr.ServeConn(podUID, server); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
		_ = client.SetDeadline(time.Now().Add(3 * time.Second))
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://boundary/dns-query", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		req.Header.Set("Agents-Net-Principal", "forged")
		if err := req.Write(client); err != nil {
			t.Fatalf("write DoH request: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(client), req)
		if err != nil {
			t.Fatalf("read DoH response: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}

	// 1. Default Synthetic mode rejects POST /dns-query with 405 doh-disabled.
	const podSynth = types.UID("pod-doh-disabled")
	if _, err := mgr.EnsureListener(ctx, podSynth, ListenerConfig{
		Identity:               auth.WorkloadIdentity{Namespace: "agents", PodName: "synth", PodUID: podSynth},
		PolicyEnforcementPoint: trafficPEP,
		DNSMode:                apis.DNSModeSynthetic,
	}); err != nil {
		t.Fatalf("EnsureListener synth: %v", err)
	}
	if code, _ := sendDoH(t, podSynth, []byte("dns-q")); code != http.StatusMethodNotAllowed {
		t.Fatalf("Synthetic mode POST /dns-query status = %d, want 405", code)
	}

	// 2. Unified PEP DoH mode forwards over a dedicated HTTP/2 transport separate
	// from the bulk CONNECT upstreamDialer so CONNECT traffic cannot HOL-block DoH.
	const podUnified = types.UID("pod-doh-unified")
	if _, err := mgr.EnsureListener(ctx, podUnified, ListenerConfig{
		Identity:               auth.WorkloadIdentity{Namespace: "agents", PodName: "unified", PodUID: podUnified},
		PolicyEnforcementPoint: trafficPEP,
		DNSMode:                apis.DNSModeDoH,
	}); err != nil {
		t.Fatalf("EnsureListener unified: %v", err)
	}
	slUnified := mgr.listeners[podUnified]
	if slUnified.dnsDialer == nil || slUnified.dialer == nil || slUnified.dnsDialer == slUnified.dialer {
		t.Fatalf("expected dedicated dnsDialer distinct from CONNECT dialer in unified DoH mode")
	}

	// Open an active CONNECT stream on the traffic dialer, then send a DoH query and
	// verify the PEP observed 2 separate TLS/HTTP2 connections (zero HOL sharing).
	connCli, connSrv := net.Pipe()
	defer func() { _ = connCli.Close() }()
	if err := mgr.ServeConn(podUnified, connSrv); err != nil {
		t.Fatalf("ServeConn CONNECT unified: %v", err)
	}
	_ = connCli.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(connCli, "CONNECT api.example:443 HTTP/1.1\r\nHost: api.example:443\r\n\r\n")
	connBR := bufio.NewReader(connCli)
	if line, err := connBR.ReadString('\n'); err != nil || !strings.HasPrefix(line, "HTTP/1.1 200 ") {
		t.Fatalf("unified CONNECT status = (%q, %v), want 200", line, err)
	}
	_, _ = connBR.ReadString('\n')

	unifiedQuery := makeTestDNSQuery(t, 0x1111, "api.example.", dnsmessage.TypeA)
	code, reply := sendDoH(t, podUnified, unifiedQuery)
	if code != http.StatusOK {
		t.Fatalf("Unified DoH status = %d, want 200", code)
	}
	// Verify serveDoH scrubbed upstream real IP (10.96.0.10) to 0.0.0.0 before returning.
	var p dnsmessage.Parser
	rhdr, err := p.Start([]byte(reply))
	if err != nil || rhdr.RCode != dnsmessage.RCodeSuccess || rhdr.ID != 0x1111 {
		t.Fatalf("Unified DoH scrubbed reply header = (%+v, %v), want NOERROR ID=0x1111", rhdr, err)
	}
	_ = p.SkipAllQuestions()
	ah, err := p.AnswerHeader()
	if err != nil || ah.Type != dnsmessage.TypeA {
		t.Fatalf("Unified DoH scrubbed answer header = (%+v, %v), want A", ah, err)
	}
	arec, err := p.AResource()
	if err != nil || arec.A != [4]byte{0, 0, 0, 0} {
		t.Fatalf("Unified DoH leaked real upstream IP %v, want scrubbed 0.0.0.0", arec.A)
	}
	if got := unifiedConnCount.Load(); got != 2 {
		t.Fatalf("expected 2 separate HTTP/2 TCP connections (1 CONNECT + 1 DoH), got %d", got)
	}
	_ = connCli.Close()
	mu.Lock()
	if gotUnifiedPrincipal != "k8s://agents/unified" || !bytes.Equal(gotUnifiedBody, unifiedQuery) {
		mu.Unlock()
		t.Fatalf("unified PEP saw principal=%q bodyLen=%d (want %d)", gotUnifiedPrincipal, len(gotUnifiedBody), len(unifiedQuery))
	}
	mu.Unlock()

	// Unsupported RR type (TXT) is refused locally without forwarding to upstream.
	txtQuery := makeTestDNSQuery(t, 0x2222, "exfil.example.", dnsmessage.TypeTXT)
	code, txtReply := sendDoH(t, podUnified, txtQuery)
	if code != http.StatusOK {
		t.Fatalf("TXT DoH status = %d, want 200 with DNS REFUSED", code)
	}
	var pTXT dnsmessage.Parser
	txtHdr, err := pTXT.Start([]byte(txtReply))
	if err != nil || txtHdr.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("TXT DoH reply = (%+v, %v), want RCodeRefused", txtHdr, err)
	}

	// Malformed / duplicate Content-Length on POST /dns-query is rejected with 400.
	rawCli, rawSrv := net.Pipe()
	if err := mgr.ServeConn(podUnified, rawSrv); err != nil {
		t.Fatalf("ServeConn raw bad CL: %v", err)
	}
	_ = rawCli.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(rawCli, "POST /dns-query HTTP/1.1\r\nHost: boundary\r\nContent-Type: application/dns-message\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n12345")
	badLine, _ := bufio.NewReader(rawCli).ReadString('\n')
	_ = rawCli.Close()
	if !strings.HasPrefix(badLine, "HTTP/1.1 400 ") {
		t.Fatalf("duplicate Content-Length status = %q, want 400", badLine)
	}

	// 3. Separate DNS PEP mode routes /dns-query to DNSEnforcementPoint instead of Traffic PEP.
	const podSep = types.UID("pod-doh-separate")
	if _, err := mgr.EnsureListener(ctx, podSep, ListenerConfig{
		Identity:               auth.WorkloadIdentity{Namespace: "agents", PodName: "separate", PodUID: podSep},
		PolicyEnforcementPoint: trafficPEP,
		DNSMode:                apis.DNSModeDoH,
		DNSEnforcementPoint:    &apis.PolicyEnforcementPointConfig{URL: "unix://" + sepSock},
	}); err != nil {
		t.Fatalf("EnsureListener separate: %v", err)
	}
	sepQuery := makeTestDNSQuery(t, 0x3333, "sep.example.", dnsmessage.TypeA)
	code, reply = sendDoH(t, podSep, sepQuery)
	if code != http.StatusOK {
		t.Fatalf("Separate DNS PEP DoH status = %d, want 200", code)
	}
	var pSep dnsmessage.Parser
	sepHdr, err := pSep.Start([]byte(reply))
	if err != nil || sepHdr.RCode != dnsmessage.RCodeSuccess || sepHdr.ID != 0x3333 {
		t.Fatalf("Separate DNS PEP reply = (%+v, %v), want NOERROR ID=0x3333", sepHdr, err)
	}
	mu.Lock()
	if gotSeparatePrincipal != "k8s://agents/separate" {
		mu.Unlock()
		t.Fatalf("separate DNS PEP saw principal=%q, want k8s://agents/separate", gotSeparatePrincipal)
	}
	mu.Unlock()
}
