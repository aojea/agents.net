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

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func buildDoHTestQuery(t *testing.T, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 42, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatalf("StartQuestions: %v", err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(name),
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatalf("Question: %v", err)
	}
	raw, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return raw
}

func TestConnectProxyDoHPolicyAndNXDOMAIN(t *testing.T) {
	rawPolicy := []byte(`{
		"agents_net_policy": 1,
		"version": "doh-test",
		"sandbox": "test-sb",
		"default": "deny",
		"features": {"h2": true, "doh": true},
		"rules": [
			{"id": "allow-echo", "name": "echo.agents.svc.cluster.local", "ports": [8443]},
			{"id": "allow-wildcard-svc", "suffix": "agents.svc.cluster.local", "ports": [8443]}
		],
		"resolved_addresses": [
			{"cidr": "10.96.0.0/16", "ports": [8443]}
		]
	}`)
	p, err := loadDescriptor(rawPolicy, "gen-doh")
	if err != nil {
		t.Fatalf("loadDescriptor: %v", err)
	}
	prevPolicy := current.Swap(p)
	defer current.Store(prevPolicy)

	var upstreamLookups atomic.Int32
	prevLookup := lookupNetIP
	lookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		upstreamLookups.Add(1)
		if host == "echo.agents.svc.cluster.local" {
			return []netip.Addr{netip.MustParseAddr("10.96.1.10")}, nil
		}
		return nil, &net.DNSError{Name: host, IsNotFound: true}
	}
	defer func() { lookupNetIP = prevLookup }()

	type dohReplyInfo struct {
		status      int
		rcode       dnsmessage.RCode
		addrs       []netip.Addr
		hasZeroSOA  bool
		hasEDE      bool
		edeInfoCode uint16
	}

	handler := serveH2(session{peer: "test-peer", id: "1"})
	queryDoH := func(t *testing.T, name string, qtype dnsmessage.Type) dohReplyInfo {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(buildDoHTestQuery(t, name, qtype)))
		req.Header.Set("Content-Type", dohMediaType)
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusOK {
			return dohReplyInfo{status: rec.Code}
		}
		var parser dnsmessage.Parser
		hdr, err := parser.Start(rec.Body.Bytes())
		if err != nil {
			t.Fatalf("parse DoH DNS reply: %v", err)
		}
		_ = parser.SkipAllQuestions()
		info := dohReplyInfo{status: rec.Code, rcode: hdr.RCode}
		for {
			ah, err := parser.AnswerHeader()
			if err == dnsmessage.ErrSectionDone {
				break
			}
			if err != nil {
				t.Fatalf("AnswerHeader: %v", err)
			}
			if ah.Type == dnsmessage.TypeA {
				ar, _ := parser.AResource()
				info.addrs = append(info.addrs, netip.AddrFrom4(ar.A))
			} else {
				_ = parser.SkipAnswer()
			}
		}
		for {
			ah, err := parser.AuthorityHeader()
			if err == dnsmessage.ErrSectionDone {
				break
			}
			if err != nil {
				t.Fatalf("AuthorityHeader: %v", err)
			}
			if ah.Type == dnsmessage.TypeSOA {
				soa, err := parser.SOAResource()
				if err != nil {
					t.Fatalf("SOAResource: %v", err)
				}
				if ah.TTL == 0 && soa.MinTTL == 0 {
					info.hasZeroSOA = true
				}
			} else {
				_ = parser.SkipAuthority()
			}
		}
		for {
			ah, err := parser.AdditionalHeader()
			if err == dnsmessage.ErrSectionDone {
				break
			}
			if err != nil {
				t.Fatalf("AdditionalHeader: %v", err)
			}
			if ah.Type == dnsmessage.TypeOPT {
				opt, err := parser.OPTResource()
				if err != nil {
					t.Fatalf("OPTResource: %v", err)
				}
				for _, o := range opt.Options {
					if o.Code == edns0OptionCodeEDE && len(o.Data) >= 2 {
						info.hasEDE = true
						info.edeInfoCode = binary.BigEndian.Uint16(o.Data[:2])
					}
				}
			} else {
				_ = parser.SkipAdditional()
			}
		}
		return info
	}

	// 1. Disallowed name returns NXDOMAIN with zero-TTL SOA and RFC 8914 EDE 15
	// (Blocked) without ever invoking upstream DNS.
	got := queryDoH(t, "secret.attacker.example.", dnsmessage.TypeA)
	if got.status != http.StatusOK || got.rcode != dnsmessage.RCodeNameError || len(got.addrs) != 0 {
		t.Fatalf("disallowed query = %+v, want status=200 rcode=NXDOMAIN addrs=[]", got)
	}
	if !got.hasZeroSOA || !got.hasEDE || got.edeInfoCode != edeCodeBlocked {
		t.Fatalf("disallowed query metadata = %+v, want zero-TTL SOA and RFC 8914 EDE 15 (Blocked)", got)
	}
	if upstreamLookups.Load() != 0 {
		t.Fatalf("disallowed query triggered %d upstream DNS lookups, want 0", upstreamLookups.Load())
	}

	// 2. Allowed name that resolves returns NOERROR + address.
	got = queryDoH(t, "echo.agents.svc.cluster.local.", dnsmessage.TypeA)
	if got.status != http.StatusOK || got.rcode != dnsmessage.RCodeSuccess || len(got.addrs) != 1 || got.addrs[0].String() != "10.96.1.10" {
		t.Fatalf("allowed query = %+v, want (200, NOERROR, [10.96.1.10])", got)
	}

	// 3. Allowed suffix name that does not exist in upstream DNS returns real NXDOMAIN without EDE Blocked.
	got = queryDoH(t, "missing.agents.svc.cluster.local.", dnsmessage.TypeA)
	if got.status != http.StatusOK || got.rcode != dnsmessage.RCodeNameError || len(got.addrs) != 0 {
		t.Fatalf("nonexistent allowed-suffix query = %+v, want (200, NXDOMAIN, [])", got)
	}
	if got.hasEDE {
		t.Fatalf("nonexistent allowed-suffix query unexpectedly carried EDE: %+v", got)
	}

	// 4. Policy with features.doh=false rejects POST /dns-query with 405.
	pOff, err := loadDescriptor([]byte(`{"agents_net_policy":1,"version":"v1","sandbox":"sb","default":"deny","features":{"h2":true}}`), "g")
	if err != nil {
		t.Fatalf("loadDescriptor doh=false: %v", err)
	}
	current.Store(pOff)
	got = queryDoH(t, "echo.agents.svc.cluster.local.", dnsmessage.TypeA)
	if got.status != http.StatusMethodNotAllowed {
		t.Fatalf("doh=false status = %d, want 405", got.status)
	}
}

func TestDoHQueryHardening(t *testing.T) {
	rawPolicy := []byte(`{
		"agents_net_policy": 1,
		"version": "doh-hardening",
		"sandbox": "test-sb",
		"default": "deny",
		"features": {"h2": true, "doh": true},
		"rules": [{"id": "allow-any", "name": "*"}]
	}`)
	p, err := loadDescriptor(rawPolicy, "gen-doh")
	if err != nil {
		t.Fatalf("loadDescriptor: %v", err)
	}
	prevPolicy := current.Swap(p)
	defer current.Store(prevPolicy)

	var upstreamLookups atomic.Int32
	prevLookup := lookupNetIP
	lookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		upstreamLookups.Add(1)
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	defer func() { lookupNetIP = prevLookup }()

	buildRaw := func(t *testing.T, hdr dnsmessage.Header, questions ...dnsmessage.Question) []byte {
		t.Helper()
		b := dnsmessage.NewBuilder(nil, hdr)
		if len(questions) > 0 {
			if err := b.StartQuestions(); err != nil {
				t.Fatal(err)
			}
			for _, q := range questions {
				if err := b.Question(q); err != nil {
					t.Fatal(err)
				}
			}
		}
		raw, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	cases := []struct {
		name      string
		query     []byte
		wantRCode dnsmessage.RCode
	}{
		{
			name: "QR=1 response packet",
			query: buildRaw(t, dnsmessage.Header{ID: 1, Response: true}, dnsmessage.Question{
				Name: dnsmessage.MustNewName("api.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
			}),
			wantRCode: dnsmessage.RCodeFormatError,
		},
		{
			name:      "QDCOUNT=0",
			query:     buildRaw(t, dnsmessage.Header{ID: 2}),
			wantRCode: dnsmessage.RCodeFormatError,
		},
		{
			name: "QDCOUNT=2",
			query: buildRaw(t, dnsmessage.Header{ID: 3},
				dnsmessage.Question{Name: dnsmessage.MustNewName("a.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
				dnsmessage.Question{Name: dnsmessage.MustNewName("b.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
			),
			wantRCode: dnsmessage.RCodeFormatError,
		},
		{
			name: "non-IN class",
			query: buildRaw(t, dnsmessage.Header{ID: 4}, dnsmessage.Question{
				Name: dnsmessage.MustNewName("version.bind."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassCHAOS,
			}),
			wantRCode: dnsmessage.RCodeRefused,
		},
		{
			name: "TXT qtype",
			query: buildRaw(t, dnsmessage.Header{ID: 5}, dnsmessage.Question{
				Name: dnsmessage.MustNewName("exfil.example."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET,
			}),
			wantRCode: dnsmessage.RCodeRefused,
		},
		{
			name: "SRV qtype",
			query: buildRaw(t, dnsmessage.Header{ID: 6}, dnsmessage.Question{
				Name: dnsmessage.MustNewName("svc.example."), Type: dnsmessage.TypeSRV, Class: dnsmessage.ClassINET,
			}),
			wantRCode: dnsmessage.RCodeRefused,
		},
	}

	handler := serveH2(session{peer: "test-peer", id: "1"})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(tc.query))
			req.Header.Set("Content-Type", dohMediaType)
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 with DNS rcode %v", rec.Code, tc.wantRCode)
			}
			var parser dnsmessage.Parser
			hdr, err := parser.Start(rec.Body.Bytes())
			if err != nil {
				t.Fatalf("parse reply: %v", err)
			}
			if !hdr.Response || hdr.RCode != tc.wantRCode {
				t.Fatalf("reply rcode = %v (response=%v), want %v", hdr.RCode, hdr.Response, tc.wantRCode)
			}
		})
	}
	if upstreamLookups.Load() != 0 {
		t.Fatalf("rejected DoH queries triggered %d upstream DNS lookups, want 0", upstreamLookups.Load())
	}
}
