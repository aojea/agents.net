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

package tun2connect

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func buildTestDNSQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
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

func buildTestUpstreamReply(t *testing.T, query []byte, rcode dnsmessage.RCode, addrs []netip.Addr) []byte {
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
		RCode:              rcode,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	if rcode == dnsmessage.RCodeSuccess && len(addrs) > 0 {
		_ = b.StartAnswers()
		rh := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60}
		for _, a := range addrs {
			if q.Type == dnsmessage.TypeA && a.Is4() {
				_ = b.AResource(rh, dnsmessage.AResource{A: a.As4()})
			}
			if q.Type == dnsmessage.TypeAAAA && a.Is6() {
				_ = b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: a.As16()})
			}
		}
	}
	raw, err := b.Finish()
	if err != nil {
		t.Fatalf("finish upstream reply: %v", err)
	}
	return raw
}

func parseTestDNSReply(t *testing.T, raw []byte) (dnsmessage.RCode, []netip.Addr) {
	t.Helper()
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		t.Fatalf("parse reply: %v", err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("skip questions: %v", err)
	}
	var addrs []netip.Addr
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			t.Fatalf("AnswerHeader: %v", err)
		}
		switch ah.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				t.Fatalf("AResource: %v", err)
			}
			addrs = append(addrs, netip.AddrFrom4(r.A))
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				t.Fatalf("AAAAResource: %v", err)
			}
			addrs = append(addrs, netip.AddrFrom16(r.AAAA))
		default:
			_ = p.SkipAnswer()
		}
	}
	return hdr.RCode, addrs
}

func TestDoHVirtualDNSRewriteAndNXDOMAIN(t *testing.T) {
	vdns := NewVirtualDNS()
	doh := NewDoHVirtualDNS(vdns, func(_ context.Context, query []byte) ([]byte, error) {
		var p dnsmessage.Parser
		_, _ = p.Start(query)
		q, _ := p.Question()
		switch q.Name.String() {
		case "echo.agents.svc.cluster.local.":
			if q.Type == dnsmessage.TypeA {
				return buildTestUpstreamReply(t, query, dnsmessage.RCodeSuccess, []netip.Addr{netip.MustParseAddr("10.96.0.42")}), nil
			}
			// IPv4-only service: AAAA returns NOERROR with zero answers (NODATA).
			return buildTestUpstreamReply(t, query, dnsmessage.RCodeSuccess, nil), nil
		case "dual.example.":
			if q.Type == dnsmessage.TypeAAAA {
				return buildTestUpstreamReply(t, query, dnsmessage.RCodeSuccess, []netip.Addr{netip.MustParseAddr("2001:db8::1")}), nil
			}
			return buildTestUpstreamReply(t, query, dnsmessage.RCodeSuccess, []netip.Addr{netip.MustParseAddr("93.184.216.34")}), nil
		case "blocked.example.":
			return buildTestUpstreamReply(t, query, dnsmessage.RCodeNameError, nil), nil
		case "refused.example.":
			return buildTestUpstreamReply(t, query, dnsmessage.RCodeRefused, nil), nil
		default:
			return nil, errors.New("upstream unavailable")
		}
	})

	ctx := t.Context()

	// 1. Positive A record is rewritten into 198.18.0.0/15 (never leaks real ClusterIP 10.96.0.42).
	reply, err := doh.HandleQueryContext(ctx, buildTestDNSQuery(t, 1, "echo.agents.svc.cluster.local.", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQueryContext A: %v", err)
	}
	rcode, addrs := parseTestDNSReply(t, reply)
	if rcode != dnsmessage.RCodeSuccess || len(addrs) != 1 || !v4Pool.Contains(addrs[0]) {
		t.Fatalf("A reply = (rcode=%v, addrs=%v), want NOERROR + 1 IP in 198.18.0.0/15", rcode, addrs)
	}
	if name, ok := vdns.Reverse(addrs[0]); !ok || name != "echo.agents.svc.cluster.local" {
		t.Fatalf("Reverse(%s) = (%q, %v), want echo.agents.svc.cluster.local", addrs[0], name, ok)
	}

	// 2. IPv4-only service AAAA returns NODATA (NOERROR, 0 answers) without inventing a broken synthetic v6 IP.
	reply, err = doh.HandleQueryContext(ctx, buildTestDNSQuery(t, 2, "echo.agents.svc.cluster.local.", dnsmessage.TypeAAAA))
	if err != nil {
		t.Fatalf("HandleQueryContext AAAA NODATA: %v", err)
	}
	rcode, addrs = parseTestDNSReply(t, reply)
	if rcode != dnsmessage.RCodeSuccess || len(addrs) != 0 {
		t.Fatalf("AAAA NODATA reply = (rcode=%v, addrs=%v), want NOERROR with 0 answers", rcode, addrs)
	}

	// 3. Dual-stack AAAA rewrites into 100::/64 (never leaks 2001:db8::1).
	reply, err = doh.HandleQueryContext(ctx, buildTestDNSQuery(t, 3, "dual.example.", dnsmessage.TypeAAAA))
	if err != nil {
		t.Fatalf("HandleQueryContext dual AAAA: %v", err)
	}
	rcode, addrs = parseTestDNSReply(t, reply)
	if rcode != dnsmessage.RCodeSuccess || len(addrs) != 1 || !v6Pool.Contains(addrs[0]) {
		t.Fatalf("dual AAAA reply = (rcode=%v, addrs=%v), want NOERROR + 1 IP in 100::/64", rcode, addrs)
	}

	// 4. Upstream NXDOMAIN is preserved verbatim so search lists and retries advance.
	reply, err = doh.HandleQueryContext(ctx, buildTestDNSQuery(t, 4, "blocked.example.", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQueryContext NXDOMAIN: %v", err)
	}
	rcode, addrs = parseTestDNSReply(t, reply)
	if rcode != dnsmessage.RCodeNameError || len(addrs) != 0 {
		t.Fatalf("NXDOMAIN reply = (rcode=%v, addrs=%v), want NXDOMAIN", rcode, addrs)
	}

	// 5. Upstream REFUSED is preserved verbatim.
	reply, err = doh.HandleQueryContext(ctx, buildTestDNSQuery(t, 5, "refused.example.", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQueryContext REFUSED: %v", err)
	}
	rcode, addrs = parseTestDNSReply(t, reply)
	if rcode != dnsmessage.RCodeRefused || len(addrs) != 0 {
		t.Fatalf("REFUSED reply = (rcode=%v, addrs=%v), want REFUSED", rcode, addrs)
	}

	// 6. Upstream transport failure fails closed with SERVFAIL.
	reply, err = doh.HandleQueryContext(ctx, buildTestDNSQuery(t, 6, "err.example.", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQueryContext SERVFAIL: %v", err)
	}
	rcode, addrs = parseTestDNSReply(t, reply)
	if rcode != dnsmessage.RCodeServerFailure || len(addrs) != 0 {
		t.Fatalf("SERVFAIL reply = (rcode=%v, addrs=%v), want SERVFAIL", rcode, addrs)
	}
}

func TestDoHVirtualDNSValidatesAndRebuildsMinimalQuery(t *testing.T) {
	vdns := NewVirtualDNS()
	var (
		upstreamCalls atomic.Int32
		seenQuery     []byte
	)
	doh := NewDoHVirtualDNS(vdns, func(_ context.Context, query []byte) ([]byte, error) {
		upstreamCalls.Add(1)
		seenQuery = append([]byte(nil), query...)
		return buildTestUpstreamReply(t, query, dnsmessage.RCodeSuccess, []netip.Addr{netip.MustParseAddr("93.184.216.34")}), nil
	})
	ctx := t.Context()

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

	rejected := []struct {
		name      string
		query     []byte
		wantRCode dnsmessage.RCode
	}{
		{
			name: "QR=1",
			query: buildRaw(t, dnsmessage.Header{ID: 10, Response: true}, dnsmessage.Question{
				Name: dnsmessage.MustNewName("api.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
			}),
			wantRCode: dnsmessage.RCodeFormatError,
		},
		{
			name:      "QDCOUNT=0",
			query:     buildRaw(t, dnsmessage.Header{ID: 11}),
			wantRCode: dnsmessage.RCodeFormatError,
		},
		{
			name: "QDCOUNT=2",
			query: buildRaw(t, dnsmessage.Header{ID: 12},
				dnsmessage.Question{Name: dnsmessage.MustNewName("a.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
				dnsmessage.Question{Name: dnsmessage.MustNewName("b.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
			),
			wantRCode: dnsmessage.RCodeFormatError,
		},
		{
			name: "non-IN class",
			query: buildRaw(t, dnsmessage.Header{ID: 13}, dnsmessage.Question{
				Name: dnsmessage.MustNewName("version.bind."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassCHAOS,
			}),
			wantRCode: dnsmessage.RCodeRefused,
		},
		{
			name: "TXT qtype",
			query: buildRaw(t, dnsmessage.Header{ID: 14}, dnsmessage.Question{
				Name: dnsmessage.MustNewName("exfil.example."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET,
			}),
			wantRCode: dnsmessage.RCodeRefused,
		},
		{
			name: "invalid IP literal hostname",
			query: buildRaw(t, dnsmessage.Header{ID: 15}, dnsmessage.Question{
				Name: dnsmessage.MustNewName("10.96.0.1."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
			}),
			wantRCode: dnsmessage.RCodeFormatError,
		},
	}

	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			reply, err := doh.HandleQueryContext(ctx, tc.query)
			if err != nil {
				t.Fatalf("HandleQueryContext: %v", err)
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(reply)
			if err != nil {
				t.Fatalf("parse reply: %v", err)
			}
			if hdr.RCode != tc.wantRCode {
				t.Fatalf("RCode = %v, want %v", hdr.RCode, tc.wantRCode)
			}
		})
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("invalid queries triggered %d upstream DoH calls, want 0", upstreamCalls.Load())
	}

	// Build a valid A query with guest ID=0x1234, an EDNS0 OPT additional record,
	// and appended trailing bytes; verify upstream receives a clean minimal query.
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name: dnsmessage.MustNewName("clean.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	})
	_ = b.StartAdditionals()
	var optHdr dnsmessage.ResourceHeader
	_ = optHdr.SetEDNS0(4096, dnsmessage.RCodeSuccess, false)
	_ = b.OPTResource(optHdr, dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 65001, Data: []byte("covert-channel")}}})
	dirtyQuery, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	dirtyQuery = append(dirtyQuery, []byte("trailing-smuggled-bytes")...)

	reply, err := doh.HandleQueryContext(ctx, dirtyQuery)
	if err != nil {
		t.Fatalf("HandleQueryContext valid query: %v", err)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("upstreamCalls = %d, want 1", upstreamCalls.Load())
	}
	if len(seenQuery) >= len(dirtyQuery) {
		t.Fatalf("upstream query was not rebuilt cleanly: len(seen)=%d >= len(dirty)=%d", len(seenQuery), len(dirtyQuery))
	}
	var up dnsmessage.Parser
	upHdr, err := up.Start(seenQuery)
	if err != nil {
		t.Fatalf("parse rebuilt query: %v", err)
	}
	if upHdr.ID != 0 || upHdr.Response || !upHdr.RecursionDesired {
		t.Fatalf("rebuilt query header = %+v, want ID=0 QR=false RD=true", upHdr)
	}
	q, err := up.Question()
	if err != nil || q.Name.String() != "clean.example." || q.Type != dnsmessage.TypeA {
		t.Fatalf("rebuilt question = (%+v, %v)", q, err)
	}
	if _, err := up.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		t.Fatalf("rebuilt query has extra questions: %v", err)
	}
	if _, err := up.AnswerHeader(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		t.Fatalf("rebuilt query has answer records: %v", err)
	}
	if _, err := up.AuthorityHeader(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		t.Fatalf("rebuilt query has authority records: %v", err)
	}
	if _, err := up.AdditionalHeader(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		t.Fatalf("rebuilt query leaked additional/OPT records: %v", err)
	}

	// Guest reply still echoes guest ID 0x1234 and synthetic IP.
	var gp dnsmessage.Parser
	ghdr, err := gp.Start(reply)
	if err != nil || ghdr.ID != 0x1234 || ghdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("guest reply header = %+v err=%v, want ID=0x1234 NOERROR", ghdr, err)
	}

	// Flush clears the underlying VirtualDNS mappings.
	_, addrs := parseTestDNSReply(t, reply)
	if len(addrs) != 1 {
		t.Fatalf("addrs = %v, want 1 synthetic address", addrs)
	}
	doh.Flush()
	if name, ok := vdns.Reverse(addrs[0]); ok {
		t.Fatalf("after DoHVirtualDNS.Flush(), Reverse(%v) = %q", addrs[0], name)
	}
}

func TestDoHVirtualDNSPreservesZeroTTLSOAAndEDE15Only(t *testing.T) {
	vdns := NewVirtualDNS()
	doh := NewDoHVirtualDNS(vdns, func(_ context.Context, query []byte) ([]byte, error) {
		var p dnsmessage.Parser
		hdr, _ := p.Start(query)
		q, _ := p.Question()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
			ID:                 hdr.ID,
			Response:           true,
			RecursionDesired:   hdr.RecursionDesired,
			RecursionAvailable: true,
			RCode:              dnsmessage.RCodeNameError,
		})
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAuthorities()
		// Attacker-controlled upstream SOA strings and timers must be replaced
		// by the fixed constant SOA to prevent a downstream covert channel.
		_ = b.SOAResource(dnsmessage.ResourceHeader{
			Name:  dnsmessage.MustNewName("covert-owner.evil."),
			Type:  dnsmessage.TypeSOA,
			Class: dnsmessage.ClassINET,
			TTL:   0,
		}, dnsmessage.SOAResource{
			NS:      dnsmessage.MustNewName("covert-ns.evil."),
			MBox:    dnsmessage.MustNewName("covert-mbox.evil."),
			Serial:  0xdeadbeef,
			Refresh: 1234,
			Retry:   5678,
			Expire:  9012,
			MinTTL:  0,
		})
		_ = b.StartAdditionals()
		var optHdr dnsmessage.ResourceHeader
		_ = optHdr.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
		edeWithExtra := append(binary.BigEndian.AppendUint16(nil, 15), []byte("internal-rule-name")...)
		_ = b.OPTResource(optHdr, dnsmessage.OPTResource{
			Options: []dnsmessage.Option{
				{Code: 65001, Data: []byte("untrusted-option")},
				{Code: edns0OptionCodeEDE, Data: binary.BigEndian.AppendUint16(nil, 999)}, // non-allowlisted EDE code
				{Code: edns0OptionCodeEDE, Data: edeWithExtra},
			},
		})
		return b.Finish()
	})

	// 1. Guest query WITH EDNS0 OPT receives fixed constant zero-TTL SOA and allowlisted 2-byte EDE 15.
	qb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 77, RecursionDesired: true})
	_ = qb.StartQuestions()
	_ = qb.Question(dnsmessage.Question{
		Name: dnsmessage.MustNewName("denied.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	})
	_ = qb.StartAdditionals()
	var qOptHdr dnsmessage.ResourceHeader
	_ = qOptHdr.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
	_ = qb.OPTResource(qOptHdr, dnsmessage.OPTResource{})
	ednsQuery, err := qb.Finish()
	if err != nil {
		t.Fatal(err)
	}

	reply, err := doh.HandleQueryContext(t.Context(), ednsQuery)
	if err != nil {
		t.Fatalf("HandleQueryContext (EDNS0): %v", err)
	}

	var p dnsmessage.Parser
	hdr, err := p.Start(reply)
	if err != nil {
		t.Fatalf("parse reply: %v", err)
	}
	if hdr.ID != 77 || hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("header = %+v, want ID=77 NXDOMAIN", hdr)
	}
	_ = p.SkipAllQuestions()
	_ = p.SkipAllAnswers()

	sawFixedZeroSOA := false
	for {
		ah, err := p.AuthorityHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			t.Fatalf("AuthorityHeader: %v", err)
		}
		if ah.Type == dnsmessage.TypeSOA {
			soa, err := p.SOAResource()
			if err != nil {
				t.Fatalf("SOAResource: %v", err)
			}
			if ah.Name.String() != "." || soa.NS.String() != "blocked.agents.net." || soa.MBox.String() != "hostmaster.agents.net." || soa.Serial != 1 {
				t.Fatalf("upstream SOA leaked verbatim: hdr=%+v soa=%+v", ah, soa)
			}
			if ah.TTL == 0 && soa.MinTTL == 0 {
				sawFixedZeroSOA = true
			}
		} else {
			_ = p.SkipAuthority()
		}
	}
	if !sawFixedZeroSOA {
		t.Fatal("expected fixed constant zero-TTL SOA in Authority section")
	}

	var edeOpts []dnsmessage.Option
	for {
		ah, err := p.AdditionalHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			t.Fatalf("AdditionalHeader: %v", err)
		}
		if ah.Type == dnsmessage.TypeOPT {
			opt, err := p.OPTResource()
			if err != nil {
				t.Fatalf("OPTResource: %v", err)
			}
			edeOpts = append(edeOpts, opt.Options...)
		} else {
			_ = p.SkipAdditional()
		}
	}
	if len(edeOpts) != 1 || edeOpts[0].Code != edns0OptionCodeEDE || len(edeOpts[0].Data) != 2 || binary.BigEndian.Uint16(edeOpts[0].Data) != 15 {
		t.Fatalf("OPT options = %+v, want single 2-byte EDE 15 (Blocked) with extra text and unknown options stripped", edeOpts)
	}

	// 2. Plain non-EDNS0 guest query MUST NOT receive an unsolicited OPT record (RFC 6891 §7).
	plainReply, err := doh.HandleQueryContext(t.Context(), buildTestDNSQuery(t, 78, "denied.example.", dnsmessage.TypeA))
	if err != nil {
		t.Fatalf("HandleQueryContext (plain): %v", err)
	}
	var pp dnsmessage.Parser
	phdr, err := pp.Start(plainReply)
	if err != nil || phdr.ID != 78 || phdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("plain reply header = %+v err=%v, want ID=78 NXDOMAIN", phdr, err)
	}
	_ = pp.SkipAllQuestions()
	_ = pp.SkipAllAnswers()
	_ = pp.SkipAllAuthorities()
	if _, err := pp.AdditionalHeader(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		t.Fatalf("non-EDNS0 query unexpectedly received Additional/OPT record: %v", err)
	}
}
