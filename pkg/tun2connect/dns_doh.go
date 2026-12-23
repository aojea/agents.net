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
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const edns0OptionCodeEDE uint16 = 15 // RFC 8914 Extended DNS Error

func isAllowedPolicyEDE(code uint16) bool {
	switch code {
	case 15, 16, 17, 18: // RFC 8914 Blocked, Censored, Filtered, Prohibited
		return true
	default:
		return false
	}
}

// DoHQueryFunc forwards a raw RFC 1035 DNS wire query to an upstream RFC 8484
// DNS-over-HTTPS Policy Enforcement Point and returns the raw DNS wire reply.
type DoHQueryFunc func(ctx context.Context, query []byte) ([]byte, error)

// DoHVirtualDNS implements DNSHandler by delegating policy checks and name
// existence resolution to an upstream DoH endpoint while rewriting positive
// A/AAAA answers into synthetic addresses from the underlying VirtualDNS pool.
//
// Because upstream NXDOMAIN and REFUSED responses are preserved verbatim,
// standard stub-resolver search lists (ndots:5) and DNS-level retry/fallback
// work natively without ever exposing real cluster or upstream IP addresses to
// the sandbox.
type DoHVirtualDNS struct {
	virtual *VirtualDNS
	query   DoHQueryFunc
}

// NewDoHVirtualDNS wraps virtual with an upstream DoH resolver hook.
func NewDoHVirtualDNS(virtual *VirtualDNS, query DoHQueryFunc) *DoHVirtualDNS {
	return &DoHVirtualDNS{
		virtual: virtual,
		query:   query,
	}
}

// Flush clears all synthetic DNS mappings in the underlying VirtualDNS
// (for example, during warm-pool sandbox rebinding).
func (d *DoHVirtualDNS) Flush() {
	if d != nil && d.virtual != nil {
		d.virtual.Flush()
	}
}

func (d *DoHVirtualDNS) ttl() time.Duration {
	if d != nil && d.virtual != nil {
		return d.virtual.TTL
	}
	return DefaultTTL
}

// HandleQueryContext validates the incoming query (QR=0, QDCOUNT=1, ClassINET,
// TypeA/TypeAAAA only, valid hostname), rebuilds a clean minimal RFC 1035 wire
// query, forwards it to the upstream DoH PEP, preserves non-NOERROR response
// codes (such as NXDOMAIN or REFUSED), and rewrites positive A/AAAA answers
// into synthetic addresses in VirtualDNS.
func (d *DoHVirtualDNS) HandleQueryContext(ctx context.Context, query []byte) ([]byte, error) {
	var qp dnsmessage.Parser
	qhdr, err := qp.Start(query)
	if err != nil {
		return nil, err
	}
	if qhdr.Response || qhdr.OpCode != 0 {
		return buildDNSErrorResponse(qhdr, dnsmessage.RCodeFormatError)
	}
	q, err := qp.Question()
	if err != nil {
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return buildDNSErrorResponse(qhdr, dnsmessage.RCodeFormatError)
		}
		return nil, err
	}
	if _, extraErr := qp.Question(); !errors.Is(extraErr, dnsmessage.ErrSectionDone) {
		return buildDNSErrorResponse(qhdr, dnsmessage.RCodeFormatError)
	}
	guestHasEDNS := queryHasEDNS0(&qp)
	if q.Class != dnsmessage.ClassINET || (q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA) {
		return buildDNSResponse(qhdr, q, dnsmessage.RCodeRefused, netip.Addr{}, false, d.ttl())
	}
	if !validHostname(canonical(q.Name.String())) {
		return buildDNSResponse(qhdr, q, dnsmessage.RCodeFormatError, netip.Addr{}, false, d.ttl())
	}
	if d.virtual == nil || d.query == nil {
		return buildDNSResponse(qhdr, q, dnsmessage.RCodeServerFailure, netip.Addr{}, false, DefaultTTL)
	}

	cleanQuery, err := buildCleanDNSQuery(q)
	if err != nil {
		return buildDNSResponse(qhdr, q, dnsmessage.RCodeFormatError, netip.Addr{}, false, d.virtual.TTL)
	}

	rawResp, err := d.query(ctx, cleanQuery)
	if err != nil {
		return buildDNSResponse(qhdr, q, dnsmessage.RCodeServerFailure, netip.Addr{}, false, d.virtual.TTL)
	}

	ans, err := inspectDoHAnswer(rawResp, q.Type, ttlSeconds(d.ttl()))
	if err != nil {
		return buildDNSResponse(qhdr, q, dnsmessage.RCodeServerFailure, netip.Addr{}, false, d.virtual.TTL)
	}
	if ans.rcode != dnsmessage.RCodeSuccess {
		return buildDoHNegativeResponse(qhdr, q, ans, guestHasEDNS)
	}

	// Only allocate a synthetic IP when upstream confirmed at least one record
	// matching the requested address family (preventing broken Happy Eyeballs
	// synthetic AAAA answers for IPv4-only services) and never echo non-A/AAAA
	// payloads back into the sandbox.
	if ans.hasMatch {
		var (
			addr   netip.Addr
			resErr error
		)
		switch q.Type {
		case dnsmessage.TypeA:
			addr, resErr = d.virtual.Resolve4(q.Name.String())
		case dnsmessage.TypeAAAA:
			addr, resErr = d.virtual.Resolve6(q.Name.String())
		}
		if resErr != nil {
			return buildDNSResponse(qhdr, q, dnsmessage.RCodeServerFailure, netip.Addr{}, false, d.virtual.TTL)
		}
		return buildDNSResponse(qhdr, q, dnsmessage.RCodeSuccess, addr, true, d.virtual.TTL)
	}

	return buildDNSResponse(qhdr, q, dnsmessage.RCodeSuccess, netip.Addr{}, false, d.virtual.TTL)
}

func buildCleanDNSQuery(q dnsmessage.Question) ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 0, 128), dnsmessage.Header{
		ID:               0, // RFC 8484 Section 4.1 recommends ID=0 for DoH queries.
		RecursionDesired: true,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	return b.Finish()
}

func buildDNSErrorResponse(qhdr dnsmessage.Header, rcode dnsmessage.RCode) ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 0, 64), dnsmessage.Header{
		ID:                 qhdr.ID,
		Response:           true,
		OpCode:             qhdr.OpCode,
		Authoritative:      true,
		RecursionDesired:   qhdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	return b.Finish()
}

func queryHasEDNS0(qp *dnsmessage.Parser) bool {
	if err := qp.SkipAllAnswers(); err != nil {
		return false
	}
	if err := qp.SkipAllAuthorities(); err != nil {
		return false
	}
	for {
		ah, err := qp.AdditionalHeader()
		if err != nil {
			return false
		}
		if ah.Type == dnsmessage.TypeOPT {
			return true
		}
		if err := qp.SkipAdditional(); err != nil {
			return false
		}
	}
}

type dohAnswer struct {
	rcode    dnsmessage.RCode
	hasMatch bool
	hasSOA   bool
	soaTTL   uint32
	edeCode  uint16
	hasEDE   bool
}

func inspectDoHAnswer(raw []byte, wantType dnsmessage.Type, maxNegTTL uint32) (dohAnswer, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return dohAnswer{rcode: dnsmessage.RCodeServerFailure}, err
	}
	if !hdr.Response {
		return dohAnswer{rcode: dnsmessage.RCodeServerFailure}, errors.New("upstream DoH payload is not a DNS response")
	}
	if err := p.SkipAllQuestions(); err != nil {
		return dohAnswer{rcode: dnsmessage.RCodeServerFailure}, err
	}
	ans := dohAnswer{rcode: hdr.RCode}
	if hdr.RCode == dnsmessage.RCodeSuccess {
		for {
			ah, err := p.AnswerHeader()
			if errors.Is(err, dnsmessage.ErrSectionDone) {
				break
			}
			if err != nil {
				return dohAnswer{rcode: dnsmessage.RCodeServerFailure}, err
			}
			if ah.Class == dnsmessage.ClassINET && ah.Type == wantType && (wantType == dnsmessage.TypeA || wantType == dnsmessage.TypeAAAA) {
				ans.hasMatch = true
			}
			if err := p.SkipAnswer(); err != nil {
				return dohAnswer{rcode: dnsmessage.RCodeServerFailure}, err
			}
		}
		return ans, nil
	}

	if err := p.SkipAllAnswers(); err != nil {
		return dohAnswer{rcode: dnsmessage.RCodeServerFailure}, err
	}
	for {
		ah, err := p.AuthorityHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return dohAnswer{rcode: dnsmessage.RCodeServerFailure}, err
		}
		if !ans.hasSOA && ah.Class == dnsmessage.ClassINET && ah.Type == dnsmessage.TypeSOA {
			soa, serr := p.SOAResource()
			if serr != nil {
				return dohAnswer{rcode: dnsmessage.RCodeServerFailure}, serr
			}
			// Never forward upstream SOA owner/MNAME/RNAME/timers verbatim into
			// the sandbox (prevents a downstream covert channel); keep only the
			// effective negative-caching TTL capped to VirtualDNS TTL.
			ans.hasSOA = true
			ans.soaTTL = min(ah.TTL, soa.MinTTL, maxNegTTL)
			continue
		}
		if err := p.SkipAuthority(); err != nil {
			return dohAnswer{rcode: dnsmessage.RCodeServerFailure}, err
		}
	}
	for {
		ah, err := p.AdditionalHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return dohAnswer{rcode: dnsmessage.RCodeServerFailure}, err
		}
		if !ans.hasEDE && ah.Type == dnsmessage.TypeOPT {
			opt, oerr := p.OPTResource()
			if oerr != nil {
				return dohAnswer{rcode: dnsmessage.RCodeServerFailure}, oerr
			}
			for _, o := range opt.Options {
				// Preserve only allowlisted 2-byte RFC 8914 policy INFO-CODEs; strip
				// EXTRA-TEXT and unrelated EDNS options so upstream cannot smuggle data.
				if o.Code == edns0OptionCodeEDE && len(o.Data) >= 2 {
					code := binary.BigEndian.Uint16(o.Data[:2])
					if isAllowedPolicyEDE(code) {
						ans.edeCode = code
						ans.hasEDE = true
						break
					}
				}
			}
			continue
		}
		if err := p.SkipAdditional(); err != nil {
			return dohAnswer{rcode: dnsmessage.RCodeServerFailure}, err
		}
	}
	return ans, nil
}

func buildDoHNegativeResponse(qhdr dnsmessage.Header, q dnsmessage.Question, ans dohAnswer, guestHasEDNS bool) ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 0, 512), dnsmessage.Header{
		ID:                 qhdr.ID,
		Response:           true,
		OpCode:             qhdr.OpCode,
		Authoritative:      true,
		RecursionDesired:   qhdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              ans.rcode,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if ans.hasSOA {
		if err := b.StartAuthorities(); err != nil {
			return nil, err
		}
		soaHdr := dnsmessage.ResourceHeader{
			Name:  dnsmessage.MustNewName("."),
			Type:  dnsmessage.TypeSOA,
			Class: dnsmessage.ClassINET,
			TTL:   ans.soaTTL,
		}
		if err := b.SOAResource(soaHdr, dnsmessage.SOAResource{
			NS:     dnsmessage.MustNewName("blocked.agents.net."),
			MBox:   dnsmessage.MustNewName("hostmaster.agents.net."),
			Serial: 1,
			MinTTL: ans.soaTTL,
		}); err != nil {
			return nil, err
		}
	}
	if guestHasEDNS && ans.hasEDE {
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
				Data: binary.BigEndian.AppendUint16(nil, ans.edeCode),
			}},
		}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

func buildDNSResponse(
	qhdr dnsmessage.Header,
	q dnsmessage.Question,
	rcode dnsmessage.RCode,
	addr netip.Addr,
	includeAnswer bool,
	ttl time.Duration,
) ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 0, 512), dnsmessage.Header{
		ID:                 qhdr.ID,
		Response:           true,
		OpCode:             qhdr.OpCode,
		Authoritative:      true,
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
	if includeAnswer {
		if err := b.StartAnswers(); err != nil {
			return nil, err
		}
		rh := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: ttlSeconds(ttl)}
		if q.Type == dnsmessage.TypeA {
			if err := b.AResource(rh, dnsmessage.AResource{A: addr.As4()}); err != nil {
				return nil, err
			}
		} else {
			if err := b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: addr.As16()}); err != nil {
				return nil, err
			}
		}
	}
	return b.Finish()
}
