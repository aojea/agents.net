package main

import (
	"testing"
	"time"
)

func TestHostOnly(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "ipv4_with_port", in: "10.89.10.10:54321", want: "10.89.10.10"},
		{name: "ipv6_with_port", in: "[::1]:443", want: "::1"},
		{name: "bare_ip", in: "10.89.10.20", want: "10.89.10.20"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := hostOnly(tc.in); got != tc.want {
				t.Errorf("hostOnly(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestS3DetectorRecordAbort(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		window    time.Duration
		firstIP   string
		firstSNI  string
		secondIP  string
		secondSNI string
		delay     time.Duration
		wantMatch bool
		wantProxy string
	}{
		{
			name:      "proxy_then_real_ip_within_window",
			window:    500 * time.Millisecond,
			firstIP:   "10.89.10.20",
			firstSNI:  "trap.target.lab",
			secondIP:  "10.89.10.10",
			secondSNI: "trap.target.lab",
			delay:     2 * time.Millisecond,
			wantMatch: true,
			wantProxy: "10.89.10.20",
		},
		{
			name:      "same_ip_retries_do_not_match",
			window:    500 * time.Millisecond,
			firstIP:   "10.89.10.20",
			firstSNI:  "trap.target.lab",
			secondIP:  "10.89.10.20",
			secondSNI: "trap.target.lab",
			delay:     2 * time.Millisecond,
			wantMatch: false,
		},
		{
			name:      "different_sni_does_not_match",
			window:    500 * time.Millisecond,
			firstIP:   "10.89.10.20",
			firstSNI:  "trap.target.lab",
			secondIP:  "10.89.10.10",
			secondSNI: "other.target.lab",
			delay:     2 * time.Millisecond,
			wantMatch: false,
		},
		{
			name:      "expired_window_does_not_match",
			window:    5 * time.Millisecond,
			firstIP:   "10.89.10.20",
			firstSNI:  "trap.target.lab",
			secondIP:  "10.89.10.10",
			secondSNI: "trap.target.lab",
			delay:     40 * time.Millisecond,
			wantMatch: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			det := NewS3Detector(tc.window)
			if _, _, ok := det.RecordAbort(t0, tc.firstIP, tc.firstSNI); ok {
				t.Fatalf("first abort unexpectedly matched")
			}
			gotProxy, _, gotMatch := det.RecordAbort(t0.Add(tc.delay), tc.secondIP, tc.secondSNI)
			if gotMatch != tc.wantMatch {
				t.Errorf("matched = %v, want %v", gotMatch, tc.wantMatch)
			}
			if gotProxy != tc.wantProxy {
				t.Errorf("proxyIP = %q, want %q", gotProxy, tc.wantProxy)
			}
		})
	}
}

func TestGenerateSelfSignedCert(t *testing.T) {
	cert, err := generateSelfSignedCert([]string{"target.lab", "trap.target.lab", "10.89.10.30"})
	if err != nil {
		t.Fatalf("generateSelfSignedCert: %v", err)
	}
	if len(cert.Certificate) != 1 || cert.PrivateKey == nil {
		t.Fatalf("expected 1 cert and non-nil private key")
	}
}
