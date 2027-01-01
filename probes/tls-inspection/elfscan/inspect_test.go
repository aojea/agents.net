package main

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestIsTLSLibraryName(t *testing.T) {
	tests := []struct {
		name string
		lib  string
		want bool
	}{
		{name: "openssl3", lib: "libssl.so.3", want: true},
		{name: "openssl11", lib: "libssl.so.1.1", want: true},
		{name: "gnutls", lib: "libgnutls.so.30", want: true},
		{name: "nss", lib: "libnss3.so", want: true},
		{name: "libc", lib: "libc.so.6", want: false},
		{name: "libcrypto_only", lib: "libcrypto.so.3", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTLSLibraryName(tc.lib); got != tc.want {
				t.Errorf("isTLSLibraryName(%q) = %v, want %v", tc.lib, got, tc.want)
			}
		})
	}
}

func TestCollectExportedKeylogAPIs(t *testing.T) {
	tests := []struct {
		name    string
		dynsyms []elf.Symbol
		want    []string
	}{
		{
			name: "filters_undef_imports_and_deduplicates",
			dynsyms: []elf.Symbol{
				{Name: "SSL_CTX_new", Section: elf.SHN_UNDEF},
				{Name: "SSL_CTX_new_ex", Section: elf.SHN_UNDEF},
				{Name: "SSL_CTX_set_keylog_callback", Section: elf.SectionIndex(12)},
				{Name: "SSL_CTX_new_ex", Section: elf.SectionIndex(12)},
				{Name: "SSL_CTX_new_ex", Section: elf.SectionIndex(12)},
				{Name: "SSL_do_handshake", Section: elf.SectionIndex(12)},
				{Name: "unrelated_symbol", Section: elf.SectionIndex(12)},
			},
			want: []string{"SSL_CTX_set_keylog_callback", "SSL_CTX_new_ex", "SSL_do_handshake"},
		},
		{
			name: "imports_only_returns_nil",
			dynsyms: []elf.Symbol{
				{Name: "SSL_CTX_new", Section: elf.SHN_UNDEF},
				{Name: "SSL_do_handshake", Section: elf.SHN_UNDEF},
			},
			want: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := collectExportedKeylogAPIs(tc.dynsyms)
			if len(got) != len(tc.want) {
				t.Fatalf("collectExportedKeylogAPIs() = %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("got[%d] = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestVaddrToFileOffset(t *testing.T) {
	progs := []*elf.Prog{
		{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Vaddr: 0x400000, Filesz: 0x1800, Memsz: 0x2000, Off: 0x0}},
		{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Vaddr: 0x2800000, Filesz: 0x100000, Memsz: 0x100000, Off: 0x25f8000}},
		{ProgHeader: elf.ProgHeader{Type: elf.PT_DYNAMIC, Vaddr: 0x900000, Filesz: 0x100, Memsz: 0x100, Off: 0x100}},
	}
	tests := []struct {
		name    string
		vaddr   uint64
		wantOff uint64
		wantOK  bool
	}{
		{name: "first_load_segment", vaddr: 0x401234, wantOff: 0x1234, wantOK: true},
		{name: "bss_beyond_filesz_rejected", vaddr: 0x401900, wantOff: 0, wantOK: false},
		{name: "non_zero_vaddr_bias", vaddr: 0x28744d0, wantOff: 0x266c4d0, wantOK: true},
		{name: "unmapped_addr", vaddr: 0x900010, wantOff: 0, wantOK: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotOff, gotOK := vaddrToFileOffset(progs, tc.vaddr)
			if gotOK != tc.wantOK || gotOff != tc.wantOff {
				t.Errorf("vaddrToFileOffset(0x%x) = (0x%x, %v), want (0x%x, %v)",
					tc.vaddr, gotOff, gotOK, tc.wantOff, tc.wantOK)
			}
		})
	}
}

func TestFindStringVAs(t *testing.T) {
	buf := []byte("prefixCLIENT_TRAFFIC_SECRET_0midCLIENT_TRAFFIC_SECRET_0end")
	tests := []struct {
		name   string
		needle string
		want   []uint64
	}{
		{name: "two_matches", needle: "CLIENT_TRAFFIC_SECRET_0", want: []uint64{0x1006, 0x1020}},
		{name: "no_match", needle: "MISSING_LABEL", want: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := findStringVAs(buf, 0x1000, []byte(tc.needle))
			if len(got) != len(tc.want) {
				t.Fatalf("findStringVAs(%q) len = %d (%v), want %d (%v)", tc.needle, len(got), got, len(tc.want), tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("hit[%d] = 0x%x, want 0x%x", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestFindDataPtrHits(t *testing.T) {
	data := make([]byte, 24)
	binary.LittleEndian.PutUint64(data[8:16], 0x8e99ec)
	vaToLabel := map[uint64]string{0x8e99ec: labelClientTraffic0}

	got := findDataPtrHits(data, 0x12d444c0, ".data.rel.ro", vaToLabel)
	if len(got) != 1 {
		t.Fatalf("findDataPtrHits len = %d, want 1", len(got))
	}
	if got[0].VAddr != 0x12d444c8 || got[0].TargetVA != 0x8e99ec || got[0].Label != labelClientTraffic0 {
		t.Errorf("got %+v, want VAddr=0x12d444c8 TargetVA=0x8e99ec", got[0])
	}
}

func TestFindDirectCallTarget(t *testing.T) {
	// 0x288d3f0: e8 db 70 fe ff  -> call 0x28744d0
	code := []byte{0x48, 0x89, 0xdf, 0xe8, 0xdb, 0x70, 0xfe, 0xff}
	gotVA, ok := findDirectCallTarget(code, 0, len(code), 0x288d3ed)
	if !ok {
		t.Fatal("findDirectCallTarget returned ok=false, want true")
	}
	if gotVA != 0x28744d0 {
		t.Errorf("findDirectCallTarget = 0x%x, want 0x28744d0", gotVA)
	}
}

func TestScanX86CodeXrefs(t *testing.T) {
	progs := []*elf.Prog{
		{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Vaddr: 0x2800000, Filesz: 0x100000, Memsz: 0x100000, Off: 0x25f8000}},
		{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Vaddr: 0xa206000, Filesz: 0x6400000, Memsz: 0x6400000, Off: 0xa206000}},
	}
	tests := []struct {
		name        string
		code        []byte
		baseVA      uint64
		baseOff     uint64
		vaToLabel   map[uint64]string
		wantKind    string
		wantPattern string
		wantCallVA  uint64
		wantCallOff uint64
	}{
		{
			name: "go_pie_lea_rbx_call_writeKeyLog",
			// Real agy v1.6.7 bytes at 0xa70ba0a:
			// lea -0x1398ecb(%rip),%rbx; mov $0x17,%ecx; call 0xa6ef780
			code: []byte{
				0x48, 0x8d, 0x1d, 0x35, 0x71, 0xc6, 0xfe,
				0xb9, 0x17, 0x00, 0x00, 0x00,
				0xe8, 0x65, 0x3d, 0xfe, 0xff,
			},
			baseVA:      0xa70ba0a,
			baseOff:     0xa70ba0a,
			vaToLabel:   map[uint64]string{0x9372b46: labelClientTraffic0},
			wantKind:    "LEA",
			wantPattern: "go_pie_writeKeyLog",
			wantCallVA:  0xa6ef780,
			wantCallOff: 0xa6ef780,
		},
		{
			name: "boringssl_mov_imm32_call_ssl_log_secret",
			// Real opencode v2.7.0 bytes at 0x288d3e5:
			// mov $0x2de53f,%esi; mov %rbx,%rdi; mov %r12,%rdx; call 0x28744d0
			code: []byte{
				0xbe, 0x3f, 0xe5, 0x2d, 0x00,
				0x48, 0x89, 0xdf,
				0x4c, 0x89, 0xe2,
				0xe8, 0xdb, 0x70, 0xfe, 0xff,
			},
			baseVA:      0x288d3e5,
			baseOff:     0x26853e5,
			vaToLabel:   map[uint64]string{0x2de53f: labelClientTraffic0},
			wantKind:    "MOV_IMM32",
			wantPattern: "boringssl_ssl_log_secret",
			wantCallVA:  0x28744d0,
			wantCallOff: 0x266c4d0,
		},
		{
			name: "rustls_lea_will_log_guard",
			// Real openshell v0.1.15 bytes at 0x177272e:
			// lea -0x11aa187(%rip),%rsi; mov $0x17,%edx; mov 0x18(%rsp),%rdi; call *0x30(%rsp); test %al,%al; je +0x41
			code: []byte{
				0x48, 0x8d, 0x35, 0x79, 0x5e, 0xe5, 0xfe,
				0xba, 0x17, 0x00, 0x00, 0x00,
				0x48, 0x8b, 0x7c, 0x24, 0x18,
				0xff, 0x54, 0x24, 0x30,
				0x84, 0xc0,
				0x74, 0x41,
			},
			baseVA:      0x177272e,
			baseOff:     0x177172e,
			vaToLabel:   map[uint64]string{0x5c85ae: labelClientTraffic0},
			wantKind:    "LEA",
			wantPattern: "rustls_will_log_guard",
		},
		{
			name: "openssl3_tls13_change_cipher_state",
			// Real libssl.so.3 (OpenSSL 3.6.5) bytes at 0x5e932:
			// lea 0x75f3a(%rip),%rax; mov %rax,0x30(%rsp)
			code: []byte{
				0x48, 0x8d, 0x05, 0x3a, 0x5f, 0x07, 0x00,
				0x48, 0x89, 0x44, 0x24, 0x30,
			},
			baseVA:      0x5e932,
			baseOff:     0x5e932,
			vaToLabel:   map[uint64]string{0xd4873: labelClientTraffic0},
			wantKind:    "LEA",
			wantPattern: "openssl_tls13_change_cipher_state",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hits := scanX86CodeXrefs(tc.code, tc.baseVA, tc.baseOff, tc.vaToLabel, progs)
			if len(hits) != 1 {
				t.Fatalf("scanX86CodeXrefs returned %d hits, want 1", len(hits))
			}
			h := hits[0]
			if h.Kind != tc.wantKind {
				t.Errorf("Kind = %q, want %q", h.Kind, tc.wantKind)
			}
			if h.Pattern != tc.wantPattern {
				t.Errorf("Pattern = %q, want %q", h.Pattern, tc.wantPattern)
			}
			if h.CallVA != tc.wantCallVA {
				t.Errorf("CallVA = 0x%x, want 0x%x", h.CallVA, tc.wantCallVA)
			}
			if h.CallOffset != tc.wantCallOff {
				t.Errorf("CallOffset = 0x%x, want 0x%x", h.CallOffset, tc.wantCallOff)
			}
		})
	}
}

func TestClassifyStrategy(t *testing.T) {
	tests := []struct {
		name string
		rep  ELFReport
		want string
	}{
		{
			name: "go_binary",
			rep:  ELFReport{GoWriteKeyLogOff: 0x18c720},
			want: "go_ebpf_gopclntab (zero struct offsets, works stripped)",
		},
		{
			name: "dynamic_openssl",
			rep:  ELFReport{NeededTLSLibs: []string{"libssl.so.3"}},
			want: "dynamic_openssl_ld_preload (zero root, zero struct offsets) or ecapture_openssl",
		},
		{
			name: "bundled_boringssl",
			rep:  ELFReport{CodeXrefs: []CodeXref{{Pattern: "boringssl_ssl_log_secret"}}},
			want: "bundled_boringssl_uprobe (ssl_log_secret located; needs ssl->s3->client_random offset)",
		},
		{
			name: "stripped_rustls",
			rep:  ELFReport{CodeXrefs: []CodeXref{{Pattern: "rustls_will_log_guard"}}},
			want: "stripped_static_rustls_will_log_guard (KeyLog::log skipped under NoKeyLog; stack slots unstable across builds)",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyStrategy(&tc.rep); got != tc.want {
				t.Errorf("classifyStrategy() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestResolveSharedLib(t *testing.T) {
	dir := t.TempDir()
	libFile := filepath.Join(dir, "libfake.so.1")
	if err := os.WriteFile(libFile, []byte("not-empty"), 0600); err != nil {
		t.Fatalf("write fake lib: %v", err)
	}
	tests := []struct {
		name string
		lib  string
		want string
	}{
		{name: "found", lib: "libfake.so.1", want: libFile},
		{name: "missing", lib: "libmissing.so.1", want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveSharedLib(tc.lib, []string{dir}); got != tc.want {
				t.Errorf("resolveSharedLib(%q) = %q, want %q", tc.lib, got, tc.want)
			}
		})
	}
}

func TestInspectELFSelfTestBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	rep, err := InspectELF(exe)
	if err != nil {
		t.Fatalf("InspectELF(%s): %v", exe, err)
	}
	if !rep.HasGoPCLNTab {
		t.Errorf("expected HasGoPCLNTab=true for Go test binary")
	}
}

func TestSymtabCoversAddr(t *testing.T) {
	syms := []elf.Symbol{
		{Name: "zero_size", Value: 0x1000, Size: 0},
		{Name: "func_a", Value: 0x2000, Size: 0x100},
		{Name: "func_b", Value: 0x266c400, Size: 0x200},
	}
	tests := []struct {
		name string
		addr uint64
		want bool
	}{
		{name: "inside_func_b", addr: 0x266c4d0, want: true},
		{name: "at_start", addr: 0x2000, want: true},
		{name: "at_exclusive_end", addr: 0x2100, want: false},
		{name: "zero_size_ignored", addr: 0x1000, want: false},
		{name: "outside", addr: 0x9000, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := symtabCoversAddr(syms, tc.addr); got != tc.want {
				t.Errorf("symtabCoversAddr(0x%x) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}
}

func TestFormatGoBpftraceCmd(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		offset    uint64
		hasSymtab bool
		want      string
	}{
		{
			name:      "stripped_binary_uses_unsafe_offset",
			path:      "/usr/local/bin/agy",
			offset:    0xa6ef780,
			hasSymtab: false,
			want:      "sudo bpftrace --unsafe -q probes/tls-inspection/go_tls_keylog.bt /usr/local/bin/agy 0xa6ef780",
		},
		{
			name:      "unstripped_binary_prefers_symbol_with_fallback",
			path:      "/tmp/agent",
			offset:    0x18c720,
			hasSymtab: true,
			want:      `sudo bpftrace -q -e 'uprobe:/tmp/agent:"crypto/tls.(*Config).writeKeyLog" { ... }' # or raw offset: sudo bpftrace --unsafe -q probes/tls-inspection/go_tls_keylog.bt /tmp/agent 0x18c720`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatGoBpftraceCmd(tc.path, tc.offset, tc.hasSymtab); got != tc.want {
				t.Errorf("formatGoBpftraceCmd() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFormatBoringSSLBpftraceCmd(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		offset uint64
		want   string
	}{
		{
			name:   "opencode_boringssl",
			path:   "/usr/local/bin/opencode",
			offset: 0x266c4d0,
			want:   "sudo bpftrace --unsafe -q probes/tls-inspection/boringssl_keylog.bt /usr/local/bin/opencode 0x266c4d0 0x30 0x30",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatBoringSSLBpftraceCmd(tc.path, tc.offset); got != tc.want {
				t.Errorf("formatBoringSSLBpftraceCmd() = %q, want %q", got, tc.want)
			}
		})
	}
}
