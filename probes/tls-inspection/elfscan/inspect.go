// Package main inspects Linux x86-64 ELF binaries to identify their TLS stack
// and locate non-MITM keylog hook points (Go .gopclntab, dynamic libssl.so,
// stripped BoringSSL ssl_log_secret via code cross-reference, OpenSSL 3.x
// tls13_change_cipher_state, and Rustls will_log() short-circuit branches).
package main

import (
	"bytes"
	"debug/elf"
	"debug/gosym"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	goWriteKeyLogSymbol  = "crypto/tls.(*Config).writeKeyLog"
	labelClientTraffic0  = "CLIENT_TRAFFIC_SECRET_0"
	labelClientHandshake = "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
)

// StringHit records a keylog label found in a read-only ELF section.
type StringHit struct {
	Label   string
	Section string
	VAddr   uint64
}

// CodeXref records an x86-64 instruction referencing a keylog label string.
type CodeXref struct {
	Kind          string // "LEA" (RIP-relative) or "MOV_IMM32" (non-PIE absolute)
	Label         string
	VAddr         uint64
	FileOffset    uint64
	TargetVA      uint64
	Pattern       string // "boringssl_ssl_log_secret", "rustls_will_log_guard", "openssl_tls13_change_cipher_state", or "unknown"
	CallVA        uint64
	CallOffset    uint64
	SymtabOverlap bool
}

// DataPtrHit records a 64-bit pointer in a data section pointing to a keylog label.
type DataPtrHit struct {
	Section  string
	VAddr    uint64
	Label    string
	TargetVA uint64
}

// ELFReport summarizes TLS keylogging feasibility for a single ELF binary.
type ELFReport struct {
	Path               string
	ELFType            string
	Machine            string
	HasSymtab          bool
	HasGoPCLNTab       bool
	DebugLink          string
	NeededTLSLibs      []string
	ExportedKeylogAPIs []string
	GoWriteKeyLogVA    uint64
	GoWriteKeyLogOff   uint64
	StringHits         []StringHit
	CodeXrefs          []CodeXref
	DataPtrHits        []DataPtrHit
	Strategy           string
}

type sectionSlice struct {
	name  string
	vaddr uint64
	off   uint64
	data  []byte
}

// InspectELF parses an ELF binary and classifies its TLS keylog hook surface.
func InspectELF(path string) (*ELFReport, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve path: %w", err)
	}
	f, err := elf.Open(absPath)
	if err != nil {
		return nil, fmt.Errorf("open elf: %w", err)
	}
	defer f.Close()

	rep := &ELFReport{
		Path:         absPath,
		ELFType:      f.Type.String(),
		Machine:      f.Machine.String(),
		HasSymtab:    f.Section(".symtab") != nil,
		HasGoPCLNTab: f.Section(".gopclntab") != nil,
	}

	if dl := f.Section(".gnu_debuglink"); dl != nil {
		if raw, err := dl.Data(); err == nil {
			if idx := bytes.IndexByte(raw, 0); idx > 0 {
				rep.DebugLink = string(raw[:idx])
			}
		}
	}

	rep.NeededTLSLibs = collectTransitiveTLSLibs(f, absPath, defaultLibSearchDirs())

	if dynsyms, err := f.DynamicSymbols(); err == nil {
		rep.ExportedKeylogAPIs = collectExportedKeylogAPIs(dynsyms)
	}

	if rep.HasGoPCLNTab {
		if va, off, ok := resolveGoWriteKeyLog(f); ok {
			rep.GoWriteKeyLogVA = va
			rep.GoWriteKeyLogOff = off
		}
	}

	if f.Machine == elf.EM_X86_64 {
		if err := scanTLSXrefs(f, rep); err != nil {
			return nil, err
		}
		if rep.HasSymtab {
			if syms, err := f.Symbols(); err == nil {
				for i := range rep.CodeXrefs {
					if rep.CodeXrefs[i].CallOffset != 0 {
						rep.CodeXrefs[i].SymtabOverlap = symtabCoversAddr(syms, rep.CodeXrefs[i].CallOffset)
					}
				}
			}
		}
	}

	rep.Strategy = classifyStrategy(rep)
	return rep, nil
}

// symtabCoversAddr reports whether any function symbol in syms covers addr as a
// virtual address. When bpftrace receives a numeric hex offset on an ELF binary
// that still has .symtab, it tries symbol vaddr resolution before falling back
// to raw file offset, so an overlap warns that raw file_offset could resolve to
// an unrelated symbol.
func symtabCoversAddr(syms []elf.Symbol, addr uint64) bool {
	for _, s := range syms {
		if s.Value == 0 || s.Size == 0 {
			continue
		}
		if addr >= s.Value && addr < s.Value+s.Size {
			return true
		}
	}
	return false
}

// formatGoBpftraceCmd returns the recommended bpftrace command for hooking
// crypto/tls.(*Config).writeKeyLog on a Go ELF binary.
func formatGoBpftraceCmd(path string, offset uint64, hasSymtab bool) string {
	if hasSymtab {
		return fmt.Sprintf("sudo bpftrace -q -e 'uprobe:%s:\"%s\" { ... }' # or raw offset: sudo bpftrace --unsafe -q probes/tls-inspection/go_tls_keylog.bt %s 0x%x",
			path, goWriteKeyLogSymbol, path, offset)
	}
	return fmt.Sprintf("sudo bpftrace --unsafe -q probes/tls-inspection/go_tls_keylog.bt %s 0x%x",
		path, offset)
}

// formatBoringSSLBpftraceCmd returns the recommended bpftrace command for
// hooking bundled BoringSSL ssl_log_secret at a raw file offset.
func formatBoringSSLBpftraceCmd(path string, offset uint64) string {
	return fmt.Sprintf("sudo bpftrace --unsafe -q probes/tls-inspection/boringssl_keylog.bt %s 0x%x 0x30 0x30",
		path, offset)
}

func defaultLibSearchDirs() []string {
	return []string{
		"/lib/x86_64-linux-gnu",
		"/usr/lib/x86_64-linux-gnu",
		"/lib64",
		"/usr/lib64",
		"/lib",
		"/usr/lib",
	}
}

// collectTransitiveTLSLibs walks DT_NEEDED entries safely using debug/elf (without
// invoking the dynamic linker) up to depth 3 to find direct or transitive TLS
// shared libraries such as curl -> libcurl.so.4 -> libssl.so.3.
func collectTransitiveTLSLibs(root *elf.File, rootPath string, searchDirs []string) []string {
	var found []string
	seen := make(map[string]bool)

	type item struct {
		name  string
		depth int
		via   string
	}
	var queue []item
	if libs, err := root.ImportedLibraries(); err == nil {
		for _, lib := range libs {
			queue = append(queue, item{name: lib, depth: 1})
		}
	}

	dirs := append([]string{filepath.Dir(rootPath)}, searchDirs...)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if seen[cur.name] {
			continue
		}
		seen[cur.name] = true

		if isTLSLibraryName(cur.name) {
			entry := cur.name
			if cur.via != "" {
				entry = cur.name + " (via " + cur.via + ")"
			}
			if !slices.Contains(found, entry) {
				found = append(found, entry)
			}
			continue
		}
		if cur.depth >= 3 {
			continue
		}
		libPath := resolveSharedLib(cur.name, dirs)
		if libPath == "" {
			continue
		}
		lf, err := elf.Open(libPath)
		if err != nil {
			continue
		}
		subLibs, err := lf.ImportedLibraries()
		lf.Close()
		if err != nil {
			continue
		}
		via := cur.name
		if cur.via != "" {
			via = cur.via + "->" + cur.name
		}
		for _, sub := range subLibs {
			if !seen[sub] {
				queue = append(queue, item{name: sub, depth: cur.depth + 1, via: via})
			}
		}
	}
	return found
}

func resolveSharedLib(name string, dirs []string) string {
	for _, d := range dirs {
		cand := filepath.Join(d, name)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

func isTLSLibraryName(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range []string{"libssl.so", "libgnutls.so", "libnss3.so", "libwolfssl.so"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// collectExportedKeylogAPIs returns deduplicated OpenSSL keylog/lifecycle API
// names that are defined (exported, not SHN_UNDEF imports) in dynsyms.
func collectExportedKeylogAPIs(dynsyms []elf.Symbol) []string {
	var apis []string
	for _, s := range dynsyms {
		if s.Section == elf.SHN_UNDEF {
			continue
		}
		switch s.Name {
		case "SSL_CTX_set_keylog_callback", "SSL_CTX_new", "SSL_CTX_new_ex", "SSL_do_handshake":
			if !slices.Contains(apis, s.Name) {
				apis = append(apis, s.Name)
			}
		}
	}
	return apis
}

func vaddrToFileOffset(progs []*elf.Prog, vaddr uint64) (uint64, bool) {
	for _, p := range progs {
		if p.Type == elf.PT_LOAD && vaddr >= p.Vaddr && vaddr < p.Vaddr+p.Filesz {
			return vaddr - p.Vaddr + p.Off, true
		}
	}
	return 0, false
}

func resolveGoWriteKeyLog(f *elf.File) (uint64, uint64, bool) {
	pclnSec := f.Section(".gopclntab")
	textSec := f.Section(".text")
	if pclnSec == nil || textSec == nil {
		return 0, 0, false
	}
	pclnData, err := pclnSec.Data()
	if err != nil {
		return 0, 0, false
	}
	lt := gosym.NewLineTable(pclnData, textSec.Addr)
	tab, err := gosym.NewTable(nil, lt)
	if err != nil {
		return 0, 0, false
	}
	fn := tab.LookupFunc(goWriteKeyLogSymbol)
	if fn == nil {
		return 0, 0, false
	}
	off, ok := vaddrToFileOffset(f.Progs, fn.Entry)
	if !ok {
		return 0, 0, false
	}
	return fn.Entry, off, true
}

func scanTLSXrefs(f *elf.File, rep *ELFReport) error {
	var execSecs []sectionSlice
	var roSecs []sectionSlice

	for _, s := range f.Sections {
		if s.Size == 0 || s.Type == elf.SHT_NOBITS || (s.Flags&elf.SHF_ALLOC) == 0 {
			continue
		}
		if (s.Flags & elf.SHF_EXECINSTR) != 0 {
			data, err := s.Data()
			if err != nil {
				return fmt.Errorf("read exec section %s: %w", s.Name, err)
			}
			execSecs = append(execSecs, sectionSlice{name: s.Name, vaddr: s.Addr, off: s.Offset, data: data})
		} else {
			data, err := s.Data()
			if err != nil {
				return fmt.Errorf("read data section %s: %w", s.Name, err)
			}
			roSecs = append(roSecs, sectionSlice{name: s.Name, vaddr: s.Addr, off: s.Offset, data: data})
		}
	}

	needles := []string{labelClientTraffic0, labelClientHandshake}
	vaToLabel := make(map[uint64]string)
	for _, ro := range roSecs {
		for _, needle := range needles {
			for _, va := range findStringVAs(ro.data, ro.vaddr, []byte(needle)) {
				rep.StringHits = append(rep.StringHits, StringHit{
					Label:   needle,
					Section: ro.name,
					VAddr:   va,
				})
				vaToLabel[va] = needle
			}
		}
	}
	if len(vaToLabel) == 0 {
		return nil
	}

	for _, ex := range execSecs {
		xrefs := scanX86CodeXrefs(ex.data, ex.vaddr, ex.off, vaToLabel, f.Progs)
		rep.CodeXrefs = append(rep.CodeXrefs, xrefs...)
	}

	for _, ro := range roSecs {
		rep.DataPtrHits = append(rep.DataPtrHits, findDataPtrHits(ro.data, ro.vaddr, ro.name, vaToLabel)...)
	}

	return nil
}

// findStringVAs returns virtual addresses of all occurrences of needle in data.
func findStringVAs(data []byte, baseVA uint64, needle []byte) []uint64 {
	var hits []uint64
	start := 0
	for {
		idx := bytes.Index(data[start:], needle)
		if idx < 0 {
			break
		}
		pos := start + idx
		hits = append(hits, baseVA+uint64(pos))
		start = pos + 1
	}
	return hits
}

// findDataPtrHits finds 8-byte aligned little-endian pointers in a data section
// that point to any VA in vaToLabel.
func findDataPtrHits(data []byte, baseVA uint64, secName string, vaToLabel map[uint64]string) []DataPtrHit {
	var hits []DataPtrHit
	for i := 0; i+8 <= len(data); i += 8 {
		ptr := binary.LittleEndian.Uint64(data[i : i+8])
		if label, ok := vaToLabel[ptr]; ok {
			hits = append(hits, DataPtrHit{
				Section:  secName,
				VAddr:    baseVA + uint64(i),
				Label:    label,
				TargetVA: ptr,
			})
		}
	}
	return hits
}

// scanX86CodeXrefs scans x86-64 machine code for RIP-relative LEA instructions
// and non-PIE MOV r32, imm32 instructions referencing any VA in vaToLabel.
func scanX86CodeXrefs(code []byte, baseVA, baseOff uint64, vaToLabel map[uint64]string, progs []*elf.Prog) []CodeXref {
	var hits []CodeXref

	// 1. RIP-relative LEA: 48 8d [modrm & 0xc7 == 0x05] disp32  or  4c 8d ...
	for _, pat := range [][]byte{{0x48, 0x8d}, {0x4c, 0x8d}} {
		start := 0
		for {
			idx := bytes.Index(code[start:], pat)
			if idx < 0 {
				break
			}
			i := start + idx
			start = i + 1
			if i+7 > len(code) {
				break
			}
			modrm := code[i+2]
			if (modrm & 0xc7) != 0x05 {
				continue
			}
			disp := int32(binary.LittleEndian.Uint32(code[i+3 : i+7]))
			ea := uint64(int64(baseVA+uint64(i)+7) + int64(disp))
			label, ok := vaToLabel[ea]
			if !ok {
				continue
			}
			xref := CodeXref{
				Kind:       "LEA",
				Label:      label,
				VAddr:      baseVA + uint64(i),
				FileOffset: baseOff + uint64(i),
				TargetVA:   ea,
			}
			classifyCallSite(code, i, 7, modrm, baseVA, progs, &xref)
			hits = append(hits, xref)
		}
	}

	// 2. Non-PIE absolute MOV r32, imm32: opcode b8..bf + imm32 (4 bytes).
	for targetVA, label := range vaToLabel {
		if targetVA == 0 || targetVA >= 0x100000000 {
			continue
		}
		var imm [4]byte
		binary.LittleEndian.PutUint32(imm[:], uint32(targetVA))
		start := 0
		for {
			idx := bytes.Index(code[start:], imm[:])
			if idx < 0 {
				break
			}
			pos := start + idx
			start = pos + 1
			if pos < 1 {
				continue
			}
			op := code[pos-1]
			if op < 0xb8 || op > 0xbf {
				continue
			}
			insIdx := pos - 1
			xref := CodeXref{
				Kind:       "MOV_IMM32",
				Label:      label,
				VAddr:      baseVA + uint64(insIdx),
				FileOffset: baseOff + uint64(insIdx),
				TargetVA:   targetVA,
			}
			classifyCallSite(code, insIdx, 5, op, baseVA, progs, &xref)
			hits = append(hits, xref)
		}
	}

	return hits
}

// classifyCallSite inspects the bytes immediately following a label load to
// distinguish BoringSSL ssl_log_secret, Rustls will_log() guard, and OpenSSL 3.x.
func classifyCallSite(code []byte, insIdx, insLen int, opOrModRM byte, baseVA uint64, progs []*elf.Prog, xref *CodeXref) {
	after := insIdx + insLen
	winEnd := min(after+24, len(code))
	win := code[after:winEnd]

	// Rustls pattern: loads label into %rsi (modrm=0x35), immediately followed by
	// mov $len, %edx (ba <len> 00 00 00), then indirect call + test %al,%al (84 c0) + je (74 or 0f 84).
	expectedLen := byte(len(xref.Label))
	movEdxLen := []byte{0xba, expectedLen, 0x00, 0x00, 0x00}
	if bytes.HasPrefix(win, movEdxLen) {
		rest := win[len(movEdxLen):]
		testIdx := bytes.Index(rest, []byte{0x84, 0xc0})
		if testIdx >= 0 && testIdx+2 < len(rest) {
			next := rest[testIdx+2]
			if next == 0x74 || (next == 0x0f && testIdx+3 < len(rest) && rest[testIdx+3] == 0x84) {
				xref.Pattern = "rustls_will_log_guard"
				return
			}
		}
	}

	// Go PIE (cgo/external-linked stripped binary without .gopclntab section):
	// Go 1.17+ amd64 register ABI loads label.ptr into %rbx (modrm=0x1d),
	// immediately followed by mov $len, %ecx (b9 <len> 00 00 00) and direct
	// `call rel32` (0xe8) to crypto/tls.(*Config).writeKeyLog.
	if xref.Kind == "LEA" && opOrModRM == 0x1d {
		movEcxLen := []byte{0xb9, expectedLen, 0x00, 0x00, 0x00}
		if bytes.HasPrefix(win, movEcxLen) {
			if callVA, ok := findDirectCallTarget(code, after+len(movEcxLen), min(after+len(movEcxLen)+8, len(code)), baseVA); ok {
				xref.Pattern = "go_pie_writeKeyLog"
				xref.CallVA = callVA
				if off, ok := vaddrToFileOffset(progs, callVA); ok {
					xref.CallOffset = off
				}
				return
			}
		}
	}

	// BoringSSL pattern: loads label into arg1 (%esi via 0xbe, or %rsi via modrm 0x35),
	// followed within ~16 bytes by direct `call rel32` (0xe8) to ssl_log_secret.
	loadsRSI := (xref.Kind == "MOV_IMM32" && opOrModRM == 0xbe) || (xref.Kind == "LEA" && opOrModRM == 0x35)
	if loadsRSI {
		if callVA, ok := findDirectCallTarget(code, after, min(after+16, len(code)), baseVA); ok {
			xref.Pattern = "boringssl_ssl_log_secret"
			xref.CallVA = callVA
			if off, ok := vaddrToFileOffset(progs, callVA); ok {
				xref.CallOffset = off
			}
			return
		}
	}

	// OpenSSL 3.x pattern: loads label into %rax (modrm=0x05) and stores it onto
	// the stack frame (`48 89 44 24 xx`) inside tls13_change_cipher_state.
	if xref.Kind == "LEA" && opOrModRM == 0x05 && bytes.HasPrefix(win, []byte{0x48, 0x89, 0x44, 0x24}) {
		xref.Pattern = "openssl_tls13_change_cipher_state"
		return
	}

	xref.Pattern = "unknown"
}

// findDirectCallTarget finds the first x86-64 `call rel32` (0xe8) inside
// code[start:end] and computes its target virtual address.
func findDirectCallTarget(code []byte, start, end int, baseVA uint64) (uint64, bool) {
	for i := start; i+5 <= end; i++ {
		if code[i] == 0xe8 {
			rel := int32(binary.LittleEndian.Uint32(code[i+1 : i+5]))
			target := uint64(int64(baseVA+uint64(i)+5) + int64(rel))
			return target, true
		}
	}
	return 0, false
}

func classifyStrategy(rep *ELFReport) string {
	if rep.GoWriteKeyLogOff != 0 {
		return "go_ebpf_gopclntab (zero struct offsets, works stripped)"
	}
	if len(rep.NeededTLSLibs) > 0 {
		for _, lib := range rep.NeededTLSLibs {
			if strings.HasPrefix(strings.ToLower(lib), "libssl.so") {
				return "dynamic_openssl_ld_preload (zero root, zero struct offsets) or ecapture_openssl"
			}
		}
		return "dynamic_tls_shared_lib (ecapture / symbol uprobe)"
	}
	hasGoPIE := false
	hasBoring := false
	hasRustls := false
	hasOpenSSL := false
	for _, x := range rep.CodeXrefs {
		switch x.Pattern {
		case "go_pie_writeKeyLog":
			hasGoPIE = true
		case "boringssl_ssl_log_secret":
			hasBoring = true
		case "rustls_will_log_guard":
			hasRustls = true
		case "openssl_tls13_change_cipher_state":
			hasOpenSSL = true
		}
	}
	switch {
	case hasGoPIE:
		return "go_ebpf_pie_xref (no .gopclntab section, writeKeyLog located via Go ABI xref; zero struct offsets)"
	case hasBoring:
		return "bundled_boringssl_uprobe (ssl_log_secret located; needs ssl->s3->client_random offset)"
	case hasOpenSSL && len(rep.DataPtrHits) > 0:
		return "mixed_static_openssl_and_rustls (per-build offsets required; use network boundary PEP or unstripped build)"
	case hasRustls:
		return "stripped_static_rustls_will_log_guard (KeyLog::log skipped under NoKeyLog; stack slots unstable across builds)"
	case hasOpenSSL && slices.Contains(rep.ExportedKeylogAPIs, "SSL_CTX_set_keylog_callback"):
		return "shared_openssl_library (target LD_PRELOAD SSL_CTX_set_keylog_callback or ecapture struct offsets)"
	case hasOpenSSL:
		return "static_openssl_uprobe (needs per-version SSL_CONNECTION client_random offset)"
	default:
		return "no_standard_tls_keylog_symbols_detected"
	}
}
