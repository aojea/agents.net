// Resolve the ELF file offset of crypto/tls.(*Config).writeKeyLog inside any
// Go Linux ELF binary (including stripped binaries built with -ldflags="-s -w")
// by parsing .gopclntab using Go's standard library.
//
// Usage:
//   go run probes/tls-inspection/find_go_uprobe_offset.go /path/to/go-binary
package main

import (
	"debug/elf"
	"debug/gosym"
	"fmt"
	"os"
	"path/filepath"
)

const targetSymbol = "crypto/tls.(*Config).writeKeyLog"

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "usage: %s <go-elf-binary>\n", filepath.Base(os.Args[0]))
		os.Exit(2)
	}
	binPath, err := filepath.Abs(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "abs path: %v\n", err)
		os.Exit(1)
	}

	f, err := elf.Open(binPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open elf: %v\n", err)
		os.Exit(1)
	}
	defer f.Close()

	pclnSec := f.Section(".gopclntab")
	textSec := f.Section(".text")
	if pclnSec == nil || textSec == nil {
		fmt.Fprintln(os.Stderr, "error: missing .gopclntab or .text section (not a Go ELF binary)")
		os.Exit(1)
	}
	pclnData, err := pclnSec.Data()
	if err != nil {
		fmt.Fprintf(os.Stderr, "read .gopclntab: %v\n", err)
		os.Exit(1)
	}

	lt := gosym.NewLineTable(pclnData, textSec.Addr)
	tab, err := gosym.NewTable(nil, lt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parse gosym table: %v\n", err)
		os.Exit(1)
	}

	fn := tab.LookupFunc(targetSymbol)
	if fn == nil {
		fmt.Fprintf(os.Stderr, "error: %s not found (binary does not use crypto/tls)\n", targetSymbol)
		os.Exit(1)
	}

	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && fn.Entry >= p.Vaddr && fn.Entry < p.Vaddr+p.Memsz {
			fileOffset := fn.Entry - p.Vaddr + p.Off
			hasSymtab := f.Section(".symtab") != nil
			fmt.Printf("binary=%s\n", binPath)
			fmt.Printf("has_symtab=%v has_gopclntab=true\n", hasSymtab)
			fmt.Printf("symbol=%s vaddr=0x%x file_offset=0x%x\n", fn.Name, fn.Entry, fileOffset)
			fmt.Printf("bpftrace_cmd=sudo bpftrace --unsafe -q probes/tls-inspection/go_tls_keylog.bt %s 0x%x\n", binPath, fileOffset)
			return
		}
	}
	fmt.Fprintf(os.Stderr, "error: vaddr 0x%x not inside any PT_LOAD segment\n", fn.Entry)
	os.Exit(1)
}
