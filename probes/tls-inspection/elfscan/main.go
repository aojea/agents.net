package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: %s <elf-binary> [elf-binary...]\n", filepath.Base(os.Args[0]))
		os.Exit(2)
	}
	exitCode := 0
	for i, arg := range os.Args[1:] {
		if i > 0 {
			fmt.Println()
		}
		rep, err := InspectELF(arg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error inspecting %s: %v\n", arg, err)
			exitCode = 1
			continue
		}
		printReport(rep)
	}
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

func printReport(rep *ELFReport) {
	fmt.Printf("=== %s ===\n", filepath.Base(rep.Path))
	fmt.Printf("path=%s\n", rep.Path)
	fmt.Printf("elf_type=%s machine=%s has_symtab=%v has_gopclntab=%v\n",
		rep.ELFType, rep.Machine, rep.HasSymtab, rep.HasGoPCLNTab)
	if rep.DebugLink != "" {
		fmt.Printf("gnu_debuglink=%s\n", rep.DebugLink)
	}
	if len(rep.NeededTLSLibs) > 0 {
		fmt.Printf("needed_tls_libs=%s\n", strings.Join(rep.NeededTLSLibs, ","))
	}
	if len(rep.ExportedKeylogAPIs) > 0 {
		fmt.Printf("exported_openssl_apis=%s\n", strings.Join(rep.ExportedKeylogAPIs, ","))
	}
	if rep.GoWriteKeyLogOff != 0 {
		fmt.Printf("go_writeKeyLog=vaddr:0x%x file_offset:0x%x\n", rep.GoWriteKeyLogVA, rep.GoWriteKeyLogOff)
		fmt.Printf("go_bpftrace_cmd=%s\n", formatGoBpftraceCmd(rep.Path, rep.GoWriteKeyLogOff, rep.HasSymtab))
	}
	if len(rep.StringHits) > 0 {
		fmt.Printf("keylog_label_strings=%d\n", len(rep.StringHits))
	}
	printedBoringHint := false
	printedGoPIEHint := rep.GoWriteKeyLogOff != 0
	for _, x := range rep.CodeXrefs {
		line := fmt.Sprintf("code_xref kind=%s label=%s vaddr=0x%x file_offset=0x%x pattern=%s",
			x.Kind, x.Label, x.VAddr, x.FileOffset, x.Pattern)
		if x.CallVA != 0 {
			line += fmt.Sprintf(" call_vaddr=0x%x call_file_offset=0x%x", x.CallVA, x.CallOffset)
		}
		if x.SymtabOverlap {
			line += " symtab_vaddr_overlap=true"
		}
		fmt.Println(line)
		if !printedGoPIEHint && x.Pattern == "go_pie_writeKeyLog" && x.CallOffset != 0 {
			fmt.Printf("go_bpftrace_cmd=%s\n", formatGoBpftraceCmd(rep.Path, x.CallOffset, false))
			printedGoPIEHint = true
		}
		if !printedBoringHint && x.Pattern == "boringssl_ssl_log_secret" && x.CallOffset != 0 {
			fmt.Printf("boringssl_bpftrace_cmd=%s\n", formatBoringSSLBpftraceCmd(rep.Path, x.CallOffset))
			if x.SymtabOverlap {
				fmt.Printf("boringssl_symtab_warning=call_file_offset 0x%x overlaps a .symtab virtual address; verify symbol target before attaching\n", x.CallOffset)
			}
			printedBoringHint = true
		}
	}
	for _, p := range rep.DataPtrHits {
		fmt.Printf("data_ptr_hit section=%s vaddr=0x%x label=%s target_vaddr=0x%x\n",
			p.Section, p.VAddr, p.Label, p.TargetVA)
	}
	fmt.Printf("recommended_strategy=%s\n", rep.Strategy)
}
