# Reproducible Network Verification Probes (`probes/`)

Every empirical claim in the [agents.net reference guide](https://aojea.github.io/agents.net/) maps to a runnable script or Go module in this directory. Stage 1 scripts isolate real local binaries against loopback traps under `strace`/`ss` and Stage 2 scripts test live endpoints over verified TLS 1.3; two offline teaching/confinement labs (`probes/case-studies/artex-lab/` and `probes/case-studies/delayed_flow6_demo.py`) use self-contained local peers so readers can test kernel Layer 3 confinement and delayed Flow 6 blocking with no external targets.

| Script / Module | Paired guide section | Root / sudo | External deps / keys | Command |
| --- | --- | --- | --- | --- |
| `probes/browser-use/verify_chrome_isolation.sh` | Browser and Computer-Use Agents | No | `chromium` / Playwright Chromium, `unshare`, `strace`, `ip`, `ss`, `curl` | `bash probes/browser-use/verify_chrome_isolation.sh` |
| `probes/observability/verify_blindspots.sh` | Lab 4 (`strace`, eBPF, `tcpdump`) | No | `strace`, `readelf`, `ldconfig`, `python3` | `bash probes/observability/verify_blindspots.sh` |
| `probes/observability/capture_netns_tcpdump.sh` & `trace_agent.bt` | Lab 4 & Umber Finch | Yes | `ip`, `tcpdump`, `iptables`, `bpftrace >= 0.15` (kernel `>= 6.4`) | `sudo bash probes/observability/capture_netns_tcpdump.sh /tmp/agent.pcap -- <cmd>` |
| `probes/tls-inspection/verify_tls_inspection.sh` | Lab 5 (TLS Keyloggers vs MITM) | `bpftrace`: Yes; rest: No | `go >= 1.22`, `cc`, `node >= 18`, `openssl >= 1.1.1`, `curl`, `python3` | `bash probes/tls-inspection/verify_tls_inspection.sh` |
| `probes/tls-inspection/elfscan/` | Lab 5 & Antigravity audit | No | `go >= 1.22` | `(cd probes/tls-inspection/elfscan && go test -race ./...)` |
| `probes/maas-gateway/probe_real_maas.sh` | MaaS Providers | No | `curl`, `sha256sum`, optional `cc` | `bash probes/maas-gateway/probe_real_maas.sh /tmp/maas.keys` |
| `probes/maas-gateway/probe_real_gateway.sh` | LLM and Agent Gateways | No | `curl`, `sha256sum`, `python3`, `ss` (downloads pinned `agentgateway v1.9.0` to `$XDG_CACHE_HOME`) | `bash probes/maas-gateway/probe_real_gateway.sh` |
| `probes/maas-gateway/probe_real_protocols.sh` | Agent Protocols (MCP, UCP) | No | `curl`, `jq` | `bash probes/maas-gateway/probe_real_protocols.sh` |
| `probes/maas-gateway/probe_stage2_gemini.sh` | MaaS Providers & LLM Gateways | No | `curl`, `strace`, `agentgateway v1.9.0`, `GEMINI_API_KEY_FILE` | `GEMINI_API_KEY_FILE=/path/to/key bash probes/maas-gateway/probe_stage2_gemini.sh` |
| `probes/a2a-biscuit/` | Agent Protocols, Identity, Architecture | No | `go >= 1.26` (`a2a-go/v2`, `biscuit-go/v2`) | `bash probes/a2a-biscuit/run_probe.sh` |
| `probes/codex/run_audit.sh` & `socket_probe.py` | OpenAI Codex CLI Audit & OS Isolation | No | `codex`, `codex-responses-api-proxy`, `strace`, `python3`, `curl`, `ss` | `CODEX_BIN=/path/to/codex PROXY_BIN=/path/to/codex-responses-api-proxy AUDIT_WORKDIR_BASE="$HOME/.cache/codex-audit" bash probes/codex/run_audit.sh` |
| `probes/claude-srt/run_audit.sh` | Claude Code and `srt` Audit | No | `srt`, `bwrap`, `socat`, `rg`, `strace`, `python3`, `curl`, `ss` | `SRT_BIN=/path/to/srt bash probes/claude-srt/run_audit.sh` |
| `probes/opencode/run_audit.sh` | OpenCode Audit | No | `opencode`, `strace`, `ss`, `curl`, `python3` | `OPENCODE_BIN=/path/to/opencode bash probes/opencode/run_audit.sh` |
| `probes/antigravity-cli/run_audit.sh` | Google Antigravity CLI (`agy`) Audit | No | `agy`, `go >= 1.22`, `strace`, `unshare`, `ss`, `python3`; Stage 2 needs `GEMINI_API_KEY_FILE` | `AGY_BIN=/path/to/agy bash probes/antigravity-cli/run_audit.sh` |
| `probes/gemini-cli/run_audit.sh` | Google Gemini CLI Audit | No | `gemini.js`, `node`, `strace`, `python3`; Stage 2 needs `go >= 1.22` & `GEMINI_API_KEY_FILE` | `GEMINI_JS=/path/to/gemini.js bash probes/gemini-cli/run_audit.sh` |
| `probes/openshell/run_audit.sh` | OpenClaw and OpenShell Audit | No | `openshell`, `strace` | `OPENSHELL_BIN=/path/to/openshell bash probes/openshell/run_audit.sh` |
| `probes/case-studies/verify_case_studies.sh` | DGT ARTEX & Umber Finch (offline teaching demo) | No | `python3`, `unshare`, `curl` | `bash probes/case-studies/verify_case_studies.sh` |
| `probes/case-studies/audit_codex_vsix.sh` | OpenAI Codex Desktop (real official `openai.chatgpt` `26.51218.102019` VSIX audit) | No | `curl`, `sha256sum`, `unzip`, `python3`, `strings` | `bash probes/case-studies/audit_codex_vsix.sh` |
| `probes/case-studies/audit_grok_build.sh` & `grok_stage1_trap.py` | xAI Grok Build (real shipped `grok 1.0.122` `elfscan`, strings, and Stage 1 `strace` + proxy capture) | No | `curl`, `sha256sum`, `strings`, `strace`, `python3`, `go >= 1.22` | `bash probes/case-studies/audit_grok_build.sh` |
| `probes/case-studies/verify_flow6_path_pinning.sh` | OpenAI Codex Desktop & xAI Grok Build (real `agentgateway v1.9.0` L7 path pinning) | No | `curl`, `sha256sum`, `python3`, `ss` | `bash probes/case-studies/verify_flow6_path_pinning.sh` |
| `probes/case-studies/artex-lab/` | DGT ARTEX L3 Confinement Lab (offline container lab) | Container engine | `go >= 1.22`, Docker Compose v2 or Podman | `bash probes/case-studies/artex-lab/run_container_lab.sh` |

Note: `probes/tls-inspection/find_go_uprobe_offset.go` is kept as a minimal standalone `.gopclntab` teaching example alongside the full `probes/tls-inspection/elfscan` tool.
