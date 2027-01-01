# Reproducible Network Verification Probes (`probes/`)

Every empirical claim in the [agents.net reference guide](https://aojea.github.io/agents.net/) maps to a runnable script or Go module in this directory. No mock simulators are used to fake external services; Stage 1 scripts isolate real local binaries against loopback traps under `strace`/`ss`, while Stage 2 scripts test live endpoints over verified TLS 1.3.

| Directory | Paired guide section | Root / sudo | External deps / keys | Command |
| --- | --- | --- | --- | --- |
| `probes/browser-use/` | Browser and Computer-Use Agents | No | `chromium` / Playwright Chromium, `unshare`, `strace`, `ss` | `bash probes/browser-use/verify_chrome_isolation.sh` |
| `probes/observability/` | Lab 4 (`strace`, eBPF, `tcpdump`) | Blindspots: No; `trace_agent.bt` & `capture_netns_tcpdump.sh`: Yes | `strace`, `readelf`, `bpftrace >= 0.15` (kernel `>= 6.4`), `tcpdump` | `bash probes/observability/verify_blindspots.sh` |
| `probes/tls-inspection/` | Lab 5 (TLS Keyloggers vs MITM) | `bpftrace` hooks: Yes; `elfscan` & `LD_PRELOAD`: No | `go >= 1.22`, `cc`, `curl`, `bpftrace >= 0.14` (kernel `>= 5.3`) | `bash probes/tls-inspection/verify_tls_inspection.sh` |
| `probes/tls-inspection/elfscan/` | Lab 5 & Antigravity audit | No | `go >= 1.22` | `(cd probes/tls-inspection/elfscan && go test -race ./...)` |
| `probes/maas-gateway/` | MaaS Providers & LLM Gateways | No | `curl`, `jq`, `agentgateway v1.9.0`; Stage 2 needs `GEMINI_API_KEY_FILE` | `bash probes/maas-gateway/probe_real_maas.sh` |
| `probes/a2a-biscuit/` | Agent Protocols, Identity, Architecture | No | `go >= 1.26` (`a2a-go/v2`, `biscuit-go/v2`) | `bash probes/a2a-biscuit/run_probe.sh` |
| `probes/codex/` | OpenAI Codex CLI Audit | No | `codex` binary, `strace`, `python3` | `CODEX_BIN=/path/to/codex bash probes/codex/run_audit.sh` |
| `probes/claude-srt/` | Claude Code and `srt` Audit | No | `srt`, `bwrap`, `socat`, `rg`, `strace` | `SRT_BIN=/path/to/srt bash probes/claude-srt/run_audit.sh` |
| `probes/opencode/` | OpenCode Audit | No | `opencode` binary, `strace`, `ss` | `OPENCODE_BIN=/path/to/opencode bash probes/opencode/run_audit.sh` |
| `probes/antigravity-cli/` | Google Antigravity CLI (`agy`) Audit | No | `agy` binary, `go >= 1.22`, `strace`; Stage 2 needs `GEMINI_API_KEY_FILE` | `AGY_BIN=/path/to/agy bash probes/antigravity-cli/run_audit.sh` |
| `probes/gemini-cli/` | Google Gemini CLI Audit | No | `gemini.js`, `node`, `strace`; Stage 2 needs `go >= 1.22` & `GEMINI_API_KEY_FILE` | `GEMINI_JS=/path/to/gemini.js bash probes/gemini-cli/run_audit.sh` |
| `probes/openshell/` | OpenClaw and OpenShell Audit | No | `openshell` binary, `strace` | `OPENSHELL_BIN=/path/to/openshell bash probes/openshell/run_audit.sh` |
| `probes/case-studies/` | DGT ARTEX & Umber Finch | No | `python3`, `unshare` | `bash probes/case-studies/verify_case_studies.sh` |
| `probes/case-studies/artex-lab/` | DGT ARTEX L3 Confinement Lab | Container engine | `go >= 1.22`, Docker Compose v2 or Podman | `bash probes/case-studies/artex-lab/run_container_lab.sh` |

Note: `probes/tls-inspection/find_go_uprobe_offset.go` is kept as a minimal standalone `.gopclntab` teaching example alongside the full `probes/tls-inspection/elfscan` tool.
