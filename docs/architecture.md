# Kubernetes Networking for the Agentic Era

**Status:** Architecture and Vision Draft  
**Reference Implementation:** [`aojea/agents.net`](https://github.com/aojea/agents.net)  
**Context:** Spin-off of [CNCF Maintainer Summit #126](https://github.com/cncf/maintainer-summit/discussions/126) (*Evolving Kubernetes for Agentic Workloads: Rethinking the Pod and Node Boundary*)

---

## Introduction

An **agent** is a process that talks to an LLM to decide what actions to take. To do that work, it calls **tools** over the network (such as MCP servers), reads local files (skills and workspaces), or talks to other agents (via A2A or ACP). Borrowing a term from [Agent Substrate](https://github.com/agent-substrate/substrate), this document calls that running agent process (or agent-like workload) and its lifecycle an **Actor**, so we can discuss the workload separately from the Kubernetes Pod that hosts it.

Actors are not magic, but their scale and lifecycle look different from traditional microservices. Platforms that run agents suspend and resume them constantly, pack an order of magnitude more of them onto each node, and assume their code cannot be trusted.

Because standard Pod networking does not fit that model, platforms such as [Agent Substrate](https://github.com/agent-substrate/substrate) and [NVIDIA OpenShell](https://github.com/ai-openshell/openshell) are building their own networking outside Kubernetes and treating clusters mostly as VM managers. This affects multiple SIGs — SIG Network, SIG Node, SIG Scheduling, SIG Storage, SIG Auth, SIG Apps, and Gateway API. SIG Node is our closest partner because we share the Pod, CRI, and node boundary, so this document builds alongside their Process Layer work to connect ongoing Kubernetes efforts around a common model.

---

## 1. Why Standard Pod Networking Is Not Enough

Standard CNI networking works well for traditional services, and clusters that want it should keep full compatibility. Agentic workloads flip almost every assumption standard Pod networking was built on:

| Assumption | Traditional Microservices | Agentic Actors |
| --- | --- | --- |
| **Workload unit** | 1 Pod = 1 long-lived service replica | 1 Pod, or 1 of many Actors inside an envelope Pod |
| **Lifecycle and density** | Steady replicas; minutes to days; Start → Run → Stop | Mostly idle while waiting on LLMs or humans; sub-second suspend/restore; 10x+ density on bare metal or cloud |
| **Trust model** | Trusted, deterministic build artifact | Untrusted, non-deterministic execution |
| **Identity and secrets** | Static `ServiceAccount` or secrets mounted in Pod | Delegated, narrowed permissions; raw secrets kept outside the sandbox |
| **Outbound targets** | Known services or static CIDRs | Rotating internet APIs, CDNs, and MCP/A2A tools by name |
| **Inbound reachability** | Always-on Pod IP + `Service` / `EndpointSlice` + Gateway/LoadBalancer | Parked when idle; woken on demand, routed, and decapsulated at the node or worker layer (independent of Kubernetes Pod networking) |

Running dense, multi-tenant, untrusted Actors on standard Pod networking exposes four main issues:

1. **Shared host kernel and network-stack blast radius** (for example, [CVE-2026-98432](https://nvd.nist.gov/vuln/detail/cve-2026-98432)). Two separate kernel boundaries are at risk:
   - **Shared-kernel execution:** Running untrusted Actors as regular containers lets them trigger host kernel CVEs directly through syscalls inside their own namespaces. Strong isolation requires VMs or sandbox runtimes (such as Kata Containers, Firecracker/KVM, or `gVisor`).
   - **Untrusted packets in the host network stack:** Even when an Actor runs in a VM or sandbox, standard `veth` or TAP plumbing sends arbitrary guest-crafted packets through the host kernel's network stack (routing tables, `conntrack`, `nf_tables`, and CNI dataplanes). Keeping packet parsing off the host kernel network stack removes that attack surface and lets operators patch stack bugs without rebooting nodes, following production userspace dataplanes such as DPDK/OVS-DPDK, Google's Andromeda ([Dalton et al., NSDI 2018](https://www.usenix.org/conference/nsdi18/presentation/dalton)), and Snap ([Marty et al., SOSP 2019](https://dl.acm.org/doi/10.1145/3341301.3359657)).
2. **Pod IPs are unnecessary and expensive to propagate:**
   - **IP scarcity and churn overhead:** Most production clusters and cloud VPCs still run IPv4 or dual-stack, where assigning an IP to every mostly idle or short-lived Actor burns IPAM space and hits subnet limits. Even in IPv6-only clusters, per-Actor routable IPs add CNI/IPAM churn and drive global propagation overhead. A cluster-routable Pod IP adds no value when the Actor is identified by UUID, routed through proxies, and authenticated with cryptographic identities (such as SPIFFE SVIDs) or delegated tokens. Unmodified apps expecting IP sockets only need a local-only private address that never leaves the node.
   - **Flat-network IP propagation does not scale with Actor churn:** Kubernetes's flat network expects cluster components to track every Pod IP (for routing, `Service`/`EndpointSlice`, and IP-based `NetworkPolicy`). Every create, suspend, or resume fans out through the apiserver and churns CNI plugins, eBPF maps, and nftables rules across nodes. Moving policy and routing to PEP and gateway choke points avoids global fan-out: outbound carries attested identity in-band, and inbound uses on-demand lookup instead of cluster-wide push.
3. **IP firewalls and `HTTP_PROXY` do not enforce agent policy.** Model APIs, package registries, and tools sit behind shared CDNs with rotating IPs, so IP-based `NetworkPolicy` breaks and leaves room for DNS rebinding. `HTTP_PROXY` is only advisory: any binary or LLM-written script that ignores environment variables opens direct sockets if the sandbox still has a route out. Any API key or private key mounted inside the sandbox leaks as soon as prompt injection runs code.
4. **In-Pod proxy sidecars put the boundary in the wrong place for untrusted sandboxes.** Adding a proxy or TUN sidecar inside every untrusted sandbox Pod increases per-Pod memory overhead, often places `CAP_NET_ADMIN` and `/dev/net/tun` inside the Pod boundary, and forces tenant Pod restarts for proxy upgrades.

---

## 2. The Pod and the Actor

High-density platforms cannot create a new Pod, DRA claim, or `Service` in etcd for every short-lived Actor. Two models are emerging:

|  | Model A: Warm-Pool Pod (e.g., `agent-sandbox`) | Model B: Envelope Pod (e.g., Agent Substrate, KEP-5972) |
| --- | --- | --- |
| **Mapping** | 1 Pod = 1 Actor | 1 Pod = *N* Actors |
| **Actor isolation** | Pod sandbox (container, `gVisor`, Kata, or microVM) | Per-Actor microVM or Isolated Container (no shared `netns` or `localhost`) |
| **Virtual interfaces** | 1 isolated interface + 1 Virtual DNS table per Pod | 1 isolated interface + 1 Virtual DNS table *per Actor* |
| **When an Actor starts** | Controller binds a pre-warmed Pod; host swaps Actor identity and flushes old state | Node spawns or resumes the Actor locally inside the envelope Pod |
| **etcd writes per Actor start** | Claim binding (Pod already exists) | Zero |

In **Model A**, a controller keeps idle warm Pods ready and binds one to a user's `SandboxClaim` on demand. Because a Pod's Kubernetes identity (`PodUID`, `ServiceAccount`) never changes after creation, host-side Actor identity must rebind cleanly when a tenant claims the Pod.

In **Model B**, Kubernetes schedules long-lived worker Pods only as outer resource envelopes (placement, quota, DRA budget). Each Actor inside the envelope runs in its own isolated sandbox boundary — a microVM or an Isolated Container under SIG Node's Dynamic Containers direction ([KEP-5972](https://github.com/kubernetes/enhancements/blob/master/keps/sig-node/5972-dynamic-containers/README.md)) — without sharing a Linux network namespace or `localhost` with sibling Actors. The node networking layer demultiplexes Actors internally.

### Two Layers of Identity: Pod vs. Actor

Supporting both models without apiserver bottlenecks splits identity into two layers:

| Layer | Proves | Lifetime | Who asserts it | Kubernetes control-plane roundtrip cost |
| --- | --- | --- | --- | --- |
| **Pod Identity** | `node`, `namespace`, `pod`, `podUID`, `serviceAccount` | Fixed for Pod life | Node-attested cert (host-held, never inside sandbox) | Once at Pod start |
| **Actor Identity** | `actorID`, tenant/session scope, policy version | Per claim or per Actor | Off-etcd per-Actor cert or signed token, or host confinement stamp | Zero per Actor |

In every design, the untrusted sandbox never holds the signing key, certificate, or token and never touches the upstream transport directly. Tier 1 on the host owns each Actor's virtual interface and authenticates outgoing streams to Tier 2.

To enforce the same cross-node boundary as Kubernetes `NodeRestriction` (a compromised Node A must not impersonate Actors running on Node B or suspended Actors), implementations typically choose between two approaches, and the wire contract should allow either:

- **Control-plane-signed Actor credentials (per-Actor cert or signed token/JWT):** The Actor control plane verifies placement off-etcd and mints a short-lived SPIFFE mTLS cert or signed token only for the node hosting that Actor. Tier 2 verifies the signature directly with no per-stream placement lookup, and a compromised Node A cannot forge credentials for Node B's Actors.
- **Host/Pod cert with a Tier 1 Actor header:** Tier 1 authenticates with a host-held Pod or Node cert (placement-verified) and stamps the Actor identity onto outgoing streams with zero per-Actor minting. This stops cross-node Actor spoofing only when either (a) the Pod is single-tenant so the Actor header can only narrow policy within that Pod's tenant, or (b) Tier 2 checks `(node, actor)` placement.

Within a single node, Tier 2 trusts Tier 1 to isolate sibling Actors, just as Kubernetes trusts kubelet to isolate containers on a node. In Model A, claiming a warm Pod signals Tier 1 to swap the Actor credential or identity and flush pre-claim sockets, Virtual DNS entries, and TLS resumption tickets. Parked or snapshotted Actors hold neither a Pod IP nor injected secrets (Appendix A.8).

---

## 3. The Two-Tier Architecture

The design follows five invariants that hold regardless of which CNI, runtime, proxy, or service mesh a cluster runs:

1. **Fail-closed confinement:** An Actor starts network-isolated with no Pod IP and no direct path to host or cluster routing.
2. **Zero secrets in the sandbox:** Untrusted code never holds long-lived API keys or mTLS private keys; identity is host-attested and credentials are injected outside the sandbox.
3. **Decouple the Pod from the Actor:** Kubernetes manages the Pod envelope and immutable Pod identity; Actors bind, suspend, resume, and multiplex without Pod IP or etcd churn.
4. **Separate confinement from policy:** Tier 1 on the node enforces isolation and identity; Tier 2 off-host enforces L4/L7 policy, credentials, and routing. Neither tier dictates the other's implementation.
5. **Address by name and identity, not IP:** Outbound policy authorizes destinations by hostname or service identity, and inbound locates `(node, pod, actor)` off-etcd without assigning Pod IPs.

Across microVMs, proxies, meshes, and agent platforms, low-level agent networking has converged on removing direct IP routes from the sandbox and tunneling traffic through standard HTTP `CONNECT` proxies (or explicit local capability Unix/vsock sockets) to an off-host Policy Enforcement Point — combining established Zero Trust boundaries ([NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final), [`draft-liu-audit-enforcement-points-00`](https://www.ietf.org/archive/id/draft-liu-audit-enforcement-points-00.html)) with standard IETF HTTP tunneling ([RFC 9110](https://www.rfc-editor.org/info/rfc9110), [RFC 9298](https://www.rfc-editor.org/info/rfc9298)).

In Kubernetes, SIG Network has built the core primitives for this shift: after lessons from Multi-Network ([KEP-3698](https://github.com/kubernetes/enhancements/issues/3698)), we moved toward composable [Kubernetes Network Drivers](https://github.com/kubernetes-sigs/kubernetes-network-drivers) using DRA and NRI ([DRANET](https://github.com/kubernetes-sigs/dranet)), and now `spec.podNetwork: Isolated` in [KEP-6313](https://github.com/kubernetes/enhancements/issues/6313), which starts a Pod loopback-only with no CNI call, no Pod IP, and fail-closed runtime capability checks.

```mermaid
flowchart LR
    subgraph T1["Tier 1: Node Confinement"]
        direction TB
        subgraph Iso["IP-less Isolated Path (KEP-6313)"]
            Actor["Isolated Sandbox / Actor (No CNI, No Pod IP)"]
            Provider["Node Confinement Provider (DRA+NRI / Userspace Stack / eBPF / VMM)"]
            Actor <== "TUN / TAP / vsock / Capability UDS" ==> Provider
        end

        subgraph Trad["Traditional CNI Path (Compatibility)"]
            CNIPod["Standard CNI Pod (Pod IP, NetworkPolicy)"]
        end
    end

    subgraph T2["Tier 2: Policy, Credentials & Gateways (GAIA)"]
        direction TB
        PEP["Egress PEP (Policy-before-DNS, Anti-SSRF, L7/MCP/A2A, Credential Injection)"]
        IGW["Inbound Gateway (Off-etcd Discovery, Wake-on-Traffic, Authenticated Delivery)"]
    end

    Iso == "mTLS + HTTP CONNECT / connect-udp / DoH + Pod & Actor Identity" ==> PEP
    Trad == "HTTP CONNECT / Proxy / Mesh Egress" ==> PEP
    IGW == "Authenticated Node Delivery / Reverse Tunnel" ==> Iso
    IGW -. "Standard Pod-IP / Service Routing" .-> Trad
```

Core Kubernetes does not prescribe a single node datapath or a single off-host proxy:

| Layer | Suggested Home | Shared Building Blocks |
| --- | --- | --- |
| **Core Kubernetes** | SIG Network, SIG Node, SIG Auth | Fail-closed Pod isolation (`spec.podNetwork: Isolated`), Pod/Actor lifecycle boundaries, runtime capability discovery, and host-verifiable workload identity. |
| **Tier 1: Node Confinement** | CNI, runtime, or driver authors | Node-level confinement (Cilium, Calico, OVN-Kubernetes, and others), eBPF/OVS dataplanes, unprivileged host userspace stacks, VMM/DPU proxies, capability sockets, and Virtual DNS. |
| **Inter-Tier Boundary** | Open standards / Ecosystem convention | Minimal authenticated wire contract: core (mTLS, HTTP `CONNECT`, `Proxy-Status`, and Pod/Actor identity) plus optional extensions (`connect-udp` and DoH), so existing proxies can conform on day 1 while both tiers stay independently swappable. |
| **Tier 2: Policy & Gateways** | SIG Network (Gateway API / GAIA), SIG Apps, proxies, meshes, SWGs | Portable policy and routing APIs (`InferencePool`, `XAccessPolicy`, off-etcd Actor discovery, wake-on-traffic callouts), credential brokering, and sandbox lifecycle CRDs (`agent-sandbox`). |

Tier 1 and Tier 2 are architectural layers, not a fixed deployment layout. Keeping Tier 1 a minimal transport pipe makes node-level dataplane changes rare and low-risk, while L7 policy and proxy upgrades roll out cleanly in Tier 2 (which an implementation can run per-cluster, per-zone, or colocated per-node if latency matters). Because Actors in an envelope Pod do not share a network namespace or `localhost`, Actor-to-Actor calls also pass through Tier 2 so authorization and audit apply uniformly.

### Tier 1: Node Confinement

Tier 1 runs on the node and acts as the sandbox's only network boundary. It cuts off direct access to host and cluster routing, demultiplexes Actors in Model B, attaches attested Pod and Actor identity, and forwards traffic over an authenticated tunnel to Tier 2.

Tier 1 exposes one of two interfaces to the sandbox (Appendix A.2):

- **Explicit local capability sockets:** For workloads calling structured APIs (LLM endpoints, MCP servers, A2A peers), the host or VMM mounts a per-endpoint `AF_UNIX` socket (for example, `/run/capabilities/agent.sock`) or exposes a dedicated `AF_VSOCK` port inside the sandbox. Holding access to that socket is the capability to call that upstream API over plain HTTP or gRPC; Tier 1 and Tier 2 handle TLS and credential injection outside the sandbox. No guest IP stack or DNS is needed.
- **Transparent IP compatibility:** For unmodified tools that expect standard TCP or UDP sockets, Tier 1 attaches a private virtual interface (TUN, TAP, or `virtio-net`) with a local Virtual DNS resolver and funnels all flows through the tunnel to Tier 2, dropping raw IP connections by default.

Clusters can deploy Tier 1 in two ways:

- **IP-less isolated path:** Uses [KEP-6313](https://github.com/kubernetes/enhancements/issues/6313) (`spec.podNetwork: Isolated`), so Kubernetes skips CNI and assigns no Pod IP. A node-side provider (a DRA/NRI network driver, eBPF/OVS dataplane, unprivileged host userspace stack, or VMM/DPU proxy) enforces confinement independently of traditional CNI networking.
- **Traditional CNI path (compatibility):** Clusters that do not need strict IP-less confinement can keep running workloads like [`agent-sandbox`](https://github.com/kubernetes-sigs/agent-sandbox) on standard CNI Pods with Pod IPs and `NetworkPolicy`, routing egress through the same Tier 2 PEPs and gateways.

### Tier 2: Policy, Credentials, and Gateways (GAIA)

L7 policy, routing, credential injection, and external gateways live off-host in Tier 2. Operators already run diverse engines here across bare-metal, on-premises, and cloud clusters: Gateway API controllers, service meshes, Envoy-based or Rust-based proxies, and enterprise or cloud Secure Web Gateways.

**GAIA** (*Gateway for AI and Agents*) consolidates agentic gateway APIs (`InferencePool` from Gateway API Inference Extension, `XAccessPolicy` from `kube-agentic-networking`, and future egress/discovery APIs) under Gateway API. Aligning Tier 1 and Tier 2 now keeps policy APIs decoupled from node plumbing.

### Outbound Egress Modes

Most outbound agent traffic uses HTTPS. Inspecting L7 payloads (such as MCP or A2A calls) or injecting API keys requires plaintext HTTP at Tier 2. Terminating and re-signing guest HTTPS with a custom CA (TLS MITM) gives Tier 2 plaintext access, but requires distributing a custom CA into the sandbox and breaks clients that pin upstream server certificates or ignore the system trust store.

That trade-off yields three egress modes:

- **L4 / SNI passthrough:** Tier 2 enforces host, port, and SNI rules without decrypting guest TLS. The sandbox needs no custom CA and certificate-pinned clients work normally, though Tier 2 cannot inspect MCP/A2A payloads or inject HTTP credentials into HTTPS requests.
- **L7 gateway mediation (no TLS MITM):** The sandbox calls plaintext HTTP or gRPC against a **gateway-owned virtual origin** (for example, `http://openai.internal`) or an **explicit local capability socket**, and Tier 2 opens the real `https://api.openai.com` connection with the API key. This gives full L7 inspection and credential injection with no custom CA.
- **TLS interception (MITM):** Tier 2 decrypts and re-signs HTTPS using a custom CA trusted by the sandbox. This supports legacy or unmodified HTTPS clients that cannot be pointed at a virtual origin or capability socket, with the custom-CA and certificate-pinning trade-offs above (Appendix A.5).

---

## 4. Life of a Request

These two flows illustrate an Actor running unmodified CLI tools (`curl`, `git`, `pip`, Python) in an IP-less sandbox over the transparent IP compatibility path. Native CNI, eBPF/OVS, or VMM/DPU providers enforce the same boundary locally, while structured API clients can skip IP and DNS completely using explicit capability sockets (Appendix A.2).

### Outbound: `curl https://api.github.com`

1. **Confinement and Actor demultiplexing.** KEP-6313 starts the Pod loopback-only from Kubernetes's point of view (no CNI call, no cluster `PodIP`). Tier 1 attaches a private virtual interface (TUN, TAP, or vsock) with a local-only address and default route that terminates in the Tier 1 datapath — never touching host routing or cluster IPAM — plus a read-only `/etc/resolv.conf` pointing to Tier 1's local resolver.
   - In **Model A** (1 Pod = 1 Actor), that Pod gets one isolated interface, one Virtual DNS table, and one Actor identity.
   - In **Model B** (1 Envelope Pod = *N* Actors), Tier 1 demultiplexes internally so each Actor gets its own interface, Virtual DNS table, and Actor identity.
   - In both models, Tier 1 drops raw IP connections (such as `169.254.169.254`) and direct DNS packets (ports 53/853) by default, even if the Actor ignores `HTTP_PROXY`.
2. **Virtual DNS.** `curl` resolves `api.github.com`. Because TCP `SYN` packets carry IPs rather than hostnames, Tier 1 maps the flow back to a target hostname for Tier 2. How DNS is implemented is an operator and Tier 1 choice: Tier 1 can answer locally with synthetic IPs from an admin-configured range (no upstream DNS call), delegate or forward queries to Tier 2 (for example over DoH so denied domains fail fast), or mix both (Appendix A.5).
3. **Attested tunnel.** `curl` sends a TCP `SYN` to that synthetic IP on port `443`. Tier 1 terminates the guest TCP connection, looks up the synthetic IP in that Actor's table to recover `api.github.com:443`, stamps the attested Pod + Actor identity, and opens an authenticated tunnel (for example, mTLS HTTP/2 `CONNECT api.github.com:443`) to Tier 2. Guest TLS stays end-to-end to `api.github.com` unless TLS inspection is enabled.
4. **Policy and credentials at Tier 2.** Tier 2 verifies the attested Pod and node identity (so a compromised node cannot impersonate Pods scheduled on another node) and checks the Actor's allow/deny policy **before** resolving `api.github.com`. This prevents an Actor from leaking encoded data in subdomain labels to denied or arbitrary attacker-controlled domains (Appendix A.5). Only after the policy passes does Tier 2 resolve the hostname itself and block private, link-local, or cloud/BMC metadata IPs (stopping DNS rebinding to internal networks).

### Inbound: Waking a Parked Actor

1. **Gateway entry.** A user or peer agent calls Actor `A` through a Tier 2 inbound gateway. Actor `A` has no Pod IP and no `EndpointSlice`.
2. **Off-apiserver discovery and wake-on-traffic.** The gateway queries a fast lookup service outside etcd. If Actor `A` is parked, the gateway holds the request while the workload controller wakes or restores Actor `A` onto a node (in its own Pod or inside an envelope Pod) and returns its `(node, pod, actor)` location.
3. **Authenticated node delivery.** Tier 2 delivers the stream over an authenticated channel to the hosting node or worker (for example via a node-level broker, a node-initiated reverse tunnel, or a shared worker Pod IP on the CNI compatibility path — the system only needs to know where to send the request and how to decapsulate it).
4. **Demultiplexing to the Actor.** Tier 1 demultiplexes the stream to Actor `A`'s private interface and opens a normal TCP socket to `:8080` inside the sandbox, so the process listening on `:8080` works with zero code changes. When Actor `A` goes idle again, suspending it closes active streams cleanly with zero IPAM or etcd churn.

---

## 5. How This Fits Existing Projects

Keeping core Kubernetes small and separating Tier 1 confinement from Tier 2 policy lets existing projects plug into one shared ecosystem:

- **CNI plugins (Cilium, Calico, OVN-Kubernetes, and others):** Core Kubernetes standardizes `spec.podNetwork: Isolated` and runtime hooks, not a single node datapath. CNIs can leave traditional Pod networking untouched while a node driver handles isolated Pods, or implement Tier 1 natively in eBPF, OVS/OVN, or hardware/DPU dataplanes.
- **Proxies, service meshes, and AI gateways:** Tier 2 is a role, not one implementation. Envoy-based gateways and meshes (Envoy Gateway, Istio, kgateway), Rust-based proxies and AI gateways (Linkerd, agentgateway, Pingora-based proxies, ztunnel), CNI-integrated gateways, and on-premises or cloud Secure Web Gateways can all plug into the same boundary without replacing node plumbing.
- **Gateway API (GAIA):** Consolidating `InferencePool`, `XAccessPolicy`, and future agent routing/discovery APIs under GAIA gives Tier 2 one portable Kubernetes API surface across conformant controllers and proxies.
- **Container and sandbox runtimes (`containerd`, `CRI-O`, Kata Containers, `gVisor`, Firecracker/KVM):** Shared pre-start interface delegation and lifecycle hooks allow every isolation runtime to run CNI-free Tier 1 confinement without CNI-era workarounds.
- **SIG Apps [`agent-sandbox`](https://github.com/kubernetes-sigs/agent-sandbox):** `Sandbox`, `SandboxWarmPool`, and `SandboxClaim` keep their core APIs and can opt into Tier 1 via `spec.podNetwork: Isolated` (backed by a node driver or native CNI), paired with router updates for claim-time Actor rebinding and IP-less inbound routing.
- **Agent platforms ([Agent Substrate](https://github.com/agent-substrate/substrate), [NVIDIA OpenShell](https://github.com/ai-openshell/openshell), and others):** Both Substrate (envelope worker Pods behind an off-sandbox egress PEP and `CONNECT`-based inbound router) and OpenShell (default-deny outer fence with a single authenticated HTTP/2 supervision channel for DNS, TCP, and credentials) follow this two-tier split.

**Validating the model in code (`aojea/agents.net`):** Following SIG Network's tradition of testing ideas against working code (`kindnet`, `kube-network-policies`, `DRANET`), [`aojea/agents.net`](https://github.com/aojea/agents.net) validates the two-tier boundary with a privilege-separated host userspace stack across **`runc` containers, `gVisor` sandboxes, and KVM microVMs (QEMU and Firecracker)**, as well as against an unmodified HTTP/2 proxy (tested with stock Envoy). See Appendix A.9 for the binary layout, test matrix, and prototype-to-production gaps.

---

## 6. Open Questions Across SIGs

Four strategic architectural questions need cross-SIG consensus:

1. **Containers as Actors vs. Pod as the sole boundary?** (`SIG Node` + `SIG Network`)  
   As SIG Node explores Dynamic Containers ([KEP-5972](https://github.com/kubernetes/enhancements/blob/master/keps/sig-node/5972-dynamic-containers/README.md)) and Isolated Containers inside an envelope Pod, should Kubernetes treat Containers as Actors — supporting container-scoped network isolation and identity in core Kubernetes — or keep the Pod as the sole network boundary and leave intra-Pod multiplexing to node frameworks?
2. **Pod attestation vs. Actor attestation (and WarmPool rebinding)?** (`SIG Auth` + `SIG Node` + `SIG Network`)  
   [KEP-4317](https://github.com/kubernetes/enhancements/issues/4317) (`PodCertificate`) puts certificates inside the Pod, where untrusted Actors can steal them. How should Tier 1 obtain host-held, node-attested Pod identity instead, layer dynamic Actor identity on top (across both envelope Pods and warm-pool Pods), and flush state cleanly on claim rebinding without etcd churn?
3. **What discovery interface should locate `(node, pod, actor)` off-etcd?** (`SIG Network / GAIA` + `SIG Apps`)  
   Leaving the actual transport tunnel back to the node as an implementation detail, do we need a standard off-etcd discovery and wake-on-traffic mechanism so Tier 2 gateways can find which node, Pod, and Actor to reach without creating per-Actor `Service` or `EndpointSlice` objects in etcd?
4. **Is it worth standardizing a minimal Tier 1 ↔ Tier 2 wire protocol?** (`SIG Network` + `GAIA` + Proxy, Mesh, and CNI communities)  
   Is it valuable to standardize a small, vendor-neutral wire protocol between Tier 1 and Tier 2 so operators can freely switch between Envoy, Istio, kgateway, Linkerd, Rust-based proxies, and enterprise or cloud gateways without changing node plumbing — or should Kubernetes standardize only the control-plane APIs (`spec.podNetwork: Isolated` and GAIA) and leave the wire to paired stacks?

---

## Appendix: Security, Protocol, and Runtime Notes

### A.1 Threat Model and Tier 1 Properties

Tier 1 assumes code running inside an Actor sandbox (or untrusted tool container) is adversarial and may attempt credential theft, lateral movement, SSRF, or host DoS. Five properties matter regardless of which datapath a cluster uses:

1. Fail-closed Pod network isolation via KEP-6313 with no Pod IP and no CNI call.
2. No long-lived secrets or mTLS private keys inside the sandbox.
3. Interception of outbound traffic into authenticated Tier 2 tunnels with attested identity.
4. Optional inbound delivery without assigning a Pod IP.
5. Clear flow-attribution and teardown behavior.

### A.2 Capability Sockets vs. Transparent IP Compatibility

- **Explicit capability sockets:** Where workloads call structured APIs (LLM endpoints, MCP servers, A2A peers), per-endpoint `AF_UNIX` or `AF_VSOCK` sockets passed per capability ([Capsicum](https://www.usenix.org/conference/usenixsecurity10/capsicum-practical-capabilities-unix)) provide the smallest TCB: zero IP stack, zero DNS, and per-process attenuation.
- **Transparent IP compatibility path:** For unmodified CLI workloads (`git`, `pip`, `npm`, generated scripts) that expect standard TCP/UDP sockets, Tier 1 removes ambient host routing and funnels all flows to Tier 2.

### A.3 KEP-6313 Pod Contract Details

Under [KEP-6313](https://github.com/kubernetes/enhancements/issues/6313) (`spec.podNetwork: Isolated`, merged as Alpha in Kubernetes v1.38 via [kubernetes#143280](https://github.com/kubernetes/kubernetes/pull/143280)):

- **Capability advertisement:** CRI `RuntimeFeatures.pod_network_isolated` is runtime-wide and maps to `Node.status.declaredFeatures` (`NetworkIsolatedPods`) under the fail-closed node declared features model.
- **Empty Pod IP and cluster fields:** `Pod.status.podIP` and `Pod.status.podIPs` are unset (enforced as an API invariant); `hostNetwork` cannot be combined with `spec.podNetwork`, `ports[*].hostPort` is forbidden, and isolated Pods are not selected into Services. Driver-injected virtual interfaces must not surface as `PodSandboxStatus` IPs in `containerd` or `CRI-O`.
- **Probes and lifecycle handlers:** API validation forbids `httpGet`, `tcpSocket`, and `grpc` probes as well as `httpGet`/`tcpSocket` `postStart`/`preStop` handlers because kubelet dials `PodIP` from the host netns. Workloads use `exec` probes (and `exec` or `sleep` lifecycle handlers); in Model B, the in-Pod multiplexer/supervisor checks individual Actor health directly.
- **DNS and service links:** KEP-6313 keeps default `dnsPolicy` (`ClusterFirst`) and `enableServiceLinks` (`true`) unchanged. Workloads using Virtual DNS should configure `dnsPolicy` (such as `None` with `dnsConfig`) so kubelet does not conflict with driver-mounted `/etc/resolv.conf`, and set `enableServiceLinks: false` to suppress namespace Service environment variables (kubelet still injects Kubernetes API Service variables such as `KUBERNETES_SERVICE_HOST`, which remain unreachable without ClusterIP routing).

### A.4 Privilege Separation for Host Userspace Stacks

Internal Tier 1 process layout is an implementation detail, not part of the inter-tier contract. For implementations using a host userspace network stack (as in `aojea/agents.net`), following OpenSSH privilege separation ([Provos, Friedl, Honeyman, USENIX Security 2003](https://www.usenix.org/conference/12th-usenix-security-symposium/preventing-privilege-escalation)), raw packet parsing runs in an unprivileged worker container separated from privileged setup and transport across an in-memory Unix domain socket (`AF_UNIX SOCK_SEQPACKET` with `SCM_RIGHTS`).

In the hardened target design, the privileged node driver never parses untrusted HTTP headers from the userspace stack and never `setns`-dials into untrusted Pod namespaces. Instead, the untrusted stack sends a minimal binary dial request (`(actor, proto, target, port)`) plus a raw byte stream FD over `AF_UNIX`; the node driver builds HTTP/2 `CONNECT`, `connect-udp`, and DoH frames from scratch, attaches Pod and Actor attestation, and dials Tier 2 over mTLS. Inbound streams also route back through the unprivileged stack so loopback-only internal processes stay unreachable from the privileged driver.

| Component | Privileges and Isolation | Network Visibility | Access to Secrets / Host State | Parses Raw Sandbox Packets? |
| --- | --- | --- | --- | --- |
| **Sandbox Pod / Actor** | Non-root, drop ALL capabilities, no proxy sidecar | Loopback plus virtual interface (TUN, TAP, vsock, or capability UDS) | None (optional inspection CA cert only if TLS MITM is enabled) | Generates them |
| **Userspace Network Stack** | Unprivileged container, zero capabilities, read-only rootfs, own cgroup and memory limit, `no_new_privs`, `AF_UNIX`-only seccomp filter | None (only passed sandbox interface FD and broker FD) | None (no Kubernetes SA token, no mTLS keys, no host netns or NRI paths) | Yes (isolated here) |
| **Node Plumbing & Transport** | Setup-time capabilities for DRA, NRI, and interface setup (no cluster `Secret` RBAC); separate from packet parser | Host network to Tier 2 PEP, API server, and inbound listener | Node-attested SPIFFE / X.509 Pod identity and Actor attestation keys | No (closes sandbox FD immediately after handoff; never parses untrusted HTTP) |
| **Tier 2 PEP / Gateway** | Dedicated off-host gateway | Egress network and ingress edge | Upstream API credentials, optional TLS MITM CA key | No (only authenticated mTLS HTTP `CONNECT` / L7 streams) |

Because sandbox interfaces are persistent, the node driver can re-attach live sandboxes after a userspace stack restart without restarting Pods or rebooting nodes. Re-attaching preserves the interface, not live TCP connections: active flows reset, and cached synthetic DNS mappings fail closed unless persisted in the node driver. Rolling upgrades can launch a new stack worker for incoming sandboxes while older workers drain live flows.

### A.5 Candidate Wire Profile, Virtual DNS, Anti-SSRF, and TLS MITM Trade-Offs

- **Candidate IETF wire profile:** Mutual TLS carrying HTTP/2 `CONNECT` ([RFC 9110](https://www.rfc-editor.org/info/rfc9110)), optional `connect-udp` ([RFC 9298](https://www.rfc-editor.org/info/rfc9298)) or HTTP/3 with native datagrams ([RFC 9297](https://www.rfc-editor.org/info/rfc9297)) to avoid TCP-over-TCP congestion collapse on UDP/QUIC workloads, DNS over HTTPS ([RFC 8484](https://www.rfc-editor.org/info/rfc8484)), and `Proxy-Status` ([RFC 9209](https://www.rfc-editor.org/info/rfc9209)).
- **Admin-chosen address pools and default-deny raw IPs:** When Tier 1 uses synthetic addressing, the IP pool is strictly an operator choice (such as an unused RFC 1918 block, RFC 2544 `198.18.0.0/15`, or RFC 6598 `100.64.0.0/10` for IPv4, and a cluster-configured non-routable IPv6 prefix only when IPv6 is enabled on the sandbox interface). Operators running headless browsers should note that Chromium's Local Network Access (LNA) treats RFC 1918 and `100.64.0.0/10` as non-public. Connections to unmapped synthetic IPs fail closed locally. Literal IPs outside the configured pool and direct port-53/853 traffic fail closed by default at Tier 1; deployments that opt in to raw IP access pair it with mandatory Tier 2 post-resolution anti-SSRF denylists (blocking cloud metadata `169.254.169.254`, bare-metal management/BMC subnets, node IPs, link-local, and unauthorized RFC 1918 or ClusterIP ranges).
- **Policy before DNS resolution (DNS exfiltration):** On both `CONNECT` and DoH paths, Tier 2 must authorize the requested hostname *before* issuing any upstream DNS query; otherwise an Actor can exfiltrate data encoded in subdomain labels even on blocked destinations (the same ordering constraint highlighted in [OpenAI's Codex sandbox](https://openai.com/index/inside-the-codex-sandbox/)). Broad wildcard allowlist rules (without subdomain depth bounds) or allowlisting public DNS/DoH/DoT services can still reopen a DNS exfiltration channel, and policy-before-resolution does not stop low-bandwidth covert channels (such as query timing or choice of hostnames) across already-allowed domains.
- **Example DNS options (implementation choice):** As long as direct port-53/853 bypass is blocked and Tier 2 authorizes targets before opening upstream connections, implementations can handle DNS locally in Tier 1, delegate it to Tier 2, or combine both:
  - *Local in Tier 1 (synthetic IPs):* Strips `search` domains and `ndots` from `/etc/resolv.conf` and answers `A`/`AAAA` locally with zero round trips and no DNS-phase exfiltration channel. Works with any L4 HTTP `CONNECT` proxy.
  - *Delegated to Tier 2 (Unified PEP DoH, [RFC 8484](https://www.rfc-editor.org/info/rfc8484)):* Forwards DoH queries over the brokered channel to Tier 2. For policy denials, Tier 2 returns **`NXDOMAIN` with a zero-TTL SOA record and RFC 8914 Extended DNS Error 15 (`Blocked`)**. Using `NXDOMAIN` instead of `REFUSED` avoids stub-resolver stalls and retry amplification under Kubernetes `ClusterFirst` (`ndots:5`): `musl` ignores UDP `REFUSED` until timeout (`EAI_AGAIN`) and aborts search expansion before reaching allowed bare hostnames, while Go and `glibc` retry across nameservers on `REFUSED`. With `NXDOMAIN`, stub resolvers advance cleanly across search suffixes and fail fast on blocked bare names, the zero-TTL SOA prevents negative caching across policy updates, and `EDE 15` lets operators and EDE-aware clients tell policy blocks from genuinely absent names. `CNAME` chains flatten to original QNAME authorization, `HTTPS`/`SVCB` IP hints are stripped, and `TXT`/`SRV` are policy-gated.
  - *Delegated to a separate DNS PEP:* Sends RFC 8484 DoH queries to an independent policy-enforcing DNS resolver when pairing a `CONNECT`-only traffic PEP with a separate DNS firewall.
  - *Mixed (real DNS for HTTP/HTTPS, synthetic IPs for non-SNI TCP):* Returns real policy-enforced DNS for HTTP/HTTPS (routing on HTTP `Host` or TLS SNI) and uses synthetic IPs only for plain TCP / non-SNI flows, avoiding per-Actor DNS map state across snapshots and browser LNA issues on private ranges (provided Tier 2 authorizes before resolving, dials by authorized hostname, and handles ECH / `HTTPS`-`SVCB`).
- **Stream fairness, TCP error semantics, and TLS MITM caveats:** Separating DoH/control streams from bulk data pools avoids HTTP/2 head-of-line blocking. Deferring the guest TCP `SYN-ACK` until Tier 2 accepts `CONNECT` turns `Proxy-Status` denials into clean TCP `RST` errors. When TLS interception is enabled for legacy HTTPS clients, operators must configure per-language trust stores inside the sandbox, accept broken certificate pinning, guard the minting CA key inside Tier 2's TCB, and block or downgrade QUIC on UDP/443 so clients do not bypass TCP inspection.

### A.6 Pluggable Userspace Stacks and Tenancy

Decoupling the node driver from the userspace stack via a small `AF_UNIX` FD-handoff contract keeps tenancy models pluggable:

- **Per-tenant or per-sandbox stacks (recommended default for untrusted multi-tenancy):** Each sandbox or tenant gets its own unprivileged worker, cgroup memory limit, and broker FD so a parser bug, connection flood, or OOM stays confined to one tenant.
- **Shared per-node stack (density mode for single-tenant or soft-tenancy fleets):** One memory-safe unprivileged worker handles multiple sandboxes to cut base memory and keep FD handoff sub-millisecond, paired with per-sandbox connection, buffer, PPS, and Virtual DNS table quotas.
- **Bring Your Own Stack (BYOS):** Any unprivileged userspace TCP/IP stack — preferably written in a memory-safe language such as Go or Rust — can implement the same contract. Memory-unsafe stacks (such as C) belong strictly in per-sandbox isolated mode.

### A.7 Operability, Bare-Metal / Cloud Integration, and Mesh Coexistence

- **Off-etcd per-Actor flow logs and metering:** Pod + Actor attestation on every stream lets Tier 2 emit structured flow logs (resolved destinations, bytes, allow/deny decisions) and egress billing metrics outside etcd, preserving attribution across suspend, migration, and warm-pool rebinding.
- **Per-hop diagnostics and MTU:** Drivers export per-sandbox drop and error counters (TUN/TAP drops, DNS table pressure, `AF_UNIX` backpressure, mTLS/HTTP2 resets, `Proxy-Status` denials) plus an operator trace hook. Guest interface MTU accounts for tunnel overhead, with synthetic ICMP Packet Too Big generation for UDP flows.
- **IPv6-only and dual-stack clusters:** IPv4 guest traffic can ride over IPv6-only Tier 1-to-Tier 2 mTLS transports. Returning only configured address families in Synthetic DNS prevents Happy Eyeballs duplicate `CONNECT` storms.
- **Enterprise, bare-metal, and cloud network integration:** Tier 2 PEPs map tenant and Actor identities onto existing network controls — on-premises/bare-metal (VRF/VLAN/BGP routing, static or tenant-dedicated egress IPs, corporate firewalls, split-horizon internal DNS, air-gapped registries) or cloud (VPC firewall boundaries, PrivateLink / Private Service Connect) — and run topology-local to avoid hairpinning.
- **Service mesh coexistence:** Integrating IP-less Actors into existing tunnel-based meshes (such as Istio Ambient HBONE or Linkerd mTLS proxies) requires agreeing on hostname `:authority`, DoH, `connect-udp`, Actor identity propagation, IP-less inbound, and coexistence rules so isolated Actors can call meshed cluster Services without double encapsulation.

### A.8 Runtime Plumbing and Checkpoint/Restore Edge Cases

- **Standard Linux containers (`runc`):** With KEP-6313 (`spec.podNetwork: Isolated`), the runtime creates a loopback-only netns; the node driver verifies loopback-only isolation, creates a persistent L3 TUN device, and passes its FD to the userspace stack. On older clusters without KEP-6313, native CNI integration is safer than brittle external `eth0` blocking or additive `NetworkPolicy` (which fails open).
- **`gVisor` (`runsc`) interim CNI-era bridge:** Because `runsc` captures `eth0` and starts its Sentry stack before NRI `RunPodSandbox` runs, a TUN injected afterward is invisible to Sentry. Moving the host `veth` peer into an empty isolated netns and passing an `AF_PACKET` FD to L2 TAP mode works for lab testing on kind, but still needs CNI to create `eth0`, does not work under `spec.podNetwork: Isolated`, breaks kubelet probes, stacks two userspace TCP stacks, and is unsafe on production CNIs (OVN-Kubernetes, Cilium, Calico). Production CNI-free `gVisor` and Kata Containers support depends on pre-start CRI/OCI `linux.netDevices` FD delegation.
- **KVM microVMs:** VMMs with L2 `vhost-user-net` or UDS `virtio-net` backends (such as QEMU, Cloud Hypervisor, or Kata Containers) attach directly to a host userspace stack with zero in-guest networking agent. VMMs that expose `virtio-net` only over host TAP (such as Firecracker today) stay off the host network stack by routing over `AF_VSOCK` via a minimal in-guest forwarder (or dropping the guest NIC when using explicit capability sockets).
- **NRI failure isolation:** NRI hooks isolate errors strictly to opting-in Pods so system and regular CNI Pods are never blocked.
- **Suspend/freeze and Checkpoint/Restore ([KEP-5823](https://github.com/kubernetes/enhancements/blob/master/keps/sig-node/5823-pod-level-checkpoint-restore/README.md)):** Because cgroup freeze or pause does not trigger NRI `StopPodSandbox`/`RemoveContainer` today, tearing down active tunnels on suspend (and sending TCP `RST` on resume so workloads re-authorize cleanly without stale grants or TLS session-ticket reuse) needs explicit CRI/NRI suspend and resume hooks. On restore from cloned pre-claim snapshots, the runtime must re-seed guest and userspace CSPRNG entropy (preventing inner TLS nonce reuse) and either persist Virtual DNS state or use DNS `TTL=0`. Post-claim checkpoints may hold response-borne tokens or cookies in RAM and belong only to single-owner migration, never cross-tenant cloning.

### A.9 Reference Prototype (`aojea/agents.net`)

[`aojea/agents.net`](https://github.com/aojea/agents.net) implements the host userspace stack pattern as five small binaries:

- `kube-net-driver` — DRA + NRI node plumbing and mTLS transport driver
- `kube-netstack` — unprivileged Go (`gVisor` netstack) userspace packet worker
- `kube-pep` — minimal reference Tier 2 egress and DoH PEP
- `kube-inbound` — minimal reference Tier 2 IP-less inbound gateway
- `kube-tun2connect` — in-guest `AF_VSOCK` helper for zero-NIC Firecracker microVMs

Four end-to-end test suites exercise the matrix:

- **`runc` containers (`test/smoke.sh`):** Kind cluster running the two-container `kube-net-driver` + `kube-netstack` DaemonSet over L3 TUN, validating Synthetic and DoH DNS modes, `kube-pep`, and IP-less inbound via `kube-inbound`.
- **Unmodified HTTP/2 proxy (`test/envoy/run.sh`):** Stock Envoy handling mTLS HTTP/2 `CONNECT` with RBAC, `connect-udp`, and RFC 8484 DoH on one listener, plus inbound mTLS `CONNECT` tunnels (`internal_listener` + `tcp_proxy` `tunneling_config`).
- **`gVisor` sandboxes (`test/gvisor/run.sh`):** Kind cluster with `RuntimeClass: gvisor` (`systrap`, no `--host-uds`, no `HTTP_PROXY`), using the interim `veth`-isolation `AF_PACKET` bridge into `kube-netstack` L2 TAP mode to validate unmodified Python DNS (DoH, search domains, `NXDOMAIN`), HTTPS, UDP, raw-IP blocking, and IP-less inbound.
- **KVM microVMs (`test/microvm/run.sh`):** Runs on `/dev/kvm` covering both zero-agent QEMU L2 `virtio-net` (into `kube-netstack` L2 TAP mode) and zero-NIC Firecracker without host TAP over `AF_VSOCK` (via `kube-tun2connect` to `kube-pep` and `vsock` inbound).

**Prototype-to-production gaps observed:**

1. **Local broker framing and `runc` inbound:** Today `kube-netstack` obtains per-flow `SOCK_STREAM` descriptors over `AF_UNIX SOCK_SEQPACKET` and sends local HTTP/1.1 `CONNECT`/`connect-udp`/DoH requests validated by `kube-net-driver`, and `runc` inbound dials `127.0.0.1:<port>` inside the Pod netns via `socketat` (while `gVisor`/microVM already route inbound through `kube-netstack` via `OpDialInbound`). Moving the local hop to a minimal binary dial message and routing all inbound through the unprivileged stack (Appendix A.4) removes HTTP parsing and Pod-netns `setns` dials from the privileged driver.
2. **Inbound directory:** The prototype publishes low-churn inbound metadata via `ResourceClaim.status` ([KEP-4817](https://github.com/kubernetes/enhancements/issues/4817)). Dense clusters need an off-etcd lookup/picker plane instead of 1:1 DRA status watches.
3. **CNI-free `gVisor` / Kata plumbing:** The `gVisor` suite relies on a CNI-era `veth` bridge, highlighting why pre-start CRI/OCI interface FD handoff (Appendix A.8) is needed for production CNI-free sandbox runtimes.
4. **Configurable synthetic IPv6 pool:** In the prototype, `kube-netstack` defaults IPv6 synthetic addresses to `100::/64` ([RFC 6666](https://www.rfc-editor.org/info/rfc6666)) alongside `198.18.0.0/15` ([RFC 2544](https://www.rfc-editor.org/info/rfc2544)). Production deployments should configure a cluster-appropriate non-routable IPv6 prefix only when IPv6 is enabled. (DoH policy denials in `kube-pep` and `DoHVirtualDNS` return `NXDOMAIN` with a zero-TTL SOA record and RFC 8914 Extended DNS Error 15 `Blocked`, matching Appendix A.5.)
5. **KEP-6313 (`spec.podNetwork: Isolated`) adoption:** `install.yaml` and `README.md` default to `PodNetworkIsolated`, while CI suites currently run `NetworkPolicyDenyAll` (confining `eth0` with Pod-side and host-side `veth` `tc clsact` filters) on Kubernetes 1.36 kind clusters until Kubernetes 1.38 and containerd/CRI-O releases with `pod_network_isolated` ship.
6. **Model B (multi-Actor envelopes):** The prototype currently focuses on Model A (Pod-level isolation) while SIG Node and Agent Substrate Actor primitives continue to evolve.

---

## References

### Policy Enforcement, Zero Trust, and Agent Auditing
- **RFC 2753** — R. Yavatkar, D. Pendarakis, R. Guerin, *A Framework for Policy-based Admission Control*, IETF, January 2000. https://www.rfc-editor.org/info/rfc2753
- **RFC 3838** — A. Barbir, O. Batuner, A. Beck, T. Chan, H. Orman, *Policy, Authorization, and Enforcement Requirements of the Open Pluggable Edge Services (OPES)*, IETF, August 2004. https://www.rfc-editor.org/info/rfc3838/
- **NIST SP 800-207** — S. Rose, O. Borchert, S. Mitchell, S. Connelly, *Zero Trust Architecture*, NIST, August 2020. https://csrc.nist.gov/pubs/sp/800/207/final
- **IETF Internet-Draft** — C. P. Liu, Y. Ni, *Enforcement Points for Agents* (`draft-liu-audit-enforcement-points-00`), IETF, 2026. https://www.ietf.org/archive/id/draft-liu-audit-enforcement-points-00.html

### HTTP Tunneling, Proxying, and Addressing Standards
- **RFC 9110** — R. Fielding, M. Nottingham, J. Reschke, *HTTP Semantics* (`CONNECT`), IETF, June 2022. https://www.rfc-editor.org/info/rfc9110
- **RFC 8441** — P. McManus, *Bootstrapping WebSockets with HTTP/2* (Extended `CONNECT`), IETF, September 2018. https://www.rfc-editor.org/info/rfc8441
- **RFC 9297** — D. Schinazi, L. Pardue, *HTTP Datagrams and the Capsule Protocol*, IETF, August 2022. https://www.rfc-editor.org/info/rfc9297
- **RFC 9298** — D. Schinazi, *Proxying UDP in HTTP* (`connect-udp`), IETF, August 2022. https://www.rfc-editor.org/info/rfc9298
- **RFC 8484** — P. Hoffman, P. McManus, *DNS Queries over HTTPS (DoH)*, IETF, October 2018. https://www.rfc-editor.org/info/rfc8484
- **RFC 8914** — W. Kumari et al., *Extended DNS Errors*, IETF, October 2020. https://www.rfc-editor.org/info/rfc8914
- **RFC 9209** — M. Nottingham, P. Sikora, *The Proxy-Status HTTP Response Header Field*, IETF, June 2022. https://www.rfc-editor.org/info/rfc9209
- **RFC 2544 / RFC 6666** — Dedicated non-overlapping benchmark/discard address blocks (`198.18.0.0/15`, `100::/64`). https://www.rfc-editor.org/info/rfc2544, https://www.rfc-editor.org/info/rfc6666

### Userspace Networking, Privilege Separation, and Sandboxing Literature
- **OpenSSH Privilege Separation** — N. Provos, M. Friedl, P. Honeyman, *Preventing Privilege Escalation*, USENIX Security 2003. https://www.usenix.org/conference/12th-usenix-security-symposium/preventing-privilege-escalation
- **Capsicum** — R. N. M. Watson, J. Anderson, B. Laurie, K. Kennaway, *Capsicum: Practical Capabilities for UNIX*, USENIX Security 2010. https://www.usenix.org/conference/usenixsecurity10/capsicum-practical-capabilities-unix
- **Andromeda** — M. Dalton et al., *Andromeda: Performance, Isolation, and Velocity at Scale in Cloud Network Virtualization*, USENIX NSDI 2018. https://www.usenix.org/conference/nsdi18/presentation/dalton
- **Snap** — M. Marty et al., *Snap: a Microkernel Approach to Host Networking*, ACM SOSP 2019. https://dl.acm.org/doi/10.1145/3341301.3359657
- **Firecracker** — A. Agache et al., *Firecracker: Lightweight Virtualization for Serverless Applications*, USENIX NSDI 2020. https://www.usenix.org/conference/nsdi20/presentation/agache
- **Kubernetes Network Driver Model** — A. Ojea, *The Kubernetes Network Driver Model: A Composable Architecture for High-Performance Networking*, IEEE LCN 2025 (`arXiv:2506.23628`). https://arxiv.org/abs/2506.23628

### Kubernetes, CNCF, and Agentic Ecosystem Projects
- **CNCF Maintainer Summit #126** — *Evolving Kubernetes for Agentic Workloads: Rethinking the Pod and Node Boundary*. https://github.com/cncf/maintainer-summit/discussions/126
- **KEP-6313** — *Network Isolated Pods* (`spec.podNetwork: Isolated`). https://github.com/kubernetes/enhancements/issues/6313 (Alpha PR: https://github.com/kubernetes/kubernetes/pull/143280)
- **KEP-5972** — *Dynamic Pod Mutation: Optimistic Execution & Hierarchical Resource Delegation* (`5972-dynamic-containers`). https://github.com/kubernetes/enhancements/blob/master/keps/sig-node/5972-dynamic-containers/README.md
- **KEP-5823** — *Pod-Level Checkpoint/Restore*. https://github.com/kubernetes/enhancements/blob/master/keps/sig-node/5823-pod-level-checkpoint-restore/README.md
- **KEP-4817** — *DRA: Resource Claim Status with possible standardized network interface data*. https://github.com/kubernetes/enhancements/issues/4817
- **KEP-4317** — *Pod Certificates*. https://github.com/kubernetes/enhancements/issues/4317
- **Kubernetes Gateway API** — https://gateway-api.sigs.k8s.io/
- **SPIFFE** — *Secure Production Identity Framework for Everyone*. https://spiffe.io/
- **DRANET & Kubernetes Network Drivers** — https://github.com/kubernetes-sigs/dranet, https://github.com/kubernetes-sigs/kubernetes-network-drivers
- **Kubernetes `agent-sandbox`** — https://github.com/kubernetes-sigs/agent-sandbox
- **Agent Substrate** — *Architecture & Egress Traffic Guides*. https://github.com/agent-substrate/substrate
- **NVIDIA OpenShell** — *Architecture & Sandboxed Supervision*. https://github.com/ai-openshell/openshell
- **OpenAI Codex Sandbox** — *Inside the Codex sandbox*. https://openai.com/index/inside-the-codex-sandbox/
