# Kubernetes Networking for the Agentic Era

**Status:** Open Discussion — Architecture Draft  
**Reference Prototype:** [`aojea/agents.net`](https://github.com/aojea/agents.net)  
**Context:** Spin-off of [CNCF Maintainer Summit #126](https://github.com/cncf/maintainer-summit/discussions/126) (*Evolving Kubernetes for Agentic Workloads: Rethinking the Pod and Node Boundary*)

---

## Introduction

I spent a good part of this year trying to understand what is actually new about agentic workloads. As many of you know, that is how I learn: nothing beats getting your hands dirty, making mistakes, and learning from them. That work led me to start [`google/agentmesh`](https://github.com/google/agentmesh), learn from the [Agent Substrate](https://github.com/agent-substrate/substrate) community, and share notes with Dawn (SIG Node) that ended in the [CNCF Maintainer Summit #126](https://github.com/cncf/maintainer-summit/discussions/126) discussion on rethinking the Pod and node boundary.

Before jumping into architecture, I want to explain the problem in my own terms without the buzzwords. At the end of the day, an "agent" is just a process that talks to an LLM to decide what actions to take. To do that work, it calls tools over the network (like MCP servers), reads local files (skills and workspaces), or talks to other agents (via A2A or ACP). Borrowing a term from Agent Substrate, this document calls that running agent process (or agent-like workload) and its lifecycle an **Actor**, so we can talk about the workload separately from the Kubernetes Pod that hosts it.

Actors are not magic, but their scale and lifecycle look nothing like traditional microservices. Platforms suspend and resume them constantly, pack an order of magnitude more of them onto each node, and assume their code cannot be trusted. If you are as old as me, think of them as Gremlins eating after midnight; if you are younger, the Minions metaphor works just as well.

Because standard Pod networking does not fit that model, platforms such as [Agent Substrate](https://github.com/agent-substrate/substrate) and [NVIDIA OpenShell](https://github.com/ai-openshell/openshell) are building their own networking outside Kubernetes and treating clusters mostly as VM managers. This affects multiple SIGs—SIG Node, SIG Scheduling, SIG Storage, SIG Auth, SIG Apps, and Gateway API. SIG Node is our closest partner because we share the Pod, CRI, and node boundary, so this document builds alongside their Process Layer work (*Kubernetes as the Distributed OS for AI*). I wrote this to connect the work already happening across Kubernetes and agree on a common model before we end up with incompatible stacks.

---

## 1. Why Standard Pod Networking Is Not Enough

Standard CNI networking works great for traditional services, and clusters that want it should keep full compatibility. Agentic workloads flip almost every assumption standard Pod networking was built on:

| Assumption | Traditional Microservices | Agentic Actors |
| --- | --- | --- |
| **Workload unit** | 1 Pod = 1 long-lived service replica | 1 Pod, or 1 of many Actors inside an envelope Pod |
| **Lifecycle & density** | Steady replicas; minutes to days | Mostly idle while waiting on LLMs or humans; sub-second suspend/restore; 10x+ density on bare metal or cloud |
| **Trust model** | Trusted, deterministic build artifact | Untrusted, non-deterministic execution |
| **Identity & secrets** | Static `ServiceAccount` or secrets mounted in Pod | Delegated, narrowed permissions; raw secrets kept outside the sandbox |
| **Outbound targets** | Known services or static CIDRs | Rotating internet APIs, CDNs, and MCP/A2A tools by name |
| **Inbound reachability** | Always-on Pod IP + `Service` / `EndpointSlice` | Parked when idle; woken on demand without a Pod IP |

When you run dense, multi-tenant, untrusted Actors on standard Pod networking, we can observe four main issues:

1. **Host network exposure and kernel blast radius.** Standard `veth` plumbing sends untrusted guest packets through the host network namespace's routing tables, `conntrack`, `nf_tables`, and CNI dataplanes. For `runc` containers, removing `veth` cuts off direct host-netns exposure; paired with `gVisor`, Kata Containers, or KVM microVMs, keeping packet parsing off the host kernel network stack shrinks the attack surface and lets operators patch stack bugs without rebooting nodes. Production networks have run userspace dataplanes this way for years—from DPDK and OVS-DPDK on bare metal to Google's **Andromeda** ([Dalton et al., NSDI 2018](https://www.usenix.org/conference/nsdi18/presentation/dalton)) and **Snap** ([Marty et al., SOSP 2019](https://dl.acm.org/doi/10.1145/3341301.3359657)).
2. **Pod IPs add no value here, while hurting density and speed.** Whether you run on bare metal or in the cloud, holding CPU, memory, and IPs for mostly idle Actors wastes capacity. An IP address buys you nothing here: a UUID identifies the Actor, HTTP proxies handle routing, and authentication uses cryptographic identities (such as SPIFFE SVIDs) or delegated tokens rather than source IPs. Assigning a cluster, bare-metal, or VPC IP to every Actor burns IPAM space and churns CNI plugins, eBPF maps, and nftables rules for an address nobody relies on. Creating a Pod or `Service` per short-lived Actor also puts heavy write load on the apiserver, etcd, and `EndpointSlice` controllers.
3. **IP firewalls and `HTTP_PROXY` do not enforce agent policy.** Model APIs, package registries, and tools sit behind shared CDNs with rotating IPs, so IP-based `NetworkPolicy` breaks and leaves room for DNS rebinding. `HTTP_PROXY` is only a hint: any binary or LLM-written script that ignores environment variables opens direct sockets if the sandbox still has a route out. Any API key or private key mounted inside the sandbox leaks as soon as prompt injection runs code.
4. **In-Pod proxy sidecars put the boundary in the wrong place for untrusted sandboxes.** Adding a proxy or TUN sidecar inside every untrusted sandbox Pod increases per-Pod memory overhead, often places `CAP_NET_ADMIN` and `/dev/net/tun` inside the Pod boundary, and forces tenant Pod restarts for proxy upgrades.

---

## 2. The Pod and the Actor

Before looking at a network architecture, we need to be clear about how an **Actor** maps onto a Kubernetes **Pod**. High-density platforms cannot create a new Pod, DRA claim, or `Service` in etcd for every short-lived Actor. Today, two models are emerging:

| | **Model A: Warm-Pool Pod** (e.g., `agent-sandbox`) | **Model B: Envelope Pod** (e.g., Agent Substrate, KEP-5972) |
| --- | --- | --- |
| **Mapping** | 1 Pod = 1 Actor | 1 Pod = *N* Actors |
| **Actor isolation** | Pod sandbox (container, `gVisor`, Kata, or microVM) | Per-Actor microVM or Isolated Container (no shared `netns` or `localhost`) |
| **Virtual interfaces** | 1 isolated interface + 1 Virtual DNS table per Pod | 1 isolated interface + 1 Virtual DNS table *per Actor* |
| **When an Actor starts** | Controller binds a pre-warmed Pod; host swaps Actor identity and flushes old state | Node spawns or resumes the Actor locally inside the envelope Pod |
| **etcd writes per Actor** | Claim binding (Pod already exists) | Zero |

In **Model A**, a controller keeps idle warm Pods ready and binds one to a user's `SandboxClaim` on demand. The catch: a Pod's Kubernetes identity (`PodUID`, `ServiceAccount`) never changes after creation, even when a new tenant claims it.

In **Model B**, Kubernetes schedules long-lived worker Pods only as outer resource envelopes (placement, quota, DRA budget). Each Actor inside the envelope runs in its own isolated sandbox boundary—a microVM or an Isolated Container under SIG Node's Dynamic Containers direction ([KEP-5972](https://github.com/kubernetes/enhancements/blob/master/keps/sig-node/5972-dynamic-containers/README.md))—without sharing a Linux network namespace or `localhost` with sibling Actors. The node networking layer demultiplexes Actors internally so each one stays isolated.

### Two Layers of Identity: Pod vs. Actor

Supporting both models without apiserver bottlenecks means splitting identity into two layers:

| Layer | Proves | Lifetime | Who asserts it | etcd cost |
| --- | --- | --- | --- | --- |
| **Pod Identity** | `node`, `namespace`, `pod`, `podUID`, `serviceAccount` | Fixed for Pod life | Node-attested cert (host-held, never inside sandbox) | Once at Pod start |
| **Actor Identity** | `actorID`, tenant/session scope, policy version | Per claim or per Actor | Host confinement layer on every stream | Zero per Actor |

The sandbox never holds the signing key or touches the upstream transport directly. The host-side networking layer owns each Actor's virtual interface, stamps the `(Pod, Actor)` identity onto outgoing streams, and sends them over a node-authenticated connection. Off-host gateways verify that the Pod is actually scheduled on that node (analogous to Kubernetes `NodeRestriction`) and trust the node's Actor stamp—just as Kubernetes already trusts kubelet to isolate containers on a node. In Model A, claiming a warm Pod signals the node layer to swap the Actor identity and flush pre-claim sockets, Virtual DNS entries, and TLS resumption tickets. Parked or snapshotted Actors hold neither a Pod IP nor injected secrets (Appendix A.8).

---

## 3. The Two-Tier Architecture

The design follows five simple invariants that hold regardless of which CNI, runtime, proxy, or service mesh a cluster runs:

1. **Fail-closed confinement:** An Actor starts network-isolated with no Pod IP and no direct path to host or cluster routing.
2. **Zero secrets in the sandbox:** Untrusted code never holds long-lived API keys or mTLS private keys; identity is host-attested and credentials are injected outside the sandbox.
3. **Decouple the Pod from the Actor:** Kubernetes manages the Pod envelope and immutable Pod identity; Actors bind, suspend, resume, and multiplex without Pod IP or etcd churn.
4. **Separate confinement from policy:** Tier 1 on the node enforces isolation and identity; Tier 2 off-host enforces L4/L7 policy, credentials, and routing. Neither tier dictates the other's implementation.
5. **Address by name and identity, not IP:** Outbound policy authorizes destinations by hostname or service identity, and inbound locates `(node, pod, actor)` off-etcd without assigning Pod IPs.

We do not need to invent new protocols to build this. Across microVMs, proxies, meshes, and agent platforms, networking has converged on removing direct IP routes from the sandbox and tunneling traffic through standard HTTP `CONNECT` proxies (or explicit local capability sockets) to an off-host Policy Enforcement Point—combining established Zero Trust boundaries ([NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final), [`draft-liu-audit-enforcement-points-00`](https://www.ietf.org/archive/id/draft-liu-audit-enforcement-points-00.html)) with standard IETF HTTP tunneling ([RFC 9110](https://www.rfc-editor.org/info/rfc9110), [RFC 9298](https://www.rfc-editor.org/info/rfc9298); full list in References).

In Kubernetes, SIG Network has already built the core primitives for this shift: after lessons from Multi-Network ([KEP-3698](https://github.com/kubernetes/enhancements/issues/3698)), we moved toward composable [Kubernetes Network Drivers](https://github.com/kubernetes-sigs/kubernetes-network-drivers) using DRA and NRI ([DRANET](https://github.com/kubernetes-sigs/dranet)), and now `spec.podNetwork: Isolated` in [KEP-6313](https://github.com/kubernetes/enhancements/issues/6313), which starts a Pod loopback-only with no CNI call, no Pod IP, and fail-closed runtime capability checks.

Put together, agent networking splits into **two tiers**:

```mermaid
flowchart TB
    subgraph T1["Tier 1: Pod & Node Confinement"]
        direction LR
        subgraph Iso["IP-less Isolated Path (KEP-6313)"]
            direction TB
            Pod["Pod or Envelope (no Pod IP; 1 or N Actors)"]
            Provider["Tier 1 Provider (Confinement, Demux & Attestation)"]
            Pod <== "Isolated virtual link / capability socket" ==> Provider
        end

        subgraph Trad["Compatibility Path"]
            CNI["Standard CNI Pod (Pod IP, Services)"]
        end
    end

    subgraph T2["Tier 2: Off-Host Policy & Gateways"]
        direction LR
        PEP["Egress PEP (Policy, Anti-SSRF, Credentials, Logs)"]
        IGW["Inbound Gateway (Auth, Off-etcd Discovery & Wake)"]
    end

    Provider == "Authenticated tunnel + Pod & Actor identity" ==> PEP
    CNI -.-> |"Standard proxy or mesh egress"| PEP
    IGW == "Authenticated node delivery" ==> Provider
    IGW -.-> |"Standard Pod-IP routing"| CNI
```

Core Kubernetes does not prescribe a single node datapath or a single off-host proxy. The table below outlines how responsibilities can divide across the ecosystem:

| Layer | Suggested Home | Shared Building Blocks |
| --- | --- | --- |
| **Core Kubernetes** | SIG Network, SIG Node, SIG Auth | Fail-closed Pod isolation (`spec.podNetwork: Isolated`), Pod/Actor lifecycle boundaries, runtime capability discovery, and host-verifiable workload identity. |
| **Tier 1: Node Confinement** | CNI, runtime, or driver authors | Native CNI confinement (Cilium, Calico, OVN-Kubernetes, and others), eBPF/OVS dataplanes, unprivileged host userspace stacks, VMM/DPU proxies, capability sockets, and Virtual DNS. |
| **Inter-Tier Boundary** | Open standards / Ecosystem convention | Minimal authenticated wire contract (candidate: mTLS + HTTP `CONNECT`, `connect-udp`, DoH, `Proxy-Status`, and Pod + Actor identity encoding) so both tiers stay independently swappable. |
| **Tier 2: Policy & Gateways** | SIG Network (Gateway API / GAIA), SIG Apps, proxies, meshes, SWGs | Portable policy and routing APIs (`InferencePool`, `XAccessPolicy`, off-etcd Actor discovery, wake-on-traffic callouts), credential brokering, and sandbox lifecycle CRDs (`agent-sandbox`). |

### Tier 1: Node Confinement (Two Paths)

- **IP-less isolated path:** Uses KEP-6313 (`spec.podNetwork: Isolated`) with no CNI call and no Pod IP. Any Tier 1 provider—a native CNI plugin, eBPF/OVS dataplane, unprivileged host userspace stack, VMM/DPU proxy, or explicit capability socket—confines guest traffic, demultiplexes Actors in Model B, and bridges flows to Tier 2 with attested identity.
- **Traditional CNI path (compatibility):** Clusters that do not need strict confinement can keep running workloads like [`agent-sandbox`](https://github.com/kubernetes-sigs/agent-sandbox) on standard CNI Pods with Pod IPs and `NetworkPolicy`, routing through the same Tier 2 PEPs and gateways.

### Tier 2: Policy, Credentials, and Gateways (GAIA)

L7 policy, routing, credential injection, and external gateways live off-host in Tier 2. Operators already run diverse engines here across bare-metal, on-premises, and cloud clusters: Gateway API controllers, service meshes, Envoy-based or Rust-based proxies, and enterprise or cloud Secure Web Gateways.

Over the past year, different Kubernetes subprojects built pieces of this layer independently: `InferencePool` in Gateway API Inference Extension (GIE), `XAccessPolicy` in `kube-agentic-networking` (KAN), and proposals in WG AI Gateway. That split showed how easily agent APIs can fragment without coordination—which is why it was great to see the community propose **GAIA** (*Gateway for AI and Agents*) to consolidate them under Gateway API. Forward-proxy egress, DNS/DoH routing, credential brokering, and IP-less backends are still open design areas; aligning Tier 1 and Tier 2 now keeps policy APIs decoupled from node plumbing.

### Outbound Egress Modes (L4 vs. L7)

Regardless of which Tier 2 proxy or mesh terminates the tunnel, encrypted guest TLS creates two egress modes:

- **L4 / SNI passthrough:** Tier 2 enforces host, port, SNI, and anti-SSRF rules without decrypting guest TLS. The sandbox needs no custom CA and certificate pinning keeps working, though Tier 2 cannot inspect MCP/A2A payloads or inject HTTP credentials into HTTPS requests.
- **L7 inspection and credential injection:** Checking MCP/A2A calls or injecting API keys takes one of two approaches. The cleanest option uses a **gateway-owned virtual origin** (for example, the sandbox calls plain `http://openai.internal` and Tier 2 opens the real `https://api.openai.com` connection with the API key) or an explicit local capability socket—no MITM CA needed. The fallback for legacy HTTPS clients is TLS interception with a custom CA trusted by the sandbox, with well-known operational trade-offs (Appendix A.5).

---

## 4. Life of a Request

To make this concrete, here are two everyday flows for an Actor running unmodified POSIX tools (`curl`, `git`, `pip`, Python) in an IP-less sandbox. (This walkthrough illustrates the transparent IP compatibility path; native CNI, eBPF/OVS, or VMM/DPU providers enforce the same boundary locally, while structured API clients can skip IP and DNS completely using explicit capability sockets in Appendix A.2.)

### Outbound: `curl https://api.github.com`

1. **Confinement and Actor demultiplexing.** KEP-6313 starts the Pod loopback-only from Kubernetes's point of view (no CNI call, no cluster `PodIP`). Tier 1 attaches a private virtual interface (TUN, TAP, or vsock) with a local-only address and default route that terminates in the Tier 1 datapath—never touching host routing or cluster IPAM—plus a read-only `/etc/resolv.conf` pointing to Tier 1's local resolver.
   - In **Model A** (1 Pod = 1 Actor), that Pod gets one isolated interface, one Virtual DNS table, and one Actor identity.
   - In **Model B** (1 Envelope Pod = *N* Actors), Tier 1 demultiplexes internally so each Actor gets its own interface, Virtual DNS table, and Actor identity.
   - In both models, Tier 1 drops raw IP connections (such as `169.254.169.254`) and direct DNS packets (ports 53/853) by default, even if the Actor ignores `HTTP_PROXY`.
2. **Virtual DNS.** `curl` resolves `api.github.com`. Because TCP `SYN` packets carry IPs rather than hostnames, Tier 1 assigns a per-Actor synthetic non-routable IP (from `198.18.0.0/15`, RFC 2544) as a handle for `api.github.com`—so two Actors never collide and real upstream IPs never enter the sandbox. In local Synthetic mode, Tier 1 replies immediately; in DoH mode, Tier 1 asks Tier 2 first so denied domains fail at DNS with `REFUSED` (`Blocked`) before any socket opens. Both modes return a synthetic IP when allowed.
3. **Attested tunnel.** `curl` sends a TCP `SYN` to that synthetic IP on port `443`. Tier 1 terminates the guest TCP connection, looks up the synthetic IP in that Actor's table to recover `api.github.com:443`, stamps the attested Pod + Actor identity, and opens an authenticated tunnel (for example, mTLS HTTP/2 `CONNECT api.github.com:443`) to Tier 2. Guest TLS stays end-to-end to `api.github.com` unless TLS inspection is enabled.
4. **Policy and credentials at Tier 2.** Tier 2 verifies that the node owns the Pod, checks the Actor's allow/deny policy, resolves `api.github.com` itself, and blocks private, link-local, or cloud/BMC metadata IPs (stopping SSRF and DNS rebinding). Allowed flows complete the guest TCP handshake and stream end to end; denied flows fail immediately with a TCP `RST`. *(To inject API keys without TLS interception, the Actor calls a gateway virtual origin like `http://github.internal` or a capability socket instead.)*

### Inbound: Waking a Parked Actor

1. **Gateway entry.** A user or peer agent calls Actor `A` through a Tier 2 inbound gateway. Actor `A` has no Pod IP and no `EndpointSlice`.
2. **Off-etcd discovery and wake-on-traffic.** The gateway queries a fast lookup service outside etcd. If Actor `A` is parked, the gateway holds the request while the workload controller wakes or restores Actor `A` onto a node (in its own Pod or inside an envelope Pod) and returns its `(node, pod, actor)` location.
3. **Authenticated node delivery.** Tier 2 delivers the stream over an authenticated channel to the hosting node (whether via pooled node-dialed tunnels or node-initiated reverse tunnels is an implementation detail).
4. **Demultiplexing to the Actor.** Tier 1 demultiplexes the stream to Actor `A`'s private interface and opens a normal TCP socket to `:8080` inside the sandbox, so the process listening on `:8080` works with zero code changes. When Actor `A` goes idle again, suspending it closes active streams cleanly with zero IPAM or etcd churn.

---

## 5. How This Fits Existing Projects

Keeping core Kubernetes small and separating Tier 1 confinement from Tier 2 policy lets existing projects plug into one shared ecosystem without locking clusters into one vendor or stack:

- **CNI plugins (Cilium, Calico, OVN-Kubernetes, and others):** Core Kubernetes standardizes `spec.podNetwork: Isolated` and runtime hooks, not a single node datapath. CNIs can leave traditional Pod networking untouched while a node driver handles isolated Pods, or implement Tier 1 natively in eBPF, OVS/OVN, or hardware/DPU dataplanes across bare-metal (such as OpenShift and on-premises clusters) and cloud environments.
- **Proxies, service meshes, and AI gateways:** Tier 2 is a role, not one implementation. Envoy-based gateways and meshes (Envoy Gateway, Istio, kgateway), Rust-based proxies and AI gateways (Linkerd, agentgateway, Pingora-based proxies, ztunnel), CNI-integrated gateways, and on-premises or cloud Secure Web Gateways all bring different trade-offs. A clean boundary lets operators choose—or switch between—Tier 2 engines without replacing node plumbing, and lets existing meshes integrate IP-less Actors without running two separate meshes.
- **Gateway API (GAIA):** Consolidating `InferencePool`, `XAccessPolicy`, and future agent routing/discovery APIs under GAIA gives Tier 2 one portable Kubernetes API surface across every conformant controller and proxy.
- **Container and sandbox runtimes (`containerd`, `CRI-O`, Kata Containers, `gVisor`, Firecracker/KVM):** Shared pre-start interface delegation and lifecycle hooks allow every isolation runtime to run CNI-free Tier 1 confinement without CNI-era workarounds.
- **SIG Apps [`agent-sandbox`](https://github.com/kubernetes-sigs/agent-sandbox):** `Sandbox`, `SandboxWarmPool`, and `SandboxClaim` keep their core APIs and can opt into Tier 1 via `spec.podNetwork: Isolated` (backed by a node driver or native CNI), paired with router updates for claim-time Actor rebinding and IP-less inbound routing.
- **Agent platforms ([Agent Substrate](https://github.com/agent-substrate/substrate), [NVIDIA OpenShell](https://github.com/ai-openshell/openshell), and others):** Both Substrate (envelope worker Pods behind an off-sandbox egress PEP and `CONNECT`-based inbound router) and OpenShell (default-deny outer fence with a single authenticated HTTP/2 supervision channel for DNS, TCP, and credentials) already follow this two-tier split. Shared upstream primitives let platforms build on standard Kubernetes plumbing instead of carrying custom cluster-wide networking forever.

**Validating the model in code (`aojea/agents.net`):** Following SIG Network's tradition of testing ideas against working code (`kindnet`, `kube-network-policies`, `DRANET`), we built a minimal reference prototype ([`aojea/agents.net`](https://github.com/aojea/agents.net)) using a privilege-separated host userspace stack. End-to-end tests validated the two-tier boundary across **`runc` containers, `gVisor` sandboxes, and KVM microVMs (QEMU and Firecracker)**, as well as against an unmodified off-the-shelf HTTP/2 proxy (tested with stock Envoy as one widely available implementation; any conformant proxy can fill the same role). The prototype confirmed both what works cleanly and where production clusters must go further—especially moving inbound discovery off `ResourceClaim.status` into an off-etcd lookup plane and adding pre-start runtime interface handoff for CNI-free `gVisor` and Kata. *(Full binary layout, test matrix, and prototype gaps are in Appendix A.9.)*

---

## 6. Open Questions Across SIGs

None of this works in isolation—it needs CNI authors, mesh, proxy, and Gateway API maintainers, runtime teams (`containerd`, `CRI-O`, Kata Containers, `gVisor`, Firecracker), and agent platform builders. Leaving runtime and transport plumbing as implementation details, four strategic architectural questions need cross-SIG consensus:

1. **Containers as Actors vs. Pod as the sole boundary?** (`SIG Node` + `SIG Network`)  
   Kubernetes historically equates one Pod with one network namespace and one identity. As SIG Node explores Dynamic Containers ([KEP-5972](https://github.com/kubernetes/enhancements/blob/master/keps/sig-node/5972-dynamic-containers/README.md)) and Isolated Containers inside an envelope Pod, should Kubernetes treat Containers as Actors—supporting container-scoped network isolation and identity in core Kubernetes—or keep the Pod as the sole network boundary and leave intra-Pod multiplexing to node frameworks?
2. **Pod attestation vs. Actor attestation (and WarmPool rebinding)?** (`SIG Auth` + `SIG Node` + `SIG Network`)  
   [KEP-4317](https://github.com/kubernetes/enhancements/issues/4317) (`PodCertificate`) puts certificates inside the Pod, where untrusted Actors can steal them. How should Tier 1 obtain host-held, node-attested Pod identity instead, layer dynamic Actor identity on top (across both envelope Pods and warm-pool Pods), and flush state cleanly on claim rebinding without etcd churn?
3. **What discovery interface should locate `(node, pod, actor)` off-etcd?** (`SIG Network / GAIA` + `SIG Apps`)  
   Leaving the actual transport tunnel back to the node as an implementation detail, do we need a standard off-etcd discovery and wake-on-traffic mechanism so Tier 2 gateways can find which node, Pod, and Actor to reach without creating per-Actor `Service` or `EndpointSlice` objects in etcd?
4. **Is it worth standardizing a minimal Tier 1 ↔ Tier 2 wire protocol?** (`SIG Network` + `GAIA` + Proxy, Mesh, and CNI communities)  
   Is it valuable to standardize a small, vendor-neutral wire protocol between Tier 1 and Tier 2 so operators can freely switch between Envoy, Istio, kgateway, Linkerd, Rust-based proxies (such as agentgateway or Pingora), and enterprise or cloud gateways without changing node plumbing—or should Kubernetes standardize only the control-plane APIs (`spec.podNetwork: Isolated` and GAIA) and leave the wire to paired stacks?

---

## Appendix: Security, Protocol, and Runtime Notes

This appendix collects the lower-level threat-model, protocol, operational, and prototype details that surfaced during reviews and testing. You do not need to read it to engage with the four architectural questions above, but it captures the edge cases a production implementation needs to handle.

### A.1 Threat Model and Tier 1 Properties

Tier 1 assumes code running inside an Actor sandbox (or untrusted tool container) is adversarial and may attempt credential theft, lateral movement, SSRF, or host DoS. Across Agent Substrate, OpenShell, and our prototypes, five properties matter regardless of which datapath a cluster uses:

1. Fail-closed Pod network isolation via KEP-6313 with no Pod IP and no CNI call.
2. No long-lived secrets or mTLS private keys inside the sandbox.
3. Interception of outbound traffic into authenticated Tier 2 tunnels with attested identity.
4. Optional inbound delivery without assigning a Pod IP.
5. Clear flow-attribution and teardown behavior.

### A.2 Capability Sockets vs. Transparent IP Compatibility

- **Explicit capability sockets:** Where workloads call structured APIs (LLM endpoints, MCP servers, A2A peers), per-endpoint `AF_UNIX` or `AF_VSOCK` sockets passed per capability ([Capsicum](https://www.usenix.org/conference/usenixsecurity10/capsicum-practical-capabilities-unix)) provide the smallest TCB: zero IP stack, zero DNS, and per-process attenuation.
- **Transparent IP compatibility path:** For unmodified POSIX workloads (`git`, `pip`, `npm`, generated scripts) that expect standard TCP/UDP sockets, Tier 1 removes ambient host routing and funnels all flows to Tier 2.

### A.3 KEP-6313 Pod Contract Details

Under [KEP-6313](https://github.com/kubernetes/enhancements/issues/6313) (`spec.podNetwork: Isolated`, merged as Alpha in Kubernetes v1.38 via [kubernetes#143280](https://github.com/kubernetes/kubernetes/pull/143280)):

- **Capability advertisement:** CRI `RuntimeFeatures.pod_network_isolated` is runtime-wide and maps to `Node.status.declaredFeatures` (`NetworkIsolatedPods`) under the fail-closed node declared features model.
- **Empty Pod IP and cluster fields:** `Pod.status.podIP` and `Pod.status.podIPs` are unset (enforced as an API invariant); `hostNetwork` cannot be combined with `spec.podNetwork`, `ports[*].hostPort` is forbidden, and isolated Pods are not selected into Services. Driver-injected virtual interfaces must not surface as `PodSandboxStatus` IPs in `containerd` or `CRI-O`.
- **Probes and lifecycle handlers:** API validation forbids `httpGet`, `tcpSocket`, and `grpc` probes as well as `httpGet`/`tcpSocket` `postStart`/`preStop` handlers because kubelet dials `PodIP` from the host netns. Workloads use `exec` probes (and `exec` or `sleep` lifecycle handlers); in Model B, the in-Pod multiplexer/supervisor checks individual Actor health directly.
- **DNS and service links:** KEP-6313 keeps default `dnsPolicy` (`ClusterFirst`) and `enableServiceLinks` (`true`) unchanged. Workloads using Virtual DNS should set `dnsPolicy` and `enableServiceLinks: false` explicitly so kubelet does not inject unreachable ClusterIP environment variables (`KUBERNETES_SERVICE_HOST`) or conflict with driver-mounted `/etc/resolv.conf`.

### A.4 Privilege Separation for Host Userspace Stacks

For implementations using a host userspace network stack (as in `aojea/agents.net`), following OpenSSH privilege separation ([Provos, Friedl, Honeyman, USENIX Security 2003](https://www.usenix.org/conference/12th-usenix-security-symposium/preventing-privilege-escalation)), raw packet parsing runs in an unprivileged worker container separated from privileged setup and transport across an in-memory Unix domain socket (`AF_UNIX SOCK_SEQPACKET` with `SCM_RIGHTS`):

```mermaid
flowchart LR
    Pod["Pod / Actor Sandbox"] <== "TUN / TAP / vsock FD" ==> Stack["Unprivileged Userspace Stack (no caps, seccomp AF_UNIX)"]
    Stack <== "Binary dial + FD handoff (AF_UNIX SOCK_SEQPACKET)" ==> Driver["Node Plumbing & Transport (DRA/NRI, mTLS + Attestation)"]
    Driver <== "mTLS Tunnel" ==> Tier2["Tier 2 PEP / Gateway"]
```

In the hardened target design, the privileged node driver never parses untrusted HTTP headers from the userspace stack and never `setns` dials into untrusted Pod namespaces. Instead, the untrusted stack sends a minimal binary dial request (`(actor, proto, target, port)`) plus a raw byte stream FD over `AF_UNIX`; the node driver builds HTTP/2 `CONNECT`, `connect-udp`, and DoH frames from scratch, attaches Pod and Actor attestation, and dials Tier 2 over mTLS. Inbound streams also route back through the unprivileged stack so loopback-only internal processes stay unreachable from the privileged driver.

| Component | Privileges and Isolation | Network Visibility | Access to Secrets / Host State | Parses Raw Sandbox Packets? |
| --- | --- | --- | --- | --- |
| **Sandbox Pod / Actor** | Non-root, drop ALL capabilities, no proxy sidecar | Loopback plus virtual interface (TUN, TAP, vsock, or capability UDS) | None (optional inspection CA cert only if TLS MITM is enabled) | Generates them |
| **Userspace Network Stack** | Unprivileged container, zero capabilities, read-only rootfs, own cgroup and memory limit, `no_new_privs`, `AF_UNIX`-only seccomp filter | None (only passed sandbox interface FD and broker FD) | None (no Kubernetes SA token, no mTLS keys, no host netns or NRI paths) | Yes (isolated here) |
| **Node Plumbing & Transport** | Setup-time capabilities for DRA, NRI, and interface setup (no cluster `Secret` RBAC); separate from packet parser | Host network to Tier 2 PEP, API server, and inbound listener | Node-attested SPIFFE / X.509 Pod identity and Actor attestation keys | No (closes sandbox FD immediately after handoff; never parses untrusted HTTP) |
| **Tier 2 PEP / Gateway** | Dedicated off-host gateway | Egress network and ingress edge | Upstream API credentials, optional TLS MITM CA key | No (only authenticated mTLS HTTP `CONNECT` / L7 streams) |

Because sandbox interfaces are persistent, the node driver can re-attach live sandboxes after a userspace stack restart without restarting Pods or rebooting nodes. Re-attaching preserves the interface, not live TCP connections: active flows reset, and cached synthetic DNS mappings fail closed unless persisted in the node driver. Rolling upgrades can launch a new stack worker for incoming sandboxes while older workers drain live flows.

### A.5 Candidate Wire Profile, Virtual DNS, Anti-SSRF, and TLS MITM Trade-Offs

- **Candidate IETF wire profile:** Mutual TLS carrying HTTP/2 `CONNECT` ([RFC 9110](https://www.rfc-editor.org/info/rfc9110)), optional `connect-udp` ([RFC 9298](https://www.rfc-editor.org/info/rfc9298)) or HTTP/3 with native datagrams ([RFC 9297](https://www.rfc-editor.org/info/rfc9297)) to avoid TCP-over-TCP congestion collapse on UDP/QUIC workloads, DNS over HTTPS ([RFC 8484](https://www.rfc-editor.org/info/rfc8484)), and `Proxy-Status` ([RFC 9209](https://www.rfc-editor.org/info/rfc9209)).
- **Synthetic addressing and default-deny raw IPs:** Positive DNS answers allocate collision-free synthetic addresses per Actor from configurable pools—defaulting to [RFC 2544](https://www.rfc-editor.org/info/rfc2544) `198.18.0.0/15` for IPv4, and a cluster-configured non-routable IPv6 prefix only when IPv6 is enabled on the sandbox interface (avoiding RFC 6666/6724 quirks and Happy Eyeballs duplicate `CONNECT` storms). Connections to unmapped synthetic IPs fail closed locally. Literal IPs outside the synthetic pool and direct port-53/853 traffic fail closed by default at Tier 1; deployments that opt in to raw IP access pair it with mandatory Tier 2 post-resolution anti-SSRF denylists (blocking cloud metadata `169.254.169.254`, bare-metal management/BMC subnets, node IPs, link-local, and unauthorized RFC 1918 or ClusterIP ranges).
- **Three DNS modes:**
  - *Synthetic (`resolve-all`):* Strips `search` domains and `ndots` from `/etc/resolv.conf` and answers `A`/`AAAA` locally with zero round trips and no DNS-phase exfiltration channel. Works with any L4 HTTP `CONNECT` proxy.
  - *Unified PEP DoH ([RFC 8484](https://www.rfc-editor.org/info/rfc8484)):* Forwards DoH queries over the brokered channel to Tier 2 (or via L7 routing to a policy-enforcing DNS backend sharing the same policy store). Tier 2 returns real `NXDOMAIN` only for genuinely absent names (preserving Kubernetes `search` domains) and returns **`REFUSED` with RFC 8914 Extended DNS Error 15 (`Blocked`)** for policy denials so stub resolvers do not multiply queries across search suffixes and operators can tell blocks from missing names. `CNAME` chains flatten to original QNAME authorization, `HTTPS`/`SVCB` IP hints are stripped, and `TXT`/`SRV` are policy-gated. Resolving `*.svc.cluster.local` requires an in-cluster Tier 2 PEP with split-horizon internal/external policy; external (on-premises or cloud) SWGs handle external egress only.
  - *Separate DNS PEP:* Sends the same RFC 8484 DoH queries to an independent policy-enforcing DNS resolver when pairing a `CONNECT`-only traffic PEP with a separate DNS firewall.
- **Stream fairness, TCP error semantics, and TLS MITM caveats:** Separating DoH/control streams from bulk data pools avoids HTTP/2 head-of-line blocking during repo clones or model downloads. Deferring the guest TCP `SYN-ACK` until Tier 2 accepts `CONNECT` (within a short connect timeout) turns `Proxy-Status` denials into clean TCP `RST` errors. When TLS interception is enabled for legacy HTTPS clients, operators must configure per-language trust stores inside the sandbox, accept broken certificate pinning, guard the minting CA key inside Tier 2's TCB, and block or downgrade QUIC on UDP/443 so clients do not bypass TCP inspection.

### A.6 Pluggable Userspace Stacks and Tenancy

Decoupling the node driver from the userspace stack via a small `AF_UNIX` FD-handoff contract keeps tenancy models pluggable:

- **Per-tenant or per-sandbox stacks (recommended default for untrusted multi-tenancy):** Each sandbox or tenant gets its own unprivileged worker, cgroup memory limit, and broker FD so a parser bug, connection flood, or OOM stays confined to one tenant.
- **Shared per-node stack (density mode for single-tenant or soft-tenancy fleets):** One memory-safe unprivileged worker handles multiple sandboxes to cut base memory and keep FD handoff sub-millisecond (excluding DRA binding, NRI setup, and mTLS bootstrap), paired with per-sandbox connection, buffer, PPS, and Virtual DNS table quotas.
- **Bring Your Own Stack (BYOS):** Any unprivileged userspace TCP/IP stack—preferably written in a memory-safe language such as Go or Rust—can implement the same contract. Memory-unsafe stacks (such as C) belong strictly in per-sandbox isolated mode.

### A.7 Operability, Bare-Metal / Cloud Integration, and Mesh Coexistence

Removing Pod IPs, host `conntrack`, and direct routing moves Day-2 troubleshooting, metering, and compliance to the Tier 1 / Tier 2 boundary:

- **Off-etcd per-Actor flow logs and metering:** Pod + Actor attestation on every stream lets Tier 2 emit structured flow logs (resolved destinations, bytes, allow/deny decisions) and egress billing metrics outside etcd, preserving attribution across suspend, migration, and warm-pool rebinding.
- **Per-hop diagnostics and MTU:** Drivers export per-sandbox drop and error counters (TUN/TAP drops, DNS table pressure, `AF_UNIX` backpressure, mTLS/HTTP2 resets, `Proxy-Status` denials) plus an operator trace hook. Guest interface MTU accounts for tunnel overhead, with synthetic ICMP Packet Too Big generation for UDP flows.
- **IPv6-only and dual-stack clusters:** IPv4 guest traffic can ride over IPv6-only Tier 1-to-Tier 2 mTLS transports. Returning only configured address families in Synthetic DNS prevents Happy Eyeballs duplicate `CONNECT` storms.
- **Enterprise, bare-metal, and cloud network integration:** Tier 2 PEPs map tenant and Actor identities onto existing network controls—whether on-premises and bare-metal (VRF/VLAN/BGP routing, static or tenant-dedicated egress IPs, corporate firewalls, split-horizon internal DNS, air-gapped registries) or cloud (VPC firewall boundaries, PrivateLink / Private Service Connect)—and run topology-local (per-rack, per-zone, or per-node) to avoid east-west or cross-zone hairpinning.
- **Service mesh coexistence:** Existing tunnel-based service meshes (for example, Istio Ambient HBONE or Linkerd mTLS proxies) typically assume Pod/Service IPs and per-Pod certificates. Integrating IP-less Actors requires agreeing on hostname `:authority`, DoH, `connect-udp`, Actor identity propagation, IP-less inbound, and coexistence rules so isolated Actors can call meshed cluster Services without double encapsulation.

### A.8 Runtime Plumbing and Checkpoint/Restore Edge Cases

- **Standard Linux containers (`runc`):** With KEP-6313 (`spec.podNetwork: Isolated`), the runtime creates a loopback-only netns; the node driver verifies loopback-only isolation, creates a persistent L3 TUN device, and passes its FD to the userspace stack. On older clusters without KEP-6313, native CNI integration is safer than brittle external `eth0` blocking or additive `NetworkPolicy` (which fails open).
- **`gVisor` (`runsc`) interim CNI-era bridge:** Because `runsc` captures `eth0` and starts its Sentry stack before NRI `RunPodSandbox` runs, a TUN injected afterward is invisible to Sentry. Moving the host `veth` peer into an empty isolated netns and passing an `AF_PACKET` FD to L2 TAP mode works for lab testing on kind, but still needs CNI to create `eth0`, does not work under `spec.podNetwork: Isolated`, breaks kubelet probes, stacks two userspace TCP stacks, and is unsafe on production CNIs (OVN-Kubernetes, Cilium, Calico). Production CNI-free `gVisor` and Kata Containers support depends on pre-start CRI/OCI `linux.netDevices` FD delegation.
- **KVM microVMs:** L2 `virtio-net` sockets or TAP descriptors (such as QEMU or Kata Containers / Cloud Hypervisor) attach directly to a host userspace stack in L2 mode with zero in-guest networking agent. Zero-NIC microVMs such as Firecracker route over `AF_VSOCK` via a minimal in-guest forwarder.
- **NRI failure isolation:** NRI hooks should isolate errors strictly to opting-in Pods so system and regular CNI Pods are never blocked.
- **Suspend/freeze and Checkpoint/Restore ([KEP-5823](https://github.com/kubernetes/enhancements/blob/master/keps/sig-node/5823-pod-level-checkpoint-restore/README.md)):** Because cgroup freeze or pause does not trigger NRI `StopPodSandbox`/`RemoveContainer` today, tearing down active tunnels on suspend (and sending TCP `RST` on resume so workloads re-authorize cleanly without stale grants or TLS session-ticket reuse) needs explicit CRI/NRI suspend and resume hooks. On restore from cloned pre-claim snapshots, the runtime must re-seed guest and userspace CSPRNG entropy (preventing inner TLS nonce reuse) and either persist Virtual DNS state or use DNS TTL=0. Post-claim checkpoints may hold response-borne tokens or cookies in RAM and belong only to single-owner migration, never cross-tenant cloning.

### A.9 Reference Prototype (`aojea/agents.net`)

[`aojea/agents.net`](https://github.com/aojea/agents.net) implements the host userspace stack pattern as five small binaries:

- `kube-net-driver` — DRA + NRI node plumbing and mTLS transport driver
- `kube-netstack` — unprivileged Go (`gVisor` netstack) userspace packet worker
- `kube-pep` — minimal reference Tier 2 egress and DoH PEP
- `kube-inbound` — minimal reference Tier 2 IP-less inbound gateway
- `kube-tun2connect` — in-guest `AF_VSOCK` helper for zero-NIC Firecracker microVMs

Four end-to-end test suites exercise the matrix:

- **`runc` containers (`test/smoke.sh`):** Kind cluster running the two-container `kube-net-driver` + `kube-netstack` DaemonSet over L3 TUN, validating Synthetic and DoH DNS modes, `kube-pep`, and IP-less inbound via `kube-inbound`.
- **Unmodified HTTP/2 proxy (`test/envoy/run.sh`):** Tested with stock Envoy (as one widely available HTTP/2 proxy) handling mTLS HTTP/2 `CONNECT` with RBAC, `connect-udp`, and RFC 8484 DoH on one listener, plus inbound mTLS `CONNECT` tunnels (`internal_listener` + `tcp_proxy` `tunneling_config`).
- **`gVisor` sandboxes (`test/gvisor/run.sh`):** Kind cluster with `RuntimeClass: gvisor` (`systrap`, no `--host-uds`, no `HTTP_PROXY`), using an interim `veth`-isolation `AF_PACKET` bridge into `kube-netstack` L2 TAP mode to validate unmodified Python DNS (DoH, search domains, `NXDOMAIN`), HTTPS, UDP, raw-IP blocking, and IP-less inbound.
- **KVM microVMs (`test/microvm/run.sh`):** Runs on `/dev/kvm` covering both zero-agent QEMU L2 `virtio-net` (into `kube-netstack` L2 TAP mode) and zero-NIC Firecracker over `AF_VSOCK` (via `kube-tun2connect` to `kube-pep` and `vsock` inbound).

**Prototype-to-production gaps observed:**

1. **Local broker framing:** Today `kube-netstack` obtains per-flow `SOCK_STREAM` descriptors over `AF_UNIX SOCK_SEQPACKET` and sends local HTTP/1.1 `CONNECT`/`connect-udp`/DoH requests validated by `kube-net-driver`. Moving that local hop to a minimal binary dial message (Appendix A.4) removes HTTP parsing from the privileged driver completely.
2. **Inbound directory:** The prototype publishes low-churn inbound metadata via `ResourceClaim.status` (KEP-4817). Dense clusters need an off-etcd lookup/picker plane instead of 1:1 DRA status watches.
3. **CNI-free `gVisor` / Kata plumbing:** The `gVisor` suite relies on a CNI-era `veth` bridge, highlighting why pre-start CRI/OCI interface FD handoff (Appendix A.8) is needed for production CNI-free sandbox runtimes.
4. **Synthetic IPv6 pool and DoH refusal signaling:** In the prototype, `kube-netstack` defaults IPv6 synthetic addresses to `100::/64` (RFC 6666) alongside `198.18.0.0/15`, and `kube-pep` returns `NXDOMAIN` for `not-on-allowlist` DoH queries so Kubernetes `search` lists advance cleanly without leaking disallowed queries upstream (and `REFUSED` for other blocks). Production deployments should configure a cluster-appropriate non-routable IPv6 prefix only when IPv6 is enabled and emit RFC 8914 Extended DNS Error 15 (`Blocked`) on policy denials (Appendix A.5).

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
- **RFC 2544** — Dedicated non-overlapping benchmark address block (`198.18.0.0/15`). https://www.rfc-editor.org/info/rfc2544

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
