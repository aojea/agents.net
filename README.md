# agents.net

`agents.net` is a standalone Kubernetes network driver and reference implementation for isolated AI agent sandboxes. It removes direct network access from Pods and sends all TCP, UDP, and DNS traffic through an unprivileged userspace network stack on the host to an external Policy Enforcement Point (PEP) over mTLS HTTP `CONNECT`, `connect-udp`, and DoH.

It does not depend on a CNI plugin, does not inject sidecar containers into workload Pods, and does not rely on `HTTP_PROXY` environment variables. Unmodified applications inside `runc` containers, `gVisor` sandboxes, and KVM microVMs use standard sockets and DNS.

See [docs/architecture.md](docs/architecture.md) for the design background, security model, and how this connects to SIG Network, [KEP-6313](https://github.com/kubernetes/enhancements/issues/6313), [GAIA](https://gateway-api.sigs.k8s.io/), and [agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox).

## Repository map (branch `site`)

This branch combines three pieces that cross-reference each other:

| Directory | Purpose | Local check |
| --- | --- | --- |
| `cmd/`, `pkg/`, `internal/`, `docs/` | Standalone Kubernetes two-tier isolation driver (`dra.agents.net`) and reference PEP/inbound gateway (`main` branch code) | `make test` |
| `site/` | Bilingual (EN + `es-ES`) Starlight reference site: **How AI Agents Use the Network** (six traffic flows, threat model, OS isolation, DNS/TLS/proxies, MaaS, LLM gateways, ACP/MCP/A2A/PAP/UCP, browser/computer-use, identity, 5 Linux labs, 6 live platform audits, case studies, reference topologies, and checklists) | `cd site && npm ci && npm run build && python3 ../site/scripts/verify_site.py` |
| `probes/` | Reproducible Linux verification scripts, eBPF probes, Go modules (`elfscan`, `artex-lab`, `a2a-biscuit`), and real gateway configs (see [`probes/README.md`](probes/README.md)) | `go test -race ./...` inside each module |

Published documentation site:

- English: https://aojea.github.io/agents.net/
- Español (Castellano): https://aojea.github.io/agents.net/es/
- Machine-readable index for coding agents: https://aojea.github.io/agents.net/llms.txt

## How it works

```text
  Sandbox Pod (non-root, drop ALL caps, no sidecar, no secrets)
    - runc:    lo + tun0 + ro /etc/resolv.conf
    - gVisor:  eth0 (host veth moved to an empty isolated netns)
    - microVM: virtio-net TAP (or AF_VSOCK with kube-tun2connect)
                       |
            tunFD / packetFD / tapFD
                       v
  kube-netstack (unprivileged container, uid 65534, 0 caps, AF_UNIX-only seccomp)
    Terminates guest TCP/IP and Virtual DNS (198.18.0.0/15, 100::/64)
                       |
          emptyDir AF_UNIX socket + SCM_RIGHTS
                       v
  kube-net-driver (DRA + NRI node DaemonSet, no CNI)
    Plumbs sandbox interfaces, closes packet FDs after handoff, attaches
    node-attested workload identity, dials PEP over mTLS, serves opt-in
    mTLS inbound CONNECT <podUID>:<port>
                       |
    mTLS HTTP/2 CONNECT / RFC 9298 connect-udp / RFC 8484 DoH
                       v
  Policy Enforcement Point and Inbound Gateway
    Envoy, GAIA, kube-pep, kube-inbound, or any HTTP CONNECT proxy
```

## Binaries

| Binary | Role |
| --- | --- |
| `kube-net-driver` | Per-node DRA (`dra.agents.net`) and NRI DaemonSet container. Prepares claims, plumbs `tun0` or isolated L2 `veth` peers, handles mTLS egress forwarding, and runs the optional mTLS ingress bridge. |
| `kube-netstack` | Unprivileged companion container in the DaemonSet (`distroless:nonroot`, UID `65534`, zero capabilities, `AF_UNIX`-only seccomp, no K8s token or mTLS keys). Runs the userspace TCP/IP stack and Virtual DNS over file descriptors passed by `kube-net-driver`. |
| `kube-pep` | Reference egress PEP supporting mTLS HTTP/2 `CONNECT`, RFC 9298 `connect-udp`, RFC 8484 DoH, anti-SSRF IP checks, and JSONL audit logs. |
| `kube-inbound` | Reference stateless inbound gateway that watches `ResourceClaim.status` and forwards external HTTP requests to IP-less sandboxes over mTLS `CONNECT`. |
| `kube-tun2connect` | Standalone TUN-to-CONNECT launcher for zero-NIC microVMs (`AF_VSOCK`). |

## Quick start

Requires Kubernetes 1.36+ (`DRAConsumableCapacity` enabled by default) and `containerd` or `CRI-O` with NRI enabled.

The default `confinementMode: PodNetworkIsolated` also needs [KEP-6313](https://github.com/kubernetes/enhancements/issues/6313) Pods (`spec.podNetwork: Isolated`): Kubernetes 1.38+ with the `NetworkIsolatedPods` feature gate, and a runtime that supports it (containerd `main`, [#14265](https://github.com/containerd/containerd/pull/14265), not yet released; CRI-O: not yet, [#10419](https://github.com/cri-o/cri-o/pull/10419)). Otherwise use `NetworkPolicyDenyAll` (see [Configuration notes](#configuration-notes)).

Install the DaemonSet and default `DeviceClass` from the latest digest-pinned release (or from `main` for development):

```bash
kubectl apply -f https://github.com/aojea/agents.net/releases/latest/download/install.yaml
```

`install.yaml` does not include a PEP. Create a CA and a client certificate for `kube-net-driver`, and mount them into the driver:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 365 -subj /CN=agents-net-ca
openssl req -newkey rsa:2048 -nodes -keyout tls.key -out tls.csr -subj /CN=kube-net-driver
openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out tls.crt -days 365 \
  -extfile <(printf 'extendedKeyUsage=clientAuth\nsubjectAltName=DNS:kube-net-driver')
kubectl -n kube-system create secret generic agents-net-pep --from-file=tls.crt --from-file=tls.key --from-file=ca.crt
kubectl -n kube-system patch ds kube-net-driver -p '
spec: {template: {spec: {
  containers: [{name: kube-net-driver, volumeMounts: [{name: pep, mountPath: /etc/dra-agents-net/pep}]}],
  volumes: [{name: pep, secret: {secretName: agents-net-pep}}]}}}'
```

Deploy the reference PEP (`kube-pep`) with a server certificate from the same CA and a policy that allows only `example.com:443`:

```bash
openssl req -newkey rsa:2048 -nodes -keyout pep.key -out pep.csr -subj /CN=kube-pep
openssl x509 -req -in pep.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out pep.crt -days 365 \
  -extfile <(printf 'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:kube-pep.system.svc')
cat > policy.json <<'EOF'
{"agents_net_policy": 1, "version": "v1", "sandbox": "my-agent", "default": "deny",
 "features": {"h2": true},
 "rules": [{"id": "example", "name": "example.com", "ports": [443], "transports": ["tcp"]}]}
EOF
kubectl create namespace system
kubectl -n system create secret generic kube-pep --from-file=pep.crt --from-file=pep.key --from-file=ca.crt --from-file=policy.json
kubectl -n system create service clusterip kube-pep --tcp=8443
kubectl -n system apply -f - <<'EOF'
apiVersion: apps/v1
kind: Deployment
metadata: {name: kube-pep}
spec:
  selector: {matchLabels: {app: kube-pep}}
  template:
    metadata: {labels: {app: kube-pep}}
    spec:
      containers:
        - name: kube-pep
          image: ghcr.io/aojea/agents.net/kube-pep:v0.0.2
          args: [-listen=tcp://0.0.0.0:8443, -h2, -policy=/pep/policy.json, -tls-cert=/pep/pep.crt,
                 -tls-key=/pep/pep.key, -tls-client-ca=/pep/ca.crt, -tls-allowed-client-san=kube-net-driver]
          volumeMounts: [{name: pep, mountPath: /pep}]
      volumes: [{name: pep, secret: {secretName: kube-pep}}]
EOF
```

Cluster admins configure confinement, DNS mode, and the PEP endpoint in a `DeviceClass`:

```yaml
apiVersion: resource.k8s.io/v1
kind: DeviceClass
metadata:
  name: dra.agents.net-team-a
spec:
  selectors:
    - cel:
        expression: device.driver == "dra.agents.net"
  config:
    - opaque:
        driver: dra.agents.net
        parameters:
          apiVersion: dra.agents.net/v1alpha1
          kind: DriverConfig
          confinementMode: PodNetworkIsolated
          dns:
            mode: Synthetic
          policyEnforcementPoint:
            url: https://kube-pep.system.svc:8443
            tls:
              caCertificateRefs:
                - type: HostPath  # path inside the kube-net-driver container
                  hostPath: /etc/dra-agents-net/pep/ca.crt
            auth:
              type: MTLS
              mtls:
                certDir: /etc/dra-agents-net/pep
          custom:
            tenant: team-a
```

Workloads request a claim from that class and run with no extra containers or capabilities:

```yaml
apiVersion: resource.k8s.io/v1
kind: ResourceClaimTemplate
metadata:
  name: agent-net
spec:
  spec:
    devices:
      requests:
        - name: agents-net
          exactly:
            deviceClassName: dra.agents.net-team-a
            allocationMode: ExactCount
            count: 1
---
apiVersion: v1
kind: Pod
metadata:
  name: my-agent
spec:
  podNetwork: Isolated  # for PodNetworkIsolated
  automountServiceAccountToken: false
  resourceClaims:
    - name: agents-net
      resourceClaimTemplateName: agent-net
  containers:
    - name: agent
      image: alpine:3.25
      command: ["sleep", "infinity"]
      resources:
        claims:
          - name: agents-net
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
```

Verify (`kubectl -n system logs deploy/kube-pep` shows the `example.com` and `example.net` decisions; literal IPs are refused on the node and never reach the PEP):

```bash
kubectl exec my-agent -- ip addr                           # only lo and tun0
kubectl exec my-agent -- wget -qO- https://example.com     # allowed: prints the page
kubectl exec my-agent -- wget -qO- https://example.net     # denied: connection refused
kubectl exec my-agent -- wget -qO- https://1.1.1.1         # literal IP: connection refused
```

## Configuration notes

- `confinementMode` defaults to `PodNetworkIsolated` for [KEP-6313](https://github.com/kubernetes/enhancements/issues/6313) loopback-only Pods (no CNI, no Pod IP). On existing CNI clusters, set `NetworkPolicyDenyAll`: `nicBlockMode: DropAll` (default) blocks `eth0` with `tc clsact` on both the Pod interface and its host-side `veth` peer (and brings non-`veth` links down), while `nicBlockMode: Disabled` leaves `eth0` to CNI `NetworkPolicy` and keeps return routing in table `100` for kubelet probes. For `gVisor` (`RuntimeClass` handler `runsc`), the driver moves the host `veth` peer into an isolated empty network namespace and hands an `AF_PACKET` descriptor to `kube-netstack`.
- **Single-Pod claims and capabilities:** Each sandbox Pod must use its own `ResourceClaim` (use `ResourceClaimTemplate`, not a shared `resourceClaimName`) and every container must explicitly drop `CAP_NET_RAW` or `ALL` (`securityContext.capabilities.drop: ["ALL"]`). `kube-net-driver` enforces both fail-closed on the node; for admission-time enforcement and `DeviceClass` namespace scoping, see [docs/admission-policies.yaml](docs/admission-policies.yaml) and [SECURITY.md](SECURITY.md).
- `dns.mode` defaults to `Synthetic`, which resolves names locally into `198.18.0.0/15` and `100::/64` and works with any HTTP `CONNECT` proxy. Setting `DoH` forwards RFC 8484 `POST /dns-query` over the PEP's mTLS HTTP/2 session (or an optional separate `dns.enforcementPoint`), preserving Kubernetes search domains and `ndots:5` while rewriting positive answers into the synthetic pool and returning `NXDOMAIN` (with a zero-TTL SOA and RFC 8914 Extended DNS Error 15 `Blocked` on policy denials).
- Inbound traffic without Pod IPs is opt-in. Set `--ingress-addr` with `--ingress-tls-cert`, `--ingress-tls-key`, `--ingress-client-ca`, and `--ingress-allowed-client-san` on `kube-net-driver` and declare `ingressPorts` on the claim. Health checks (`/healthz`, `/healthz/dra`, `/healthz/nri`) and Prometheus metrics (`/metrics`) listen on `--metrics-addr` (default `127.0.0.1:9102`).

## Build and test

```bash
make build                                # Build all five kube-* binaries
make test                                 # Unit and Linux netns integration tests (-race)
make vet                                  # go vet and formatting checks
USE_CLOUD_PROVIDER_KIND=true ./test/smoke.sh  # kind v1.36 runc E2E (Synthetic + DoH + inbound)
make test-envoy                           # Envoy v1.36 PEP + inbound E2E
make test-gvisor                          # kind v1.36 gVisor (runsc) E2E
make test-microvm                         # KVM microVM E2E (QEMU TAP + Firecracker vsock)
```

Earlier standalone prototypes outside Kubernetes remain in git history at commit [`11d845b`](https://github.com/aojea/agents.net/tree/11d845b).

## License

See [LICENSE](LICENSE) and [COPYRIGHT.md](COPYRIGHT.md).
