# Security Policy

## Supported Versions

Security fixes apply to the `main` branch and the latest tagged `v0.0.x` release.

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately through one of these channels:

1. **GitHub Private Vulnerability Reporting:** Use the **Report a vulnerability** button in the repository's **Security** tab (`https://github.com/aojea/agents.net/security/advisories/new`).
2. **Direct email:** Send a report to `aojea@google.com` with subject prefix `[agents.net security]`.

Include:

- A description of the issue and the affected component (`kube-net-driver`, `kube-netstack`, `kube-pep`, `kube-inbound`, or `kube-tun2connect`).
- The release tag or commit SHA, Kubernetes version, and container runtime version.
- Minimal manifests or steps to reproduce the behavior.

We aim to acknowledge reports within 3 business days and coordinate a fix and release before public disclosure.

## Security Model and Operational Requirements

`agents.net` enforces network confinement at the node DRA/NRI boundary. Operators should be aware of these boundaries and defense-in-depth controls:

- **One Pod per `ResourceClaim`:** Each sandbox Pod must use its own `ResourceClaim` (typically generated via `ResourceClaimTemplate`). Sharing a `ResourceClaim` across multiple Pods is rejected fail-closed in both DRA `PrepareResourceClaims` and NRI `RunPodSandbox`/`CreateContainer`.
- **Container capabilities:** `kube-net-driver` rejects `hostNetwork: true`, `privileged: true`, adding `CAP_NET_ADMIN`/`CAP_NET_RAW`/`ALL`, and any container (including init and ephemeral containers) that does not explicitly drop `CAP_NET_RAW` or `ALL`.
- **Confinement modes:** `PodNetworkIsolated` ([KEP-6313](https://github.com/kubernetes/enhancements/issues/6313)) removes the CNI interface completely and is the strongest isolation boundary. Under `NetworkPolicyDenyAll` with `nicBlockMode: DropAll`, `kube-net-driver` flushes non-loopback routes and installs `tc clsact` drop filters on both the Pod NIC and its host-side `veth` peer (or brings non-`veth` links administratively down).
- **Admission-time defense-in-depth:** Apply `pod-security.kubernetes.io/enforce: restricted` and the `ValidatingAdmissionPolicy` templates in [docs/admission-policies.yaml](docs/admission-policies.yaml) to scope `DeviceClass` access by namespace and reject misconfigured sandbox Pods before scheduling.
