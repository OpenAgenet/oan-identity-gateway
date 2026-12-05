<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN Identity Gateway

[English](README.md) | [简体中文](README.zh-CN.md)

`oan-identity-gateway` is the shared traffic-enforcement component for
OpenAgenet (OAN) identity. It protects enterprise, multi-tenant, private-network,
and remote-signer deployments by applying Identity Runtime decisions before
requests reach business backends.

Gateway is used when several services or tenants need one managed ingress and
egress boundary. It combines ordinary network forwarding with verified identity
context, but keeps the two concerns explicit: TLS or proxy reachability creates
a channel, while Runtime evidence establishes the OAN principal, credential,
presentation, request binding, and policy decision carried over that channel.

The component allows an existing HTTP, MCP, or A2A-oriented backend to adopt OAN
identity without becoming a credential store or cryptographic verifier. Tenant
routes identify the protected backend, local Runtime identity, VP policy,
timeouts, and credentials; downstream code receives only the verified principal
and opaque receipt required for business authorization and audit correlation.

It is intended for enterprise gateways, shared agent platforms, private network
front doors, cross-host deployments, and environments that use a KMS, HSM, or
remote signer. A single embedded application can call Identity Runtime directly;
Gateway is valuable when routing and identity enforcement must be operated as a
separate infrastructure boundary.

The Gateway does not maintain a second identity store. Long-term keys,
credential selection, VC/VP verification, policy, and receipts remain in
`oan-identity-runtime` or a configured KMS/HSM-backed signer.

## Current Capabilities

- protected HTTP forwarding with tenant and route isolation
- authenticated Runtime IPC over Unix sockets and Windows named pipes
- caller, proxy, target, request, payload, validity, and delegation bindings
- inbound identity-envelope verification and verified-principal propagation
- outbound request signing and response-proof verification
- per-route VP policy: `disabled`, `optional`, or `required`
- holder-side Presentation Request verification and VP creation
- verifier-side VP validation before backend dispatch
- Ed25519, SM2, and ML-DSA-44 VP boundary support
- bounded request, response, Runtime, and presentation sizes
- SSE forwarding with terminal response proofs
- reserved-header stripping, backend credentials, and direct-backend rejection
- offline configuration and serving-preflight checks

For inbound traffic, Gateway selects a route from trusted configuration,
verifies the signed identity envelope through Runtime, enforces the route's VP
mode, removes untrusted identity and forwarding headers, and creates a bounded
backend request containing verified context. The backend is never selected by a
peer-supplied DID, tenant, receipt, or presentation claim.

For outbound traffic, Gateway asks Runtime to verify the peer's Presentation
Request, choose the configured local identity and eligible credentials, create a
bound VP, sign the request, and verify the response proof. Redirects, retries,
and timeouts are constrained so infrastructure convenience does not duplicate a
business operation whose outcome is already uncertain.

The multi-tenant model keeps caller, tenant, identity, route, peer, operation,
session, payload digest, and receipt bindings together. One tenant cannot reuse
another tenant's challenge or verification result, and optional VP mode never
downgrades a supplied invalid presentation to anonymous traffic.

Streaming responses may be forwarded provisionally while the terminal proof is
preserved. A client that requires trusted output releases the result only after
Runtime verifies the terminal proof. Interrupted streams do not receive a
fabricated success response or an automatic replay of the business request.

Operational controls include bounded body and presentation sizes, Runtime and
backend deadlines, authenticated IPC, backend credentials, reserved-header
filtering, process/owner checks, redacted diagnostics, and offline preflight.
These controls make the same component usable in local, private, and production
topologies without embedding demo-specific ports, accounts, or orchestration.

## Deployment Model

```text
Client / Agent
      |
      v
OAN Identity Gateway ---- authenticated IPC ---- OAN Identity Runtime
      |
      v
Tenant route / private backend
```

Tenant and route selection comes from trusted configuration and verified
Runtime context. Caller-supplied forwarding or identity headers cannot select a
tenant, identity, VP policy, or verification receipt.

## VP Enforcement

Each trusted route can configure:

- `vpMode`: `disabled`, `optional`, or `required`
- `vpProfile`
- `vpIdentityRef`
- `vpMaxPresentationBytes`
- `vpRuntimeTimeoutMs`

In required mode, the Gateway verifies the signed identity envelope and then
asks Runtime to verify the VP, embedded credentials, current trust state, and
exact HTTP request binding. Backend dispatch occurs only after an allow result.
Optional mode accepts an absent VP but never downgrades a supplied invalid VP.

Outbound flows use Runtime to verify a Presentation Request and create the VP
with a configured Ed25519, SM2, or ML-DSA-44 identity. Complete credentials and
proof values are not copied into ordinary headers or logs.

## Configuration and Run

Start from [`examples/config.json`](examples/config.json):

```powershell
cargo run -- capabilities
cargo run -- check-config examples/config.json
cargo run -- check-serving-config examples/config.json
cargo run -- serve examples/config.json
```

`check-config` validates structure. `check-serving-config` also checks the
local serving prerequisites, including ingress, Runtime IPC, and backend
credentials, without opening a listener.

## Build and Test

The repository expects a sibling checkout of `oan-protocol-common`.

```powershell
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

See [`test-cases/README.md`](test-cases/README.md) for component integration
cases. The reference end-to-end compositions live in
`oan-identity-stack-testbed` and `oan-agent-e2e-demos`.

## License

This repository is licensed under `Apache-2.0`.
