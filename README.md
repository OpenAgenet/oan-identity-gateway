<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN Identity Gateway

An OAN identity gateway for enterprise, multi-tenant, private-network, and remote-signer deployments. It provides a verifiable delegated boundary between network forwarding and business identity.

`oan-identity-gateway` is a deployment-layer component and does not replace `oan-identity-runtime`. It calls the Runtime or a user-configured KMS/HSM/remote signer through controlled interfaces and does not duplicate identity stores, DID/VC verification, or message-signing logic.

## Scope

The deployment scope includes implemented protected HTTP routing and optional future extensions; the list below is not a claim that every transport is implemented:

- public/private forwarding for private-network agents, MCP servers, and services;
- tenant isolation, delegated identities, and audit records;
- WebSocket/HTTP transport, reconnects, request IDs, and message correlation;
- binding the original caller DID, proxy DID, target resource DID, request ID, payload digest, validity period, delegation digest, and proxy signature;
- separating channel authentication from business-message identity;
- user-controlled KMS/HSM and remote-signer integration.

Gateway channel authentication is not automatically resource-identity authentication. A plain DID header, `x-forwarded-for`, or proxy declaration is not sufficient proof of the caller.

## Deployment Boundary

The Gateway is normally deployed in an enterprise- or user-controlled cloud, private network, or edge environment. OAN Root, Registrar, and Discovery services continue to provide registration, discovery, and governance trust anchors without handling user long-term private keys.

If a hosted Gateway is offered in the future, its tenant boundary, signing subject, key location, user authorization, audit, and revocation behavior must be explicit, and verification, message relay, and remote signing must remain separate.

## Planned Layers

- `transport`: HTTP/WebSocket, reconnects, fragmentation, and request IDs
- `identity-envelope`: original caller, proxy, target resource, and payload-digest binding
- `tenant-policy`: tenant routing, authorization, and audit
- `runtime-connector`: controlled connection to `oan-identity-runtime`
- `signer-connector`: user-configured KMS/HSM/remote signer

## Reference

The network proxy layer may draw on ANP Proxy Gateway/Receiver, fragmentation, and reconnect practices. OAN identity, DID, VC, ResourcePackage, and Root/Registrar/Discovery evidence remain governed by OAN implementations.

## Development status

The protected HTTP `serve` path now selects Unix socket IPC on Ubuntu or an
absolute Windows named pipe (`pipe:\\\\.\\pipe\\<name>`) on Windows. The Runtime
owns the pipe listener, bearer authorization and verification policy; Gateway
does not accept a peer-supplied identity or signing key. Configure the Runtime
listener with owner-only pipe access, set `runtimeOwnerPid` to its actual process
ID, and keep the bearer in trusted process
configuration. The Windows pipe round-trip is covered by a native test; complete
cross-host A2A/MCP business composition has also been exercised by the end-to-end demos. Additional topologies retain their own integration checks.

For a Windows cross-language IPC check, build the sibling Runtime with
`npm --prefix ../oan-identity-runtime run build`, then run
`cargo test --test windows_pipe -- --include-ignored`. This starts a local
Node Runtime test listener and checks the real Gateway connector against it.

A buildable development framework is now present. This is not yet a production identity service or a complete mutual-authentication implementation. Detailed design, development planning, and framework reviews are maintained separately in `oan-design-docs`. Source code uses English by default.

## License

This repository is licensed under `Apache-2.0` to support OAN ecosystem adoption.


Community Skill identity verification does not require this component. It uses the local Runtime/SDK workflow to exchange public challenge messages. This component retains its protocol/network enforcement role; its presence alone does not implement mutual authentication. Dedicated Hermes/OpenClaw plugins are not prerequisites for their compatible Skill-based path.

## Integration test cases

See [test-cases/README.md](test-cases/README.md) for the lab-based scenario matrix, executable cases, run commands and explicit blocked end-to-end gates. Test identities are reused from `oan-identity-stack-testbed`; no identity keys are copied into this repository.

## Native protocol integration boundary

The protected HTTP reference has been exercised in a Windows-to-Ubuntu
A2A-to-MCP two-hop deployment with real Runtime IPC. This component forwards
native protocol bodies and asks Runtime to verify/sign; it does not own resource
keys, registration workflows or business handlers. Configure private backends
with a distinct credential and bind native task/session ownership to the
Runtime-verified peer DID. Public ingress deployment and additional protocols
retain their own acceptance requirements.

Signed SSE responses are forwarded incrementally with an OAN terminal proof.
Protocol clients can install Runtime `createVerifiedHttpFetch` to validate and
remove that proof without modifying their SDK. Interrupted streams never receive
a second HTTP response or an automatic business retry.

Backend requests use a 30-second budget by default. Configure
`backendTimeoutSecs` (1–300) for longer multi-agent workflows; callers must set
compatible outer deadlines. Only connection establishment failures are retried.
Timeouts and HTTP error responses are never retried because business execution
may already have started.

## Independent adoption and preflight

Use this component only when an external protected boundary is needed. L0
registration/discovery and independent Skill-based mutual verification do not
require it. Embedded Runtime adapters are an alternative; a full Runtime +
Sidecar + Gateway deployment is not mandatory.

`oan-identity-gateway check-serving-config <path>` checks the local serving prerequisites
(ingress, authenticated Runtime IPC, caller and backend credential), without
opening ports, starting business processes or cleaning existing deployments.
`check-config` remains the structural configuration check. Neither check proves
Runtime reachability, private-backend isolation or end-to-end authentication.
Validate those in the actual deployment before enabling a protected route.

## Per-route Verifiable Presentation enforcement

Each trusted tenant route has an independent `vpMode` (`disabled`, `optional`
or `required`), profile, size limit, Runtime timeout and local
`vpIdentityRef`. The default is `disabled` and preserves the old forwarding
path without presentation IPC or trust-state queries. Tenant selection still
comes from the authenticated Runtime result; caller headers cannot select a VP
policy or reuse another tenant's challenge, result or receipt.

When enabled, the Gateway accepts VP material only from `message.payload.vp`
inside the signed identity envelope. It negotiates Runtime capability and
requires the verification result to bind the holder, verifier, tenant, session,
operation, exact HTTP request digest and opaque receipt. Required routes fail
closed before backend dispatch on missing VP, old Runtime, timeout, malformed
output, invalid credentials or stale OAN governance. Optional routes allow an
absent VP as the explicit `not-present` state, but never downgrade a supplied
invalid VP. Complete VPs, VCs, challenges and proofs are not logged or forwarded
as headers.

The operator owns trust pins, tenants, routing, TLS termination, service
management and backend isolation. No scenario graph, demo run identifier, fixed
port, SSH account, worker UID or demo launcher is required. Keep business ACLs
and task orchestration in the application. Long-term keys remain in Runtime's
configured Key Provider. A loopback address alone is not backend isolation:
restrict backend access and require its independently managed credential.

The tested cross-host reference demonstrates a supported composition, rather
than requiring every deployment to reproduce that topology. Native protocol
versions and synchronous/stream/cancel/callback profiles require explicit
support and verification; HTTP forwarding alone does not promise every native
operation is protected. The bounded Runtime fetch client releases SSE data only
after terminal proof verification, even when the proxy forwards provisional
chunks incrementally.
