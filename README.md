# Abakuc Katra

Katra is a project to build reusable identity components for people and
workloads. The first goal is to let applications recognise an authenticated
caller within a tenant, regardless of which identity provider the tenant uses.

**Status** — Experimental source library. The Go and TypeScript adapters use
one Rust decision module. The examples use synthetic facts. There is no
hosted login service, token verifier or production qualification.

[Identity contract](specs/identity.md) · [Finite model scope](proofs/README.md)

## Scope

- Verify federated sign-in and associate an identity with its issuer and subject.
- Support passkeys and requests for fresh authentication.
- Distinguish human sessions from workload identities.
- Test tenant isolation, expiry and revocation with synthetic examples.

## Application authorisation

Katra checks identity and resource scope. The host decides who can do
what. A workspace can require membership to invite someone, a service
desk can restrict a job to its owner, and a ledger can require a second
reviewer for a transfer. Each application has its own audience, policies
and sessions, even when the same identity provider serves all three.

## Build and verify

Use Rust 1.85.1 with the wasm32-unknown-unknown target, Go 1.27.4, Node
22 and Make. With rustup installed, the toolchain file selects Rust.

```sh
npm ci --ignore-scripts
make verify
```

This builds the Wasm module, checks the specification hashes, exercises
the native rules and compares Go and TypeScript against 32 synthetic
cases. The Go race test uses a test-only atomic store. The TypeScript
comparison runs under Node. Neither verifies an actual identity provider.

## Integration contract

Pin a reviewed commit. Build the Wasm with `make build` from that same
checkout. Supply the trusted output from
`target/wasm32-unknown-unknown/release/katra.wasm` to the host. Never
accept a module or identity snapshot from a client.

- **Go** — Construct `katra.New(ctx, wasm)`, close the engine on shutdown
  and call `engine.Authorize(ctx, facts, policy, consume)`. Only nil means
  success. Each evaluation owns a fresh Wasm instance.
- **Workers** — Import the compiled module and [TypeScript adapter](edge/katra.ts).
  Await `authorize(module, facts, policy, consume)`. Only true means success.
  Use the [synthetic comparison](edge/compare.mjs) as a wiring example.

The [example snapshot](testdata/example.json) shows the field names.
Use authenticated server data, never raw request JSON. Read the expected
binding and active generation from trusted state. The assertion must
already have passed issuer, token type, audience and protocol verification.
Times are integer milliseconds since the Unix epoch and max_age is a
duration in milliseconds. IDs are opaque references, never bearer secrets.
The encoded record is limited to 16 KiB.

Policy is a side-effect-free lookup over a proposed principal and request.
It runs before the final identity decision. Return allow, stepup or deny.
A grant cannot repair a mismatched identity. For stepup the host supplies
an independently verified human confirmation for the same session,
operation, policy revision and resource. Consume its globally unique proof
ID atomically in a shared durable store. Only the first consumer may win.

A decision is a snapshot. Validate current membership and revision again
at commit. Keep approval quorum, ownership and product-specific roles in
the application. This library does not authenticate browser requests,
manage sessions, operate a directory or replace a WebAuthn verifier.

## Contributing

Start with an issue describing the expected behaviour and a case that must be
rejected. Use synthetic examples only. Keep credentials, deployment settings,
customer records and private integration details out of public contributions.

## Licence

[MIT](LICENSE) © 2026 Abakuc.

### Go execution

Create one engine at service startup or on first use and reuse it. The host
uses wazero's default engine, which compiles on supported platforms.
Each decision still instantiates a fresh anonymous module with isolated
memory. No session, permission result or consumed confirmation is cached.
Close the engine when the service no longer accepts requests.
