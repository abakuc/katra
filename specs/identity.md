# Identity admission, revision 1

The host supplies trusted bindings, clock, current state and facts from a
verified identity adapter. Never populate these from unverified claims,
user-selected network endpoints or caller-supplied roles. Katra does not
parse tokens, verify a passkey signature or grant financial permissions.

## Binding

Compare a single configured issuer and subject exactly with a verified
assertion. Match the expected audience, tenant and caller kind. All identifiers
are nonempty, case-sensitive and have no surrounding whitespace or control
characters. No case folding, URL rewriting, email linking or subject-only
fallback. Only human and workload kinds are defined. An operator must
configure a distinct binding for each accepted tenant and audience.

## Current identity

Require a positive identity generation, the same current binding and
generation, an active record and a nonzero trusted clock. A verified
assertion is valid from its issuance instant inclusive to expiry exclusive.
A missing value, future issuance, revoked record or stale generation fails.
Each protected action must repeat the check using current authoritative
state. A successful result is a snapshot, never an enduring permission.

## Fresh human confirmation

A trusted passkey adapter must have verified user presence and verification
for the same human, session, generation and exact action. The host derives
an opaque action reference covering all reviewed terms and policy revision.
Require an opaque, unique proof ID, exact action and session bindings,
a confirmation within the assertion interval, no future confirmation and
age strictly below the caller's positive freshness limit.

Consume the proof ID exactly once using a host-supplied atomic operation.
Only an explicit successful consumption admits confirmation. A missing
store, duplicate or error fails. Do not consume on failed identity checks.
A lost reply can require a fresh confirmation. Hosts must enforce current
state and financial preconditions again at commit. Never treat a workload
as a human reviewer.

## Comparison

Each row in cases.json represents one truth assignment in field order.
The last value is expected admission. Exercise every row and additional
concrete identity, boundary-time and concurrent consumption controls.
An application comparison must reject an otherwise valid caller without
the host's own grant. Use synthetic data only.
