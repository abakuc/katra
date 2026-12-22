# Finite proof boundaries

Allium 3 models one decision per invocation. Each has one event from
pending to admitted. Three stored flags record its three input facts in
event order. An admitted decision must satisfy each invariant. Removing
any single input guard must cause proof rejection.

- Access checks current identity, resource scope and explicit application
  permission including any required confirmation.
- Bind checks upstream verification, issuer/subject equality and audience,
  tenant and kind equality.
- Recognise checks active state, binding plus generation, and time validity.
- Confirm checks current human identity, fresh verified session and action
  binding, and successful exclusive consumption.

The manifest pins sources and initial valuations. A separately controlled
runner compares the manifest and evaluates the finite models with the
pinned Bend kernel. The models assume these input facts. They do not prove
identity protocols, clocks, atomic storage, interaction between decisions,
Go code or a production deployment. See the [contract](../specs/identity.md)
and [comparison cases](../specs/cases.json). Verify packet integrity at
the repository root with `sha256sum -c proofs/SHA256SUMS`.
