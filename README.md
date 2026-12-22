# Abakuc Katra

Katra is a project to build reusable identity components for people and
workloads. The first goal is to let applications recognise an authenticated
caller within a tenant, regardless of which identity provider the tenant uses.

**Status** — Planning. There is no installable library or supported login
service yet.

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

## Contributing

Start with an issue describing the expected behaviour and a case that must be
rejected. Use synthetic examples only. Keep credentials, deployment settings,
customer records and private integration details out of public contributions.

## Licence

[MIT](LICENSE) © 2026 Abakuc.
