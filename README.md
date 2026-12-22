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

## Where application policy begins

Katra will provide verified identity information. Each application will decide
what that identity can do. For example, a ledger can require a second reviewer
before releasing a transfer, even after both people have authenticated.

## Contributing

Start with an issue describing the expected behaviour and a case that must be
rejected. Use synthetic examples only. Keep credentials, deployment settings,
customer records and private integration details out of public contributions.

## Licence

[MIT](LICENSE) © 2026 Abakuc.
