# Katra contributor notes

## This repository

Read README.md for the current scope. Keep identity components usable without
private repositories or hosted services. Use synthetic identities and fixtures.
Keep business permissions and application-specific approval rules with the host.

## Commands

Install the pinned Rust toolchain, Go 1.27.4 and Node 22. Run
`npm ci --ignore-scripts` and `make verify`. Keep decisions in the Rust
module and use the same synthetic cases from each host. Never log identity
material or commit build products. Keep changes to the finite packet
separate from implementation work.
