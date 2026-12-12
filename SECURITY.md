# Security policy

Do not use this reference implementation to authorize or execute real asset movement. The fixture private key is deterministic and public; never reuse it. The local SQLite database does not provide distributed financial consistency. The code has not received an independent security audit.

Report suspected vulnerabilities privately through GitHub's **Report a vulnerability** feature for this repository. Please include affected version, reproducible steps and impact. Do not include real credentials, private keys, customer records or production transaction data in an issue.

No production SLA or security certification is offered. Security fixes and disclosure coordination will be handled on a best-effort basis.

The Docker Compose configuration is for local integration only. It binds the
API to loopback and uses static development tokens by default. Do not expose it
to a public network or use its fixture adapter for real asset movement. See
[`docs/implementation/CONTAINER.md`](docs/implementation/CONTAINER.md) for the
remaining production controls.
