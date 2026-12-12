# Threat model

This lightweight STRIDE-oriented model covers the local reference engine and its intended integration boundary. It is not a formal security review.

| Threat | Example | Current control | Remaining exposure |
| --- | --- | --- | --- |
| Spoofing | Agent or caller presents another actor's identity or mandate | Optional JWT access-token verification checks issuer, audience, JWKS signature, expiry, subject, configured tenant claim and route scope; mandates use Ed25519 signatures | Identity-provider enrollment, key lifecycle, MFA policy and account recovery remain external; static development tokens remain supported |
| Tampering | Intent changed after approval; lifecycle event edited | Immutable models, canonical digest, signature verification, sequence-bound lifecycle hash chain and offline verifier | Source statements can still be false; external head anchoring is required to detect tail truncation or a privileged full rewrite |
| Repudiation | Actor disputes a recovery approval or receipt | Maker, reviewer, reason, verifier result and evidence references are retained in the sequence-bound lifecycle hash chain | No trusted timestamp or institution-managed external audit anchor; hash chain needs an external head anchor |
| Information disclosure | Bundle exposes account or counterparty data | Synthetic examples; no secrets included | No privacy/disclosure controls for production data |
| Denial of service | Provider unavailable or stale | Preserve `ABSTAIN`/unknown state; recovery requests do not dispatch while awaiting review | No HA, rate limits, automated provider recovery or institutional evidence-verifier availability target |
| Elevation of privilege | Resource access mistaken for transfer permission; delegated authority expands scope | Separate resource/action checks; signed root-to-leaf mandate evaluation intersects scope and enforces ancestor revocation | Production delegation policy and identity governance remain external |
| Self approval or false ownership transfer | One operator controls both recovery or migration credentials, or asserts an unsupported state | Recovery maker and reviewer IDs must differ; requests bind to current state; fresh verifier result is checked and hash-chained; crypto migration approvals are revision-bound | Token IDs do not prove unique people or services; institution must bind identities and configure a trustworthy evidence verifier; break-glass routes intentionally permit one operator |
| Replay/duplicate | Retry creates a second transfer | Local idempotency key in SQLite fixture | Adapter-scoped idempotency and external replay controls are future work |
| Beneficiary substitution | Receipt names another beneficiary | Reconciliation against immutable intent | Real observation authenticity depends on adapters |
| Stale/forged observation | Old provider response appears current | Freshness field and explicit stale result | No clock authority or multi-source quorum |
| Conflicting sources | Two infrastructure providers disagree | Status can remain unresolved | Conflict resolution policy is future work |
| Crypto downgrade | Hybrid capability claim falls back to classical | Fixture policy reason code | No live protocol negotiation inspection |
| Crypto inventory poisoning | An operator records false algorithm, dependency or migration metadata | Versioned record history; signed discovery reports checked against configured Ed25519 source keys; source envelopes retained with accepted revisions | Signatures authenticate report bytes to configured keys, not deployment truth or uncompromised scanners; static bearer tokens do not establish a verified person or service; SQLite history is editable by a database administrator |
| Ledger divergence | Chain and institution record different outcome | Separate finality and settlement fields | No real ledger connector |
| Clock failure | Wrong local time changes mandate validity | Explicit UTC in fixtures | Clock synchronization and bounded skew policy are future work |
| Supply chain | Malicious package or workflow change | Small pinned-range dependency set; CI | No reproducible build attestation or full SBOM policy yet |

Production integrations require authenticated principals, independent key management, authorization revalidation at dispatch, secure time, secret management, replay protection at the adapter boundary, monitored dependencies, privacy controls and an institution-specific operational resilience plan.
