# Ledger interface and reconciliation

`InstitutionalLedgerReader` is a read-only adapter boundary:

```python
def get_entry(self, intent_id: str) -> InstitutionalLedgerEntry | None: ...
```

Adapters return an `InstitutionalLedgerEntry` with a schema version, entry ID,
source identity, intent binding, settlement status, beneficiary, asset, amount
and observation timestamp. `reconcile_from_ledger()` fetches that entry and
passes it with an execution receipt and source-labeled observations to the
deterministic reconciliation engine. The repository includes only fixture
readers in tests; no live ledger connector is configured.

`continuity.adapters.HttpJsonInstitutionalLedgerReader` provides an authenticated
HTTPS JSON transport for an institution-owned ledger service. Its response must
echo the request tenant, principal, intent ID and canonical intent digest; the
reader validates the optional ledger entry's intent binding and bounds the
response body. The authenticated API can inject this reader as
`institutional_ledger_entry_provider`. In that mode, reconciliation uses the
receipt already recorded in that tenant's execution store and rejects caller
supplied execution or ledger facts. It also requires the configured operational
snapshot provider and evaluates only observations from that trusted snapshot,
ignoring locally submitted observation records. The adapter does not prove the
underlying ledger service's data lineage, consistency or truthfulness.

Each `Reconciliation` records a `ReconciliationRules` snapshot and evaluation
time. Rules control accepted ledger statuses, amount tolerance, maximum ledger
and infrastructure observation ages, allowed future clock skew, minimum
distinct observation sources per subject, and whether network finality is
required. Defaults accept only a `SETTLED` ledger entry, require exact amounts
and network finality, allow a five-minute ledger age, a one-minute observation
age, 30 seconds of future skew and one observation source.

`MATCHED` requires a confirmed execution receipt bound to the intent, required
network finality, a source-attributed institutional ledger entry with an
accepted settlement status, matching beneficiary/asset/amount, and fresh
observations meeting the configured distinct-source count. Missing, stale or
clock-skewed evidence cannot match. Pending ledger status remains `PENDING`.
An explicitly `PARTIAL` execution receipt or `PARTIAL`/`PARTIALLY_SETTLED`
ledger entry with an amount below the authorized amount can produce
`PARTIALLY_MATCHED` when its required evidence is fresh and the partial receipt
amount agrees with the ledger amount within configured tolerance. Status/amount
conflicts and diverging partial amounts remain `MISMATCHED`; partial outcomes
never set `institutional_settlement` true.

Evidence bundles include the full ledger entry in their signed claims. The
standalone verifier reruns reconciliation from the signed intent, receipt,
ledger entry, observations and rules snapshot, then compares the result. This
proves the bundle is internally consistent and unchanged; it does not
authenticate the ledger adapter or prove that the source reported truthfully.

The scalar `reconcile()` helper remains for compatibility, but it produces a
match only when the caller supplies a complete ledger status, source and
timestamp. New integrations should use `reconcile_from_ledger()` or
`reconcile_ledger()` directly. The reconciliation contract is schema version
2.0 because a source-attributed ledger record and explicit rule snapshot are
now required to support a matched institutional settlement claim.

The authenticated API also stores each complete reconciliation input snapshot
and result in a per-tenant SQLite history table and exposes scoped latest/history
routes with a sequence cursor and bounded page size. That table is durable for audit and replay, but remains mutable by a
database administrator and is not included in the lifecycle hash chain.
