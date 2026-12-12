import { useEffect, useMemo, useState } from "react";

type Scenario = {
  scenario: string;
  intent_id: string;
  decision: string;
  assurance_outcome: string;
  execution_status: string;
  network_finality: boolean;
  reconciliation_status: string;
  institutional_settlement: boolean;
  evidence_integrity: string;
  assurance_reason_codes: string[];
  evidence_bundle: Record<string, any>;
};
type Draft = {
  id: string;
  name: string;
  amount: string;
  asset: string;
  counterparty: string;
  createdAt: string;
};
type View = "Overview" | "Operations" | "Evidence" | "Policies";
const names = [
  "institutional-asset-transfer",
  "agentic-payment",
  "settlement-divergence",
  "beneficiary-substitution",
  "pqc-downgrade",
  "infrastructure-failure",
  "resource-action-authority",
];
const pretty = (v: string) =>
  v.replaceAll("-", " ").replace(/\b\w/g, (x) => x.toUpperCase());
const displayNames: Record<string, string> = {
  "institutional-asset-transfer": "Treasury settlement",
  "agentic-payment": "Agentic payment",
  "settlement-divergence": "Tokenized bond delivery",
  "beneficiary-substitution": "Liquidity transfer",
  "pqc-downgrade": "Cryptographic downgrade",
  "infrastructure-failure": "Infrastructure recovery",
  "resource-action-authority": "Resource access check",
};
const counterparties = [
  "Northstar Bank",
  "Meridian Custody",
  "Atlas Markets",
  "Cedar Trust",
  "Orion Infrastructure",
  "Harbor Ledger",
  "Aster Protocol",
];
const amounts = [
  "EUR 2.4m",
  "EUR 850k",
  "EUR 1.1m",
  "EUR 620k",
  "EUR 3.0m",
  "EUR 410k",
  "EUR 75k",
];
function loadDrafts(): Draft[] {
  try {
    const value = localStorage.getItem("continuity-local-drafts");
    return value ? (JSON.parse(value) as Draft[]) : [];
  } catch {
    return [];
  }
}
function Icon({ name }: { name: string }) {
  const common = {
    width: 19,
    height: 19,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.8,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": true as const,
  };
  return (
    <svg {...common}>
      {name === "Overview" ? (
        <>
          <path d="m3 10 9-7 9 7" />
          <path d="M5 9v11h14V9M9 20v-7h6v7" />
        </>
      ) : name === "Operations" ? (
        <>
          <path d="m12 3 9 5-9 5-9-5 9-5Z" />
          <path d="m3 12 9 5 9-5M3 16l9 5 9-5" />
        </>
      ) : name === "Evidence" ? (
        <>
          <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
          <path d="M14 2v6h6M8 13h8M8 17h8" />
        </>
      ) : (
        <>
          <path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z" />
          <path d="m9 12 2 2 4-4" />
        </>
      )}
    </svg>
  );
}
function Arrow({ up = false }: { up?: boolean }) {
  return (
    <svg
      width="15"
      height="15"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {up ? (
        <>
          <path d="M7 17 17 7M7 7h10v10" />
        </>
      ) : (
        <>
          <path d="M5 12h14M13 6l6 6-6 6" />
        </>
      )}
    </svg>
  );
}
function stateFor(s: Scenario) {
  if (s.assurance_outcome === "GO" && s.reconciliation_status === "MATCHED")
    return "Reconciled";
  if (s.assurance_outcome === "NO_GO") return "Blocked";
  if (s.assurance_outcome === "ABSTAIN") return "Exception";
  return "Evidence pending";
}
function App() {
  const [data, setData] = useState<Scenario[]>([]),
    [view, setView] = useState<View>("Overview"),
    [selected, setSelected] = useState("settlement-divergence"),
    [query, setQuery] = useState(""),
    [filter, setFilter] = useState("All states"),
    [modal, setModal] = useState(false),
    [notice, setNotice] = useState(""),
    [drafts, setDrafts] = useState<Draft[]>(loadDrafts);
  useEffect(() => {
    Promise.all(
      names.map((n) =>
        fetch(`/scenarios/${n}.json`).then((r) => {
          if (!r.ok) throw Error("scenario fetch failed");
          return r.json();
        }),
      ),
    )
      .then(setData)
      .catch(() =>
        setNotice("Scenario files could not be loaded. Refresh to retry."),
      );
  }, []);
  const selectedScenario = data.find((x) => x.scenario === selected);
  const stateCounts = useMemo(
    () => ({
      open: data.length,
      awaiting: data.filter((x) => stateFor(x) === "Evidence pending").length,
      exceptions: data.filter((x) => stateFor(x) === "Exception").length,
    }),
    [data],
  );
  const visible = data
    .filter((s) =>
      (
        displayNames[s.scenario] +
        " " +
        s.scenario +
        " " +
        counterparties[names.indexOf(s.scenario)]
      )
        .toLowerCase()
        .includes(query.toLowerCase()),
    )
    .filter((s) => filter === "All states" || stateFor(s) === filter);
  const download = (s: Scenario) => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(
      new Blob([JSON.stringify(s.evidence_bundle, null, 2)], {
        type: "application/json",
      }),
    );
    a.download = `${s.scenario}-evidence.json`;
    a.click();
    URL.revokeObjectURL(a.href);
    setNotice("Evidence bundle downloaded.");
  };
  const createDemo = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const draft: Draft = {
      id: crypto.randomUUID(),
      name: String(form.get("name")),
      amount: String(form.get("amount")),
      asset: String(form.get("asset")),
      counterparty: String(form.get("counterparty")),
      createdAt: new Date().toISOString(),
    };
    const next = [draft, ...drafts];
    setDrafts(next);
    try {
      localStorage.setItem("continuity-local-drafts", JSON.stringify(next));
    } catch {}
    setModal(false);
    setNotice(
      "Local draft created. No authorization was evaluated and no external system was contacted.",
    );
  };
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark">╱╱</span>
          <span>Continuity</span>
        </div>
        <nav aria-label="Primary navigation">
          {(["Overview", "Operations", "Evidence", "Policies"] as View[]).map(
            (v) => (
              <button
                key={v}
                className={`nav-item ${view === v ? "active" : ""}`}
                onClick={() => setView(v)}
              >
                <Icon name={v} />
                {v}
              </button>
            ),
          )}
        </nav>
        <div className="side-foot">
          <span className="live-dot" /> Synthetic reference
          <br />
          <small>7 signed scenario fixtures</small>
        </div>
      </aside>
      <main className="main">
        <header className="topbar">
          <div className="environment">
            <span className="environment-dot" />
            Synthetic workspace
          </div>
          <div className="top-actions">
            <button className="primary" onClick={() => setModal(true)}>
              <span className="plus">+</span>New operation
            </button>
          </div>
        </header>
        <div className="content">
          <div className="page-title">
            <div>
              <h1>{view === "Overview" ? "Operations assurance" : view}</h1>
              <p>
                {view === "Overview"
                  ? "Review execution against authorized intent."
                  : view === "Operations"
                    ? "Inspect each operation across its assurance lifecycle."
                    : view === "Evidence"
                      ? "Explore signed fixture evidence and download bundles."
                      : "Review the deterministic controls exercised by the reference scenarios."}
              </p>
            </div>
            {view === "Operations" && (
              <label className="search">
                <span>⌕</span>
                <input
                  aria-label="Search operations"
                  placeholder="Search operations"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </label>
            )}
          </div>
          {view === "Overview" && (
            <>
              <div className="summary">
                <div>
                  <span>Scenario records</span>
                  <strong>{String(stateCounts.open).padStart(2, "0")}</strong>
                </div>
                <div>
                  <span>Awaiting evidence</span>
                  <strong>
                    {String(stateCounts.awaiting).padStart(2, "0")}
                  </strong>
                </div>
                <div>
                  <span>Exceptions</span>
                  <strong>
                    {String(stateCounts.exceptions).padStart(2, "0")}
                  </strong>
                </div>
              </div>
              <div className="workspace-grid">
                <section className="operations-area">
                  <div className="section-head">
                    <h2>Recent operations</h2>
                    <button
                      className="text-action"
                      onClick={() => setView("Operations")}
                    >
                      View all <Arrow />
                    </button>
                  </div>
                  <OperationTable
                    data={visible.slice(0, 5)}
                    selected={selected}
                    onSelect={setSelected}
                  />
                  <div className="integrity-note">
                    <span className="info-icon">i</span>
                    <span>
                      All records shown use synthetic fixture data. A network
                      confirmation alone does not establish institutional
                      settlement.
                    </span>
                  </div>
                </section>
                <Detail scenario={selectedScenario} onDownload={download} />
              </div>
              <Lifecycle selected={selectedScenario} />
            </>
          )}
          {view === "Operations" && (
            <>
              <div className="toolbar">
                <span>{visible.length} scenario records</span>
                <select
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  aria-label="Filter by state"
                >
                  <option>All states</option>
                  <option>Reconciled</option>
                  <option>Evidence pending</option>
                  <option>Exception</option>
                  <option>Blocked</option>
                </select>
              </div>
              <OperationTable
                data={visible}
                selected={selected}
                onSelect={setSelected}
              />
              {drafts.length > 0 && (
                <div className="drafts">
                  <div className="section-head">
                    <h2>Local drafts</h2>
                    <span className="count-label">
                      Saved in this browser only
                    </span>
                  </div>
                  {drafts.map((d) => (
                    <div className="draft-row" key={d.id}>
                      <div>
                        <strong>{d.name}</strong>
                        <small>
                          {d.counterparty} ·{" "}
                          {new Date(d.createdAt).toLocaleString()}
                        </small>
                      </div>
                      <span>
                        {d.asset} {d.amount}
                      </span>
                      <span className="status">Draft · local only</span>
                    </div>
                  ))}
                </div>
              )}
              <div className="below-detail">
                <Detail scenario={selectedScenario} onDownload={download} />
              </div>
            </>
          )}
          {view === "Evidence" && (
            <div className="evidence-view">
              <div className="section-head">
                <div>
                  <h2>Evidence bundles</h2>
                  <p>
                    Signed outputs from the deterministic reference scenarios.
                  </p>
                </div>
                <span className="count-label">{data.length} fixtures</span>
              </div>
              <div className="evidence-list">
                {data.map((s) => (
                  <div className="evidence-row" key={s.scenario}>
                    <div className="file-icon">
                      <Icon name="Evidence" />
                    </div>
                    <div className="evidence-meta">
                      <strong>{pretty(s.scenario)}</strong>
                      <small>
                        {s.evidence_bundle.bundle_id} · SHA-256 content digest
                      </small>
                    </div>
                    <span
                      className={`status ${stateFor(s).toLowerCase().replace(" ", "-")}`}
                    >
                      {s.evidence_integrity === "VERIFIED_INTEGRITY"
                        ? "Digest verified"
                        : "Review required"}
                    </span>
                    <button
                      className="download"
                      onClick={() => download(s)}
                      aria-label={`Download ${s.scenario} evidence`}
                    >
                      Download <Arrow />
                    </button>
                  </div>
                ))}
              </div>
              <div className="disclaimer">
                <strong>What verification means</strong>
                <p>
                  The fixture verifier checks bundle integrity, signatures and
                  internal identifier consistency. It does not prove that an
                  external source is truthful or that the signing key is
                  institutionally trusted.
                </p>
              </div>
            </div>
          )}
          {view === "Policies" && (
            <div className="policy-view">
              <div className="policy-intro">
                <h2>Reference controls</h2>
                <p>
                  Deterministic checks implemented in the local Python engine. A
                  production deployment must replace caller asserted freshness
                  with source verified observations.
                </p>
              </div>
              {[
                [
                  "Authority and mandate",
                  "Subject, resource, action, asset, counterparty, validity window, revocation and delegation bounds.",
                ],
                [
                  "Exposure limits",
                  "Per transaction and aggregate exposure checks, including institutional limits.",
                ],
                [
                  "Evidence freshness",
                  "Critical stale or missing observations produce ABSTAIN rather than assumed success.",
                ],
                [
                  "Outcome reconciliation",
                  "Execution receipt is checked against observed state and institutional ledger claims.",
                ],
                [
                  "Cryptographic policy",
                  "A modeled downgrade can be rejected when hybrid capability is required.",
                ],
                [
                  "Idempotent reservation",
                  "Atomic local SQLite balance reservation; it does not coordinate across institutions.",
                ],
              ].map(([title, body], i) => (
                <div className="policy-row" key={title}>
                  <span className="policy-number">0{i + 1}</span>
                  <div>
                    <h3>{title}</h3>
                    <p>{body}</p>
                  </div>
                  <span className="policy-state">IMPLEMENTED IN REFERENCE</span>
                </div>
              ))}
            </div>
          )}
          <footer className="page-foot">
            <span>Continuity · Open financial operations control plane</span>
            <span>
              <a
                href="https://github.com/vishnugovind10/continuity-control-plane#current-implementation"
                target="_blank"
                rel="noreferrer"
              >
                Implementation boundaries
              </a>{" "}
              · Apache-2.0
            </span>
          </footer>
        </div>
      </main>
      {notice && (
        <div role="status" className="toast">
          <span>{notice}</span>
          <button onClick={() => setNotice("")} aria-label="Dismiss">
            ×
          </button>
        </div>
      )}
      {modal && (
        <div
          className="modal-backdrop"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) setModal(false);
          }}
        >
          <form className="modal" onSubmit={createDemo}>
            <button
              type="button"
              className="modal-close"
              aria-label="Close"
              onClick={() => setModal(false)}
            >
              ×
            </button>
            <h2>New operation draft</h2>
            <p>
              Create a local demonstration record. This does not submit or
              authorize a transaction.
            </p>
            <label>
              Operation name
              <input
                name="name"
                required
                placeholder="e.g. Treasury settlement"
              />
            </label>
            <div className="form-row">
              <label>
                Amount
                <input
                  name="amount"
                  required
                  type="number"
                  min="0.01"
                  step="0.01"
                  placeholder="1000"
                />
              </label>
              <label>
                Asset
                <input name="asset" required placeholder="EUR" />
              </label>
            </div>
            <label>
              Counterparty
              <input
                name="counterparty"
                required
                placeholder="Institution name"
              />
            </label>
            <div className="modal-notice">
              <span className="info-icon">i</span>
              <span>Local only · no external adapter connected</span>
            </div>
            <div className="modal-actions">
              <button
                type="button"
                className="secondary"
                onClick={() => setModal(false)}
              >
                Cancel
              </button>
              <button type="submit" className="primary">
                Save local draft <Arrow />
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
function OperationTable({
  data,
  selected,
  onSelect,
}: {
  data: Scenario[];
  selected: string;
  onSelect: (s: string) => void;
}) {
  return (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th>Operation</th>
            <th>Counterparty</th>
            <th>Amount</th>
            <th>State</th>
            <th>Updated</th>
            <th aria-label="Open" />
          </tr>
        </thead>
        <tbody>
          {data.map((s) => {
            const i = names.indexOf(s.scenario);
            return (
              <tr
                key={s.scenario}
                className={selected === s.scenario ? "selected" : ""}
                onClick={() => onSelect(s.scenario)}
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelect(s.scenario);
                  }
                }}
              >
                <td>
                  <span className="operation-icon">
                    <Icon name={i === 3 ? "Operations" : "Overview"} />
                  </span>
                  <strong>{displayNames[s.scenario]}</strong>
                </td>
                <td>{counterparties[i]}</td>
                <td>{amounts[i]}</td>
                <td>
                  <span
                    className={`status ${stateFor(s).toLowerCase().replace(" ", "-")}`}
                  >
                    <i />
                    {stateFor(s)}
                  </span>
                </td>
                <td>
                  {
                    [
                      "Today, 10:24",
                      "Today, 09:41",
                      "Today, 09:12",
                      "Today, 08:52",
                      "Yesterday, 16:20",
                      "Yesterday, 14:07",
                      "Yesterday, 11:43",
                    ][i]
                  }
                </td>
                <td className="row-arrow">
                  <Arrow />
                </td>
              </tr>
            );
          })}
          {!data.length && (
            <tr>
              <td colSpan={6} className="empty">
                No operations match this filter.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
function Detail({
  scenario: s,
  onDownload,
}: {
  scenario?: Scenario;
  onDownload: (s: Scenario) => void;
}) {
  if (!s)
    return (
      <aside className="detail">
        <p>Select an operation to inspect its assurance lifecycle.</p>
      </aside>
    );
  const steps = [
    ["Authorized intent", true, "Operational intent recorded and checked."],
    [
      "Execution receipt",
      !!s.evidence_bundle.execution,
      s.evidence_bundle.execution
        ? "Execution receipt included in fixture."
        : "No execution submitted.",
    ],
    [
      "External observation",
      !!s.evidence_bundle.observations?.[0]?.fresh,
      s.evidence_bundle.observations?.[0]?.fresh
        ? "Fixture observation is marked fresh."
        : "Independent observation is stale or unavailable.",
    ],
    [
      "Reconciliation",
      s.reconciliation_status === "MATCHED",
      s.reconciliation_status === "MATCHED"
        ? "Execution and institutional claims match."
        : s.reconciliation_status === "NOT_STARTED"
          ? "Not started"
          : "Institutional consequence did not match.",
    ],
  ];
  return (
    <aside className="detail">
      <div className="detail-heading">
        <span>Selected operation</span>
        <span
          className={`status ${stateFor(s).toLowerCase().replace(" ", "-")}`}
        >
          {stateFor(s)}
        </span>
      </div>
      <h2>{displayNames[s.scenario]}</h2>
      <div className="detail-facts">
        <span>{counterparties[names.indexOf(s.scenario)]}</span>
        <span>{amounts[names.indexOf(s.scenario)]}</span>
        <code>{s.intent_id}</code>
      </div>
      <div className="divider" />
      <h3>Lifecycle</h3>
      <div className="timeline">
        {steps.map(([title, done, description], i) => (
          <div
            className={`step ${done ? "done" : ""} ${!done && i === steps.findIndex((x) => !x[1]) ? "pending" : ""}`}
            key={String(title)}
          >
            <span className="step-mark">
              {done ? "✓" : i === steps.findIndex((x) => !x[1]) ? "!" : ""}
            </span>
            <div>
              <strong>{title}</strong>
              <p>{description}</p>
              <small>
                {done
                  ? "Recorded in fixture"
                  : i === steps.findIndex((x) => !x[1])
                    ? "Requires review"
                    : "Not started"}
              </small>
            </div>
          </div>
        ))}
      </div>
      <div className="detail-bottom">
        <div>
          <span>Assurance outcome</span>
          <strong className={s.assurance_outcome.toLowerCase()}>
            {s.assurance_outcome}
          </strong>
        </div>
        <button className="download" onClick={() => onDownload(s)}>
          Export evidence <Arrow />
        </button>
      </div>
    </aside>
  );
}
function Lifecycle({ selected: s }: { selected?: Scenario }) {
  return (
    <section className="lifecycle-band">
      <div>
        <span className="lifecycle-label">Assurance model</span>
        <h2>Intent is not outcome.</h2>
        <p>
          Continuity relates the authorized operation to observed execution and
          the institutional consequence.
        </p>
      </div>
      <div className="lifecycle-steps">
        <span>AUTHORIZED INTENT</span>
        <b>→</b>
        <span>OBSERVED EXECUTION</span>
        <b>→</b>
        <span
          className={s?.reconciliation_status === "MATCHED" ? "verified" : ""}
        >
          VERIFIED CONSEQUENCE
        </span>
      </div>
    </section>
  );
}
export { stateFor, pretty };
export default App;
