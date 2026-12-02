# Changelog

## V2 (2026-12-02)

### The assay book on Stellar

- New Soroban contract `contracts/assay-book` (**AssayBook**). The operator writes an entry's canonical JSON bytes;
  the contract computes their SHA-256, refuses a duplicate, numbers entries in stamp order and keeps the ledger
  sequence and close time of each stamp. Entries are never changed or removed. 9 contract tests.
- The demo writes every entry to the contract, then sends the memo stamp as before, so V1 checks keep working.
  A contract failure never loses an audit.
- The book page and the entry route read entries back from the contract when this deployment does not hold them,
  so the book survives a restart or a move to another host.
- `scripts/read_book.py` reads the whole book from the ledger, re-hashes each entry and, with `--site`, checks that
  the site shows the same book. The daily Ledger proof workflow runs it.
- The book page's verify button also reads each entry's bytes from the contract through Soroban RPC.
- `stellar.toml` lists the book contract (`ASSAY_BOOK_CONTRACT`).

### Registry governance

- Validator delay: an approved validator becomes active only after the delay chosen at deployment (at most 30 days;
  one hour on the demo), announced by a `val_sched` event. Removal is immediate. Re-approval does not reset or
  shorten a schedule. New views: `validator_delay`, `validator_from`.
- Two-step admin transfer: `propose_admin` by the admin, `accept_admin` signed by the new admin; `admin` and
  `pending_admin` views and events. The book's operator changes the same way.
- 6 new registry tests; all 72 contract tests pass.

### Key custody

- The live service derives its operator key from a value its host generates (`DEMO_OPERATOR_SEED`); nobody who
  develops or deploys Touchmark holds it.
- `scripts/hand_over_demo.py` handed every demo role to that key on chain; the service accepted with its own
  signature (`services/operator_handover.py`). The deploying key's calls are refused since; the transactions and
  refusals are recorded in `deployments/demo-testnet-v2.json`.
- `GET /api/v1/demo/operator` reads the current roles from the ledger.

### Durability on any host

- `OBJECT_STORE_URL` keeps reports, book records, audit jobs and the model-review allowance in a SQL table
  (Postgres on Render) with the same create-only interface as the Vercel Blob store. Tested by restarting the
  live service: a paid report still opened afterwards.
- Report payments are read back from the ledger: a host that started after a payment, or lost it, records it
  with its existing receipt and never sends a second receipt, so the site's totals always match the ledger.
- A paid entry whose report bytes the host does not hold says so (HTTP 410) instead of asking for a second payment.
- Known: one paid test entry (`a94a9ceb…`) lost its report in the first Render deployment, before the durable
  store existed. The ledger proof reports it as a failure; it is not hidden.

### Deployment

- New testnet deployment `deployments/demo-testnet-v2.json`: registry `CB4COL…`, credential `CDZWKA…`, AssayBook
  `CAESNV…`. `verify_contracts.py` checks all three against this source and keeps the first deployment as a record
  (built from `f931e1c`).
- The site runs as a container on Render (`render.yaml`) as well as on Vercel. Each entry's auditor commit is read
  from either host.

### Not changed

- The audit engine, rules, scoring and decision rule are unchanged in V2; the benchmark numbers in the README still
  describe the auditor at `5afdb99`.
