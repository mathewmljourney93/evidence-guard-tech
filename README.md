# EvidenceGuard

EvidenceGuard turns evidence into reviewable decisions with traceable inputs, independent
approval and guarded export. It combines a vendor-risk review API with a governed inventory
workbench in one Python/FastAPI and PostgreSQL repository. All business data is synthetic.

| Workflow | What the reviewer sees | Decision controls |
|---|---|---|
| Vendor risk | Structured findings with verbatim document quotations | Frozen retrieval, quote verification, revision-bound approval and finalisation |
| Governed inventory | Demand forecast, stock position, supplier impact and reorder recommendation | Deterministic quantities, protected evidence, source generations and fresh independent approval |
| Enterprise assurance | Control register, privacy lifecycle, access reviews, operations and AI releases | Policy-bound export, erasure/holds, revocation, encrypted recovery and signed audit packs |

![Inventory decision workbench](docs/inventory/screenshots/01-decision-queue.png)

**Start with the GUI:** [setup instructions](docs/inventory/runbook.md), including Windows
PowerShell and a Docker-free database option. For a quick code review, follow the
[employer walkthrough](docs/inventory/employer-review.md).

## Vendor-risk workflow

- Tenant-scoped API (FastAPI) with API-key authentication and roles (reviewer, approver, admin).
- Document upload, revisioning, text extraction, chunking and embeddings stored in PostgreSQL with pgvector.
- Hybrid retrieval (full text plus vector search, fused with reciprocal rank fusion) over a frozen snapshot of a review's documents.
- A durable job queue and worker that run indexing and review stages with leases, retries and fencing.
- A review pipeline whose model output is validated against a strict schema and checked so that every cited quote appears in the cited source. The output is stored once and hashed.
- A report workflow: hash-bound revisions, approve or reject, finalize, and export to Markdown or JSON. An append-only history and audit trail is enforced by database triggers.

## Architecture

```mermaid
flowchart TD
    vendor["Vendor-risk API"] --> db["PostgreSQL 17 and pgvector"]
    inventory["Inventory browser workbench"] --> api["Inventory API and current grants"]
    api --> db
    db --> worker["Durable workers and lease fences"]
    worker --> evidence["Verified evidence and immutable revisions"]
    evidence --> approval["Independent approval and guarded export"]
    fabric["Optional Fabric analytical handoff"] --> api
```

The [inventory architecture](docs/inventory/architecture.md) shows analytical and identity
boundaries, Entra sign-in and the optional Cosmos Gremlin and Azure OpenAI adapters.

Code lives in `apps/` (API, worker) and `packages/` (domain, persistence, retrieval, agents, observability). Decisions are recorded in [docs/decisions](docs/decisions), the original plan in [docs/plan.md](docs/plan.md), and the threat model in [docs/threat-model.md](docs/threat-model.md). The architecture is described in [docs/architecture.md](docs/architecture.md). Responsible-AI notes are in [docs/responsible-ai.md](docs/responsible-ai.md).

## Run the API and tests

Requirements: Python 3.12, [uv](https://docs.astral.sh/uv/), and PostgreSQL 17 with the pgvector extension.

```
uv sync --locked
uv run --locked pytest               # unit tests, no database needed
```

Configuration is read from environment variables only (no `.env` file is loaded; see `.env.example` for the names). Integration tests need a disposable database whose name ends in `_test`:

```
EG_TEST_DATABASE_URL=postgresql+psycopg://USER:PASSWORD@127.0.0.1:5432/evidenceguard_test \
EG_REQUIRE_INTEGRATION=1 uv run pytest -m integration
```

A Docker Compose file (`docker-compose.yml`) runs the API, worker and database. It is exercised by the CI container job.

Model-backed reviews are off unless `EG_REVIEW_PROVIDER` and `EG_REVIEW_MODEL` are set; the provider key (`EG_ANTHROPIC_API_KEY`) is read by the worker only. With them unset, the review endpoint answers 503.

## Design decisions

- Fail closed: reviews, spend and exports are refused unless explicitly configured.
- Evidence first: a finding without a verbatim, verifiable quote is rejected.
- Human in the loop: model output is advisory; export requires an approver to finalize a revision they did not write.
- Immutability: review outputs are write-once and hash-bound; history tables refuse UPDATE and DELETE.
- Least privilege: the API never holds the model key and never calls a model.

## Tests and CI

Tests cover unit, PostgreSQL integration, installed-wheel and container checks. GitHub Actions runs them on Ubuntu and Windows plus a secret scan.

## Evaluation

Evaluation: see [docs/evaluation.md](docs/evaluation.md).

## Limits

- The inventory workflow includes a browser GUI; vendor risk is API-first. Deployment is operator-managed.
- The in-flight review cap limits concurrency per tenant, not total spend.
- Append-only protection assumes the runtime database role does not own the tables.
- No rate limiting on the API.
- Retrieval ties are broken by chunk id, so rankings can differ between fresh databases.
- All data in this repository is synthetic.

## License

No license has been chosen yet; all rights reserved by the author.

## Governed inventory decisions

EvidenceGuard also provides an inventory review workbench: 12 synthetic products across three
sites, demand forecasts, supplier dependency paths, protected evidence, revision comparison,
independent approval and a complete decision audit trail.

A supplier delay registers a new source generation and locks affected exports. The durable
worker recalculates recommendations, checks numerical explanations and publishes immutable
review envelopes. A different authorised person approves the exact new revision before export.

Start with [workspace setup](docs/inventory/runbook.md), [architecture](docs/inventory/architecture.md),
[contracts and requirements](docs/inventory/requirements.md), and the [review walkthrough](docs/proofs/inventory/README.md).
The original vendor-risk API and worker commands remain available independently.

The free review workspace uses PostgreSQL, synthetic identities and a deterministic explanation
provider. Azure configuration adds Entra sign-in, Fabric analytical handoffs, Cosmos Gremlin
scope analysis and the Azure OpenAI explanation adapter. Cloud providers are explicit opt-ins;
the default review experience has no external API or subscription requirement.

## Enterprise assurance

The inventory workbench also connects control evidence, time-limited exceptions, privacy holds
and erasure, case-scoped access reviews, operating incidents and AI release approval to actual
API and database enforcement. Signed audit packs can be verified independently. Recovery uses
encrypted PostgreSQL backups and an external erasure journal. All fixtures are synthetic and
the default workspace needs no paid service.

```text
uv run --locked python infra/dev/run_inventory.py --enterprise --init
```

Use your existing PostgreSQL connection. Read the [enterprise walkthrough](docs/enterprise/README.md),
[setup and recovery runbook](docs/enterprise/runbook.md), [architecture](docs/enterprise/architecture.md)
and [control-to-proof matrix](docs/enterprise/controls.md). The work demonstrates ISO 27001-aligned
engineering controls; it does not claim certification.

![AI release assurance](docs/enterprise/screenshots/05-ai-assurance.png)
