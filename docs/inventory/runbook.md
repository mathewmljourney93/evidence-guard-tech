# Inventory workspace

The employer review path is the local workbench: all data is synthetic, explanations are
deterministic, and no external subscription, model call or purchasing integration is required.

## Start locally

Use Python 3.12, uv, and PostgreSQL 17 with pgvector 0.8.7. The existing Compose file provides
that database on localhost:5433 with disposable development credentials.

```bash
uv sync --locked
# Start only the existing development database if using Docker:
docker compose up -d postgres
# Disposable development database only:
export EG_DATABASE_URL='postgresql+psycopg://evidenceguard:evidenceguard-local-dev@127.0.0.1:5433/evidenceguard_dev'
uv run --locked python infra/dev/run_inventory.py --init
```

Open `http://localhost:8000/inventory`. The launcher explicitly applies migrations/seeds on
`--init`, then starts the API and durable inventory worker together. Without `--init`, it uses
the existing database. The original `eg-api`, `eg-worker` and vendor-risk contracts are unchanged.

## Windows PowerShell

Open the folder containing `pyproject.toml` in VS Code and select a PowerShell terminal.
Install [uv](https://docs.astral.sh/uv/getting-started/installation/) if needed, then:

```powershell
uv python install 3.12
uv sync --locked
```

For the local Compose database, start Docker Desktop, then:

```powershell
docker compose up -d postgres
docker compose ps postgres
$env:EG_DATABASE_URL = 'postgresql+psycopg://evidenceguard:evidenceguard-local-dev@127.0.0.1:5433/evidenceguard_dev'
uv run --locked python infra/dev/run_inventory.py --init
```

Wait for the database to report healthy before launching. Keep quotes around the connection
string: PowerShell treats it as a literal value. Environment configuration is read from the
current terminal; a `.env` file is not loaded automatically.

## Without Docker

Docker supplies the database only. A PostgreSQL 17 server with pgvector 0.8.7 can run locally
or on a free hosted database. [Neon Free](https://neon.com/pricing) is one option with no card
required; its [extension list](https://neon.com/docs/extensions/pg-extensions) includes pgvector.
Choose the Free plan and PostgreSQL 17, then use its SQL editor to run:

```sql
CREATE EXTENSION IF NOT EXISTS vector;
SELECT extversion FROM pg_extension WHERE extname = 'vector';
```

Use a direct database connection, with pooling disabled, for migrations and the durable worker.
Keep the connection string private. For the application's URL policy, remove unsupported
query parameters such as `channel_binding=require`, and use `sslmode=verify-full` to verify
both the server certificate and hostname. Supply the trusted CA bundle through `PGSSLROOTCERT`,
which is read by libpq outside the application's URL allowlist. Follow
[Neon's secure connection guidance](https://neon.com/docs/connect/connect-securely).

On Windows, download the [Mozilla CA bundle distributed by curl](https://curl.se/docs/caextract.html)
into the ignored local directory, then set the connection and launch:

```powershell
New-Item -ItemType Directory -Force .local | Out-Null
Invoke-WebRequest -Uri 'https://curl.se/ca/cacert.pem' -OutFile '.local/neon-ca.pem'
$env:PGSSLROOTCERT = (Resolve-Path '.local/neon-ca.pem').Path
$env:EG_DATABASE_URL = 'postgresql://USER:PASSWORD@HOST/DATABASE?sslmode=verify-full'
uv run --locked python infra/dev/run_inventory.py --init
```

The URL above is a placeholder. Copy the provider-generated, URL-encoded credentials without
changing their encoding. This keeps the app and GUI on your computer; its synthetic state is
stored in the chosen database. Stay on the Free plan; the repository creates no hosted resources.

## Stop and restart

Press Ctrl+C to stop the launcher, API and worker. Start again from the same terminal with:

```powershell
uv run --locked python infra/dev/run_inventory.py
```

Set `EG_DATABASE_URL` again in a new terminal, and `PGSSLROOTCERT` for hosted TLS. Initialisation seeds the workspace and applies
migrations; omit `--init` for ordinary restarts. For a Compose database, use
`docker compose stop postgres` to stop it and `docker compose up -d postgres` to restart it.
The hosted-database route has no Docker commands.

## Review identities

Three synthetic identities support review:

| Identity | Responsibility |
|---|---|
| Alex Morgan, Planner | Inspect recommendations and simulate supplier changes |
| Sam Rivera, Steward | Inspect specifically granted supplier evidence and publish analytical inputs |
| Jordan Lee, Approver | Independently approve or reject exact review revisions |

Synthetic sign-in is enabled explicitly by the launcher. Entra mode disables that identity
chooser. Browser sessions use opaque HttpOnly cookies; duties and revocation come from the
server on each operation. Supplier-record access is enforced before its payload is retrieved.

Generate standalone datasets with:

```bash
uv run --locked python infra/dev/generate_inventory_data.py --output .local/inventory-data
```

This produces source inputs, raw NDJSON, a catalogue and typed graph fixtures. No datasets are
downloaded. The main scenario starts at SKU-A / Manchester DC, with a 55-unit reorder. A seven-day
supplier delay changes its recommendation to 125 units and recalculates related supplier cases.

## Analytical publication contract

A producer first registers its new input generation through `POST /v1/inventory/source-reservations`.
This invalidates the previous approval's release authority immediately. It then submits the
versioned analytical handoff through `POST /v1/inventory/imports`. Handoffs bind daily demand,
forecast predictions, model/run identifiers, source references and a closed quality manifest.
The worker verifies and publishes through the existing job lease fence. Failed or superseded
jobs cannot release a new decision.

Publication, approval and export use the same case-row lock. Export requires the current
published generation, a live publication lease, the exact envelope hash, independent approval
and the approver's current permissions. Publishers must register source changes before promoting
an analytical current version. Candidate files are immutable; copying a file alone is not promotion.

## Fabric configuration

Import `infra/fabric/inventory-trial.ipynb`, attach a lakehouse and upload the pure domain source
under `Files/inventory/code/evidenceguard_domain`. Upload the four files in `fixtures/inventory/` under
`Files/inventory/input` (these are the single-SKU notebook inputs; the generator also produces
the broader workbench catalogue). Configure a Data Factory Notebook activity with its parameter cell:
`pipeline_run_id=@pipeline().RunId`, batch ID, source filename, lead days, authority version and
`workspace_tenant_id` matching the application workspace. Use a compatible Python/Pydantic runtime.

The notebook writes raw archives, validated Delta facts, quarantine, curated analytical handoffs
and MLflow run artifacts. Handoff files are versioned by pipeline run under
`Files/inventory/handoffs/<pipeline-run>/handoff.json`.

Use the producer command for the two publication phases:

```bash
uv run --locked python -m evidenceguard_worker.inventory_import --inputs INPUT.json --case CASE_UUID --expected-generation CURRENT --request-id REQUEST_UUID
uv run --locked python -m evidenceguard_worker.inventory_import --inputs INPUT.json --case CASE_UUID --expected-generation RESERVED --request-id IMPORT_UUID --handoff HANDOFF.json
```

The command reads its bearer credential from `EG_INVENTORY_IMPORT_TOKEN`, or uses a workload
identity and `EG_ENTRA_API_SCOPE`. It never accepts credentials as CLI arguments. A OneLake
read can replace `--handoff` with `--fabric-run UUID --etag ETAG`, using
`EG_FABRIC_WORKSPACE_ID`, `EG_FABRIC_LAKEHOUSE_ID` and `EG_INVENTORY_TENANT_ID`.

Fabric trial eligibility and regions are account-specific. Use the official
[trial guide](https://learn.microsoft.com/en-us/fabric/fundamentals/fabric-trial) and
[Notebook activity](https://learn.microsoft.com/en-us/fabric/data-factory/notebook-activity).
Use the [governance guide](governance.md) for OneLake catalog lineage, explicit source/run
references and the current Microsoft Purview transition.

## Azure identity and providers

Install adapters with `uv sync --locked --extra azure`. Entra configuration uses
`EG_ENTRA_TENANT_ID`, `EG_ENTRA_CLIENT_ID`, `EG_ENTRA_API_AUDIENCE`,
`EG_ENTRA_WORKSPACE_TENANT_ID` and `EG_ENTRA_REDIRECT_URI`. Register the localhost callback as
appropriate for the application's public-client PKCE flow. Map immutable Entra object IDs to
workspace users in `inventory.grants.entra_oid`; token role claims do not grant application duties.
Start with `uv run --locked python infra/dev/run_inventory.py --entra`.

`EG_INVENTORY_GRAPH_PROVIDER=cosmos` selects Cosmos Gremlin. Set account/database/graph identifiers
and the workload's read-only credential in its environment. `inventory_graph_seed` uses a separate
setup credential and the generated graph fixture. The infrastructure definition in
`infra/azure/inventory-cosmos-free.bicep` selects free tier, a single region, 400 RU/s and a client-IP
restriction. Keep the account within the free-tier allocation; there is no paid fallback.

`EG_INVENTORY_EXPLANATION_PROVIDER=azure-openai` selects the structured Azure adapter, using
`EG_AZURE_OPENAI_RESOURCE` and `EG_AZURE_OPENAI_DEPLOYMENT`. It uses a workload token and never
changes the calculated quantity. Live adapters require `EG_INVENTORY_FREE_CLOUD=1` for an eligible
zero-charge environment; keep the default deterministic provider for a subscription-free review.
Never put credentials in source, screenshots, browser storage, logs or AI tools.

## Checks and recovery

```bash
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy
```

Set `EG_TEST_DATABASE_URL` to a disposable database ending `_test` to include PostgreSQL tests.
The browser acceptance script uses a dedicated database ending `_browser_test`:
`uv run --locked python infra/ci/inventory_browser.py`. It exercises the allowed, denied and
stale-approval paths and captures the screens used in this repository.

Investigate with pipeline run IDs, source generations and frozen revision digests. Preserve
history; correct inputs with a new source version. Revoke grants in `inventory.grants` and
session access is checked on the next operation. Stop workers before database maintenance and
restore backups into a disposable environment before promoting them.

For teardown, stop the launcher and remove only the dedicated synthetic database/workspace and
any deliberately created Azure resources. Keep the proof artifacts and source manifests. Do not
delete a shared capacity or unrelated resources. Database table ownership belongs to the migration
identity; API/worker roles should receive only their required data privileges.

For a separate runtime login, apply `infra/inventory/runtime-grants.sql` as the migration owner
after initialisation, then grant `evidenceguard_inventory_runtime` to that login. Set
`EG_DATABASE_ADMIN_URL` only for the explicit `--init` step; `EG_DATABASE_URL` belongs to the
runtime identity. The privilege script creates no passwords or login accounts.
PostgreSQL row locks require UPDATE permission on at least one column of each locked table.
The runtime group receives only identity-column UPDATE privileges on users/grants for those
locks. Database triggers reject principal/grantee identity changes, including reassignment to
an existing ungranted user; role, enabled, duties and source permissions remain read-only. A
database regression executes approval/export as that non-owner role and rejects both direct
duty changes and identity reassignment.
