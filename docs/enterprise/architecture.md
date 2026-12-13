# Architecture and trust boundaries

The enterprise workspace extends the inventory app and durable worker. It adds no second app,
frontend framework, graph platform or cloud subscription. Enable it explicitly with `--enterprise`.
The original vendor-risk commands and default inventory mode retain their contracts.

```mermaid
flowchart TD
    subgraph Browser["Browser boundary"]
        ui["Inventory and assurance GUI"]
        identity["Synthetic sign-in or Entra identity"]
    end
    subgraph Runtime["Application boundary: restricted runtime identity"]
        api["API: current grants and case scope"]
        gate["Export and evidence gates"]
        worker["Durable worker and publication fence"]
        verify["Numeric and explanation verification"]
    end
    subgraph Data["PostgreSQL boundary"]
        state["Review, control and access state"]
        privacy["Erasable contact content and vectors"]
        history["Immutable revisions and audit chain"]
    end
    subgraph Operator["Operator boundary: separate keys and recovery identity"]
        keys["Ed25519 and AES keys"]
        journal["Signed erasure journal and separate checkpoints"]
        restore["Encrypted backup and isolated restore"]
    end
    identity --> api
    ui --> api
    api --> gate
    gate --> state
    gate --> history
    api --> privacy
    state --> worker
    worker --> verify
    verify --> history
    api --> journal
    keys --> journal
    keys --> restore
    journal --> restore
    restore --> history
```

## Authority and concurrency

Every enterprise mutation takes the tenant coordinator row and checks the actor's current
inventory duties and enabled enterprise principal. Control exceptions bind to a control
revision, policy, case generation and expiry; export checks both the exception approver's
current permission and the existing decision approval/freshness gate. Source changes still
invalidate the inventory approval. Controls are case-bound: the four seeded policies do not
silently apply to the whole supplier catalogue.

Temporary reads bind to the requesting actor, one case and the `supplier-record` source.
Independent approvals, case-scoped group membership, expiration and current approver
permissions are checked before loading payloads. Reviews hash the effective access snapshot
and refuse stale decisions. Principal revocation disables grants, sessions, memberships and
prior requests. Restoring baseline access does not restore old sessions or temporary grants.
The database runtime role has no table ownership or recovery-receipt insertion privilege.

## Privacy and recovery

Synthetic contacts have document, search-fragment and derived-record rows. The search fragment
contains a real PostgreSQL full-text index value and a pgvector value. Erasure deletes all
linked rows, including vector-bearing fragments; it does not claim forensic erasure of disk
pages, database WAL or existing backups. Audit carries opaque subject IDs and event names,
not contact text, query text or contact-content hashes. Opaque IDs remain access-controlled.

A prepared erasure intent is signed outside the database before deleting content. After the
transaction commits, the intent is committed in the external journal. Signed checkpoints in
a separate directory catalogue exact journal hashes, per-record revisions, subjects and terminal states. Reconciliation
refuses older authentic marker copies and only repairs an exact next forward transition. A restore fails closed if
markers/checkpoints are missing, inconsistent or unresolved. An operator reconciles interrupted
intents against the live committed database under the same tenant lock. A rolled-back intent
is aborted rather than deleting subsequently held data.

Backups use an exported PostgreSQL snapshot for both `pg_dump` and the manifest. AES-GCM
protects the archive and its metadata. Restore is restricted to a different, empty database on
the same host/port ending `_restore_test`. Every enterprise tenant in the database has its
journal verified and committed erasures replayed before manifest comparison. The operator holds
live source tenant coordinator locks across journal read, replay and receipt creation, so a
concurrent erasure cannot fall between those steps. The receipt describes that release point;
any later promotion must account for subsequently committed erasures. The receipt
checks review/control/audit hashes, approval references, privacy counts and public table
counts; it is not a byte-for-byte comparison of every table value. Failed restores stay
isolated and require operator cleanup; they are never promoted automatically.

The API reads the signing key to create audit packs and journal records; the operator uses it
for reconciliation. The diagram's operator boundary represents provisioning and retention,
not an isolated signing service. Restrict file access to those processes. This local design
trusts the API host and does not protect signing authority from a compromised API process.
Keys and journal checkpoints are independent trust anchors relative to the database. A database-only rollback cannot
undo recorded erasures. An attacker controlling the entire trusted filesystem, operator
identity and keys is outside that protection. The verifier trusts a separately supplied public
key; a key packaged with a sample demonstrates verification but does not establish its identity
without an independent trust channel.

## AI boundary

The free enterprise mode selects deterministic explanation templates. Candidate configuration,
fixture digest, suite and report are frozen before a different approver activates a release.
The suite tests benign output, numeric manipulation, unknown citations, schema changes,
input-hash mismatch, prompt injection and revoked-evidence projection through the actual
verification boundary. The deliberately leaky fixture changes the evaluator's captured model
input, so the privacy check observes an actual boundary violation.

The inventory worker uses the approved profile, binds its authority into the review manifest
and rechecks it inside the publication fence. Revoking the release approver during generation
prevents publication. The LLM never chooses quantities. These scripted checks measure the
control mechanism, not general LLM quality. Existing optional Azure adapters remain separate
explicit opt-ins; enterprise mode itself makes no paid model call.

## Schema and packaging

Core Alembic stays at `0009`; inventory stays at schema 3. Enterprise schema 1 is an additional
explicit migration. Migration and synthetic seeding are repeatable and run at initialisation,
not on a request. SQL, GUI modules and domain contracts ship in the Python wheel. See
[ADR-0032](../decisions/0032-enterprise-assurance.md) for alternatives and trade-offs.
