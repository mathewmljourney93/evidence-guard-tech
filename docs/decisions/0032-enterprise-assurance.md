# ADR-0032: enterprise assurance inside the inventory workflow

Date: 2026-12-12. Decision: opt-in enterprise schema and GUI inside EvidenceGuard.

The inventory workflow already owns immutable recommendations, exact approvals, protected
sources and durable recomputation. Enterprise controls must influence those boundaries rather
than form an unrelated compliance dashboard.

Use an explicit enterprise migration and launcher flag. Reuse authentication/current grants,
case/source gates, the worker lease fence and provider verifier. A tenant coordinator serialises
enterprise mutations. Store actual policy source bytes and hash their exact revision. Exceptions
are bounded, independently approved and rechecked at export. Temporary access is case-scoped.

Separate erasable synthetic contact content from immutable review history. A signed external
prepared/committed journal plus separate signed checkpoints prevents a database restore from
reviving committed erasures. Reconcile interrupted intents using live committed state. Encrypt
real pg_dump archives with AES-GCM and restore only to guarded disposable same-server databases;
check every enterprise tenant. Keep keys and recovery attestation outside the runtime role.

AI releases freeze configuration, fixture and report hashes and require independent activation.
The actual inventory worker selects that approved profile and rechecks authority at publication.
Use deterministic adversarial profiles so the complete demonstration remains free.

| Alternative | Why not selected |
|---|---|
| New GRC application/repository | Splits policy from the decision boundary and duplicates identity/state |
| Modify core vendor-risk migrations | Needlessly changes established contracts and regression surface |
| Erase immutable vendor review text | Conflicts with existing quote/revision contract; use a distinct erasable plane |
| Journal files without an external catalogue | Missing records could look like an empty valid journal |
| Mark erasure committed before SQL commit | A rolled-back request could delete later-held content on restore |
| Signed pack with embedded trusted key | A replacement key could authenticate a replacement package |
| API accepts arbitrary recovery success | Runtime caller could manufacture evidence to close incidents |
| Paid live model evaluation | Unnecessary for testing release enforcement under the owner's zero-cost scope |

Consequences: explicit setup, separate key/checkpoint retention and operator recovery duties.
The local filesystem trust anchor is intentionally small; it is not an HSM, immutable remote
archive or defence against a fully compromised operator host. Detailed boundaries and tests
are documented in `docs/enterprise/`.
