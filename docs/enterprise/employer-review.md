# Review EvidenceGuard as an enterprise engineering project

The central question is whether a business decision remains defensible when evidence,
permissions or system state changes. Start in Controls & evidence, then follow the same decision
through access, privacy, recovery and AI release controls.

A short demonstration:

1. Mark a supplier control unavailable. The existing approved inventory decision cannot export.
   Approve a bounded exception with another identity; export succeeds. Revise the policy;
   the old exception stops authorising release.
2. Request one restricted case record as Planner. Approve independently, read it, revoke it,
   and retry the same evidence endpoint. Another case was never granted.
3. Place a contact on hold, try erasure, release independently and delete. Inspect zero
   remaining document/search/vector/derived objects. Restore an older encrypted backup and
   verify the external erasure marker prevents resurrection.
4. Evaluate the unsafe explanation fixture and inspect its failed check. A passing template
   needs independent approval before the worker selects it.
5. Download the signed audit pack and verify it using a separately trusted public key.

Useful code paths:

| Question | Start here |
|---|---|
| Where is release actually blocked? | `inventory_app.py` export route and persistence `enterprise.export_gate` |
| Is access enforced before payload retrieval? | `enterprise.temporary_sources`, inventory evidence endpoint and `inventory.evidence` |
| Are these just UI roles? | Current actor dependency, `enterprise.require_actor`, runtime grants SQL and non-owner tests |
| What happens between erasure commit and crash? | `enterprise_routes.complete`, `privacy_ledger.py`, `enterprise_ops.reconcile_live` |
| What does recovery compare? | `enterprise_ops.database_manifest`, `backup` and `restore` |
| Can AI bypass quantities? | `enterprise_assurance.py`, provider numeric contract and inventory worker publication fence |
| Can a downloaded pack be verified independently? | `audit_signing.verify_pack` and `enterprise_admin verify` |

The [proof pack](../proofs/enterprise/README.md) records actual local PostgreSQL/API/browser
observations. [Architecture](architecture.md) explains trust assumptions. The original vendor
risk and inventory proofs remain available separately.

Portfolio wording supported by this implementation:

> Extended EvidenceGuard with a synthetic enterprise assurance workbench covering policy-bound
> decision release, access reviews, privacy retention and erasure, encrypted PostgreSQL recovery,
> signed audit exports and independently approved AI configuration releases. Implemented API and
> database enforcement, durable worker recovery and automated browser acceptance in the existing
> Python/FastAPI/PostgreSQL application.
