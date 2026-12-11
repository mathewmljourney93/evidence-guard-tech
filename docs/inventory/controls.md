# ISO 27001-aligned evidence

This is a small risk/control/test mapping, not compliance or certification. Local domain tests
are not proof of configured Azure security controls or operational recovery.

| Risk | Control | Test / evidence | Proof level |
|---|---|---|---|
| Restricted supplier evidence reaches planner/model | Server-derived duties and per-source grants; authorise before fetch; safe release projection | Restricted/unknown ID same denial; steward grant then removal; release excludes restricted IDs | Verified locally for pure policy; API/model/data boundary design-only |
| Cross-tenant access or admin bypass | Actor/grant/tenant binding; no admin content access | Foreign tenant, mismatched principal, admin and empty grants denied | Verified locally |
| Author approves own recommendation | Distinct approver and exact review/revision digest | Author denial; stale approval after delay denied | Verified locally |
| Facts change between approval and release | Recheck current authoritative version and approver grants; conditional source release required | Unknown/expired/mismatched observation and revoked approver denied | Local observation policy verified; distributed race solution design-only |
| Duplicate, corrected or conflicting data changes quantity silently | Stable event/snapshot keys, monotonic source versions, raw digest, quarantine | Replay, correction, older replay, same-version conflict, invalid quantity | Verified locally; Delta/Spark execution unverified |
| Model invents a reorder quantity | Deterministic rule, closed claims checked against frozen contract | Numeric/schema tamper, inaccessible citation, duplicate claims denied | Verified locally; Azure OpenAI unimplemented |
| Lookahead or incorrect disruption scope | Training cutoff, chronological folds, typed graph paths | Future-demand poison; affected and unaffected fixture paths | Verified locally; MLflow/Cosmos native evidence blocked |
| History/logs expose or erase evidence | Append-only PostgreSQL audit; content-free events | Existing vendor-risk tests preserved; inventory emits safe proof metadata | Existing design reused; inventory durable history design-only |
| Failure or trial expiry destroys reproducibility | Retain raw versions and proof IDs; rerun/restore/teardown runbook | Immutable local merge leaves prior state; recovery instructions | Local merge verified; backup restore design-only |
| Scope drifts into paid/live purchasing | Explicit cost/approval gate; advisory release; no ERP adapter | No outbound dependency in local concept; original CI/secret scan remains | Local concept; no resources created |
