# Risk, control and proof

These are synthetic policy fixtures and ISO 27001-aligned evidence of engineering controls.
They do not establish organisational compliance or certification. Roles, evidence windows and
retention dates are explicit demo policy choices, not statutory periods.

| Risk | Implemented control | Executable proof |
|---|---|---|
| Decision released with stale assurance evidence | Case-bound policy/evidence versions, source bytes/digest and current expiry; bounded independent exceptions | `test_controls_block_actual_export_and_exact_exception` and connected browser export 409/200 |
| Policy change silently reuses approval | Exact control revision and current source generation at export | Same API test revises policy and retries old exception |
| Restricted data reaches planner or model | Case/source-scoped access before retrieval, closed numeric model input | Temporary-read API tests and leaky-input assurance fixture |
| Former user keeps access | Principal/grant/session/JIT/group revocation; baseline restore excludes old temporary access | Revocation, expiry, group and reactivation PostgreSQL tests |
| Reviewer signs stale access snapshot | Hash current grants, expiry status, decisions and revocations | Stale review snapshot rejected |
| Erasure leaves searchable/vector copies | Delete all linked document, fragment/vector and derived rows; preserve opaque audit events | Hold/erasure API test, search zero matches and physical row counts |
| Deletion defeats a valid hold | Tenant-coordinated hold checks; distinct hold releaser | Failed erasure under hold and interrupted transaction reconciliation |
| Old backup revives erased data | Signed external journal and separately catalogued checkpoint; replay every tenant before manifest check | Real encrypted restore, missing journal tests, multi-tenant replay |
| API fabricates recovery success | Non-owner runtime grants exclude recovery INSERT; immutable operator receipts | Actual SQL runtime role denied receipt insertion |
| Incident closed using old/unrelated evidence | Typed successful receipt completed after incident, revision check and distinct closer | Backup incident API/browser walkthrough |
| Worker crash duplicates decisions | Durable leases, attempt fencing and immutable case/generation publication | Real subprocess worker killed and reclaimed on attempt 2 |
| Unsafe explanation configuration reaches worker | Frozen config/fixture/report digests, passing checks and independent approval | Numeric/leak fixture failures, passing v2 activation and actual worker binding |
| Release authority changes during generation | Pinned active release rechecked inside publication fence | Revoke approver mid-explanation; publication refused |
| Export pack modified or trusts its own key | Ed25519 signature, external trusted verification key, event chain and revision references | Wrong-key, tamper and missing-reference offline tests |

## UK enterprise relevance

The project makes accountability inspectable: a control owner, evidence version, exception,
access decision, operating incident and release approval all lead to concrete records and tests.
It follows the distinction between governance processes and assurance techniques described in
[DSIT's introduction to AI assurance](https://www.gov.uk/data-ethics-guidance/introduction-to-ai-assurance).
Retention and erasure design use the ICO's
[storage limitation guidance](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/data-protection-principles/a-guide-to-the-data-protection-principles/storage-limitation/)
and [right to erasure guidance](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/individual-rights/individual-rights/right-to-erasure/)
as context. The organisation must still decide purpose, lawful basis, retention and exceptions.
The application is not a substitute for those decisions.

## Scope choices

No fake compliance score, invented regulator approval, paid GRC platform or live personal data.
The four initial controls bind four specific inventory cases. Temporary groups are local
case-scoped application groups; Entra authenticates identities when configured but group sync
is not implemented. The privacy plane does not retrofit erasure into historical vendor-risk
uploads. Signed audit authenticates the packaged snapshot against the supplied trusted key;
it does not prove that all real-world events were recorded.
