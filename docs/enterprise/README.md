# Enterprise assurance workbench

EvidenceGuard connects five enterprise disciplines to an inventory decision: control evidence,
privacy lifecycle, access governance, operational recovery and AI release assurance. All use
synthetic business data in the existing application. PostgreSQL stores review state; the
analytical source and deterministic quantity rule remain separate.

![Controls and evidence](screenshots/01-control-assurance.png)

| Section | Try this | What it demonstrates |
|---|---|---|
| Controls & evidence | Mark evidence unavailable; attempt export; independently approve a bounded exception | Policies affect actual release, with revision and generation checks |
| Privacy lifecycle | Place a hold, try erasure, release independently, complete erasure | Retention, separation of duties and deletion across linked content/search/vector/derived records |
| Access governance | Request one case's restricted record, approve, read, revoke | Time-limited permissions at the evidence API boundary |
| Operations | Open a backup incident, run a restore drill, attach the receipt, close independently | Measured job service levels and evidence-based recovery |
| AI assurance | Evaluate the unsafe fixture, then strict-template-v2; approve the passing candidate | Adversarial checks, frozen results and controlled worker configuration |

Start with the [runbook](runbook.md), [architecture and trust boundaries](architecture.md),
[control-to-proof matrix](controls.md), [review guide](employer-review.md) and
[recorded proof pack](../proofs/enterprise/README.md). The implementation brief and acceptance
contract are in [the branch plan](../plans/feat-enterprise-assurance.md).

This is ISO 27001-aligned engineering evidence using synthetic policies, rather than a
certification claim. Privacy workflows are scoped to the separately erasable synthetic contact
plane. Historical vendor documents retain their existing immutable review contracts.
