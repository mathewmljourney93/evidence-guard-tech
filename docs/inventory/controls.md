# ISO 27001-aligned engineering evidence

This mapping organises engineering controls and test evidence; it is not a certification claim.

| Risk | Control | Evidence |
|---|---|---|
| Unauthorised supplier disclosure | Server-owned classification, current duties/source grants, SQL projections, authorise before source retrieval | Planner403, steward allowed, revocation and forged classification regressions |
| Identity or tenant spoofing | RS256 issuer/audience/expiry/tenant checks; immutable object-ID mapping; no token-role authority | Signed JWT tests, mismatched issuer/key/audience/tenant cases, current stored grants |
| Approval applied to changed facts | Source reservation, immutable analytical bundle and review envelope; shared authority lock | Source/export race, stale hash and pending-generation tests |
| Self-approval | Author differs from current authorised approver | Same-author regression and three-identity browser workflow |
| Incorrect or duplicated facts | Stable event/snapshot grains, exact raw hashes, quarantine, monotonic versions | Replay, correction, unordered conflict and quarantine accounting tests |
| Model changes the order | Deterministic rule and independent closed-claim validation | Numeric tamper, source-access and advisory-envelope checks |
| Lost or rewritten decision history | Append-only database triggers; atomic release audit; immutable input generations | Database history mutation tests and app restart checks |
| Unsafe changes and vulnerable dependencies | Branch plans, independent reviews, CI and upstream-advisory checks | Version-controlled workflow definitions and test receipts |
| Recovery drift | Frozen dataset manifests, model/run IDs, rerun/revoke/teardown procedures | Pipeline records, quality and prediction hashes, operational runbook |
