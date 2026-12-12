# Independent review handoff

Read AGENTS.md, the plan, requirements, ADR-0030/0031 and the changed files without build history.
This is critical-tier additive application work. Review architecture/data quality and access controls
independently. Give `VERDICT: ready | changes needed | do not merge`.

Check arithmetic/horizon validation, stable event keys versus snapshot grain, corrections,
chronological forecasting, affected/unaffected paths, restricted metadata, author separation,
permission revocation and stale/unknown freshness. Check no vendor-risk path/API/quote invariant
changed. Assess the Fabric notebook, cloud adapter contracts and application integration separately.
Check that platform receipts and local test receipts remain distinguishable.

Keep detailed findings private (AGENTS.md). This review does not substitute for the requested
Claude Projects beta independent review; that service is not connected here. Never merge or
publish; no live calls. Review verdict lines alone may be recorded in version control.
