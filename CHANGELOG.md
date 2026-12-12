# Changelog

Short record of merged changes, newest first. Details live in each pull request.

## Unreleased

- Portfolio documentation now introduces both workflows, with a screenshot-led entry point,
  an employer review guide, Windows PowerShell setup, a Docker-free PostgreSQL option and
  linked inventory identity/data boundaries. Publication follows the existing branch/PR flow.

- Governed inventory workbench: synthetic catalogue and datasets, durable PostgreSQL review
  state, source generation coordination, frozen evidence, independent approval and guarded
  export; opt-in Fabric, Cosmos, Entra and Azure OpenAI adapters. Includes a connected
  browser interface, automated acceptance walkthrough and setup/recovery documentation
  (ADR-0031).

- `eg-eval` evaluation harness (ADR-0029): a contract suite in CI that uses a scripted fake provider
  (it checks pipeline behaviour and is NOT a quality measurement), a budget-guarded live suite and
  reports. No live evaluation has been run and no model is chosen: the owner's spend cap is $0, so
  `selection.toml` has `total_usd_cap = 0.0` and the live suite refuses at preflight.

- Architecture guide, v0.1 threat-model summary and responsible-AI statement; a test keeps
  reader-facing pages free of status and result claims.
- M6: report approval gate and export under `/v1/reports` (hash-bound revisions, approve or
  reject, finalize, Markdown and JSON export, append-only history and audit; migration 0009,
  ADR-0028).
- W8 (ADR-0027): review API routes, production `run_review` registration and Anthropic provider configuration, off unless `EG_REVIEW_PROVIDER` and `EG_REVIEW_MODEL` are set; in-flight reviews per tenant capped by `EG_REVIEW_MAX_IN_FLIGHT` (default 2, 429 over the cap).
- Working agreement moved to `AGENTS.md`; every change now goes through a reviewed pull request.

## Earlier inventory concept foundation

- Add a separate versioned analytical handoff, numeric verifier, local evidence access policy,
  exact-review approval and fail-closed observation checks without changing vendor risk.
- Add synthetic sales/snapshots, correction and dependency fixtures, chronological baseline/
  weekday-mean comparison and deterministic supplier-delay demonstration.
- Add an ICM-inspired context handoff, proof checklist, architecture boundaries, trial notebook,
  ISO 27001-aligned risk/control/evidence mapping and rerun/revoke/teardown instructions.
- Native Microsoft execution and inventory PostgreSQL/API/worker/Azure OpenAI/Entra integration
  are not verified or claimed by this concept. No resources, live calls or repository push.
