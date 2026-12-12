# Requirements and implementation map

| Discipline | Implementation | Review evidence |
|---|---|---|
| Data engineering | Exact raw bytes, daily event/snapshot grains, quarantine, monotonic corrections; Fabric notebook/OneLake handoff | Batch tests, pipeline screen, frozen source digests |
| Applied ML | Seasonal naive and weekday mean, chronological backtesting, deterministic lead-time reorder rule; MLflow artifacts | Forecast screen, model metrics and prediction digest |
| Knowledge graph | Typed supplier/component/SKU/site paths, affected and unaffected scope; Cosmos adapter and graph fixture | Impact scope, dependency diagram and adapter contract tests |
| Evidence and approval | Versioned analytical handoff, independently checked numeric claims, immutable review envelope, distinct approver | Revision comparison, guarded export and durable audit |
| Enterprise operations | Current server-side grants, revision-bound evidence, Entra PKCE/JWT, opt-in workload adapters, CI and runbook | Access denial/revocation tests, source/export race tests and browser walkthrough |
| Employer interface | Search/filter queue, forecast chart, evidence catalog, protected source drawer, revisions, pipeline quality and audit views | Desktop/mobile browser acceptance and screenshots |

All business records are synthetic. Local and Azure provider modes share the same review contract.
The workspace context is [CONTEXT.md](CONTEXT.md); operational commands are in [runbook.md](runbook.md).

| Demo moment | Executable check |
|---|---|
| Bad row quarantined, replay/correction keeps fact grain | `test_inventory_concept.py::test_batch_quarantine_replay_correction_and_old_replay` |
| Forecast ignores future demand and keeps the better baseline | `test_inventory_concept.py::test_chronological_forecast_cannot_see_future_demand` |
| Supplier paths include affected sites and exclude others | `test_inventory_concept.py::test_graph_known_answer_includes_paths_and_excludes_other_site` |
| Planner denied; granted steward reads the frozen record | `test_inventory_application.py::test_evidence_access_revocation_and_safe_audit` |
| Changed source blocks export before recomputation completes | `test_inventory_application.py::test_source_registration_serializes_before_export` |
| New independent approval releases exactly the new revision | `test_inventory_application.py::test_full_loop_persists_across_app_restarts` |
| Native import carries its own quality and reserved generation | `test_inventory_application.py::test_native_handoff_requires_reservation_and_native_proof` |
| Pipeline retry preserves immutable output identity | `test_inventory_analytics.py::test_notebook_retry_reuses_run_and_refuses_changed_inputs` |
| Desktop/mobile employer walkthrough | `infra/ci/inventory_browser.py` |
