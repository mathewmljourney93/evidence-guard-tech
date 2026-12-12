# Governed Inventory Decisions context

Goal: demonstrate one synthetic SKU/site reorder changing after a supplier delay, with governed
evidence and independent approval. Read AGENTS.md first. This workspace is an ICM-inspired
adaptation inside the existing repository, not an installation of Catena Way.

Read only the stage context needed, then follow its named inputs and outputs:

| Stage | Context | Output / handoff |
|---|---|---|
| Frame | [Brief](../plans/feat-governed-inventory-decisions.md), [proof checklist](requirements.md) | Scope, acceptance, blockers |
| Data | [Data contract](data-contract.md) | Frozen validated facts and source digests |
| Decide | Domain inventory_data, inventory_forecast, inventory_graph, inventory_workspace and inventory modules | Versioned recommendation, deterministic verification |
| Review | [Review brief](review-brief.md) | Independent verdict and private findings |
| Prove | [Runbook](runbook.md), [proof pack](../proofs/inventory/README.md) | Expected/observed and explicit proof levels |

Stable rules live in AGENTS.md and ADR-0030/0031; code is the only implementation, this context does
not duplicate it. Update a stage's contract before changing downstream assumptions. Retain
prior proof outputs when inputs change and invalidate only downstream work. Do not copy secrets,
transcripts or full unrelated project context into this workspace.

Reference: Jake Van Clief and David McDermott, *Interpretable Context Methodology: Folder
Structure as Agentic Architecture*, https://arxiv.org/abs/2603.16021 (ICM inspiration; no claim
that this repository implements a formal conformance standard).
