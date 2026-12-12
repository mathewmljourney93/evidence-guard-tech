# Workspace handoff

Goal: demonstrate UK enterprise software and governance engineering through one inventory
scenario in EvidenceGuard. The owner approved all five assurance directions, synthetic data
and a strictly free implementation. No paid calls, provisioning, deployment or external contact.

Base: merged inventory workbench `c1cec09`. Branch: `feat/enterprise-assurance`. The brief was
committed before implementation; see `docs/plans/feat-enterprise-assurance.md` and ADR-0032.

Keep vendor-risk behaviour, core Alembic 0009, inventory schema 3, existing quote checks and
ordinary inventory launch supported. Enterprise schema 1 and routes are explicit opt-ins.
One repository, one packaged GUI, shared durable worker and existing provider call boundary.

Next-session starting points: enterprise runbook, proof pack and current PR check results.
Use real results when extending the proof pack; local synthetic evidence is not native cloud
proof. Changes touching roles, schema, routes or signing need independent security review and
full regression checks under AGENTS.md. Do not delete privacy journal/checkpoint files to fix
recovery errors. Never commit local keys, database URLs, dumps or browser sessions.
