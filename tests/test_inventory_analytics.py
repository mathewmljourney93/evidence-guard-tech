"""Native analytical bundles bind metrics, predictions and source classification."""

from pathlib import Path
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from evidenceguard_domain.inventory import SourceRef, digest
from evidenceguard_domain.inventory_workspace import (
    InventoryAnalyticalHandoff,
    InventoryForecastQuality,
    InventoryInput,
    compute_recommendation,
    prediction_digest,
    synthetic_inputs,
)


def analytical_bundle(tenant_id: UUID, inputs: InventoryInput) -> InventoryAnalyticalHandoff:
    rec, metrics = compute_recommendation(tenant_id, inputs, 2, str(uuid4()))
    quality = InventoryForecastQuality.model_validate(
        {
            **{
                key: metrics[key]
                for key in (
                    "selected_model",
                    "baseline_mae",
                    "candidate_mae",
                    "baseline_uncovered_units",
                    "candidate_uncovered_units",
                    "folds",
                    "accepted",
                    "quarantined",
                    "quarantine",
                    "raw_sha256",
                    "raw_bytes",
                )
            },
            "dataset_version": rec.dataset_version,
            "forecast_run_id": rec.forecast_run_id,
            "training_cutoff": rec.training_cutoff,
            "predictions_sha256": prediction_digest(rec.predictions),
        }
    )
    rec = rec.model_copy(
        update={
            "proof": "fabric",
            "sources": (
                *rec.sources,
                SourceRef(
                    source_id="model-evaluation",
                    version="1",
                    sha256=digest(quality),
                    restricted=False,
                ),
            ),
        }
    )
    return InventoryAnalyticalHandoff(recommendation=rec, quality=quality)


def test_imported_source_flags_cannot_downgrade_restricted_evidence() -> None:
    handoff = analytical_bundle(uuid4(), synthetic_inputs()[0])
    rec = handoff.recommendation
    for source_id in ("supplier-record", "SKU-A-supply"):
        sources = tuple(
            source.model_copy(update={"restricted": False})
            if source.source_id == source_id
            else source
            for source in rec.sources
        )
        with pytest.raises(ValidationError, match="source_classification_mismatch"):
            handoff.model_copy(
                update={"recommendation": rec.model_copy(update={"sources": sources})}
            )


@pytest.mark.parametrize(
    "field,value",
    [
        ("dataset_version", "f" * 64),
        ("forecast_run_id", "other-run"),
        ("selected_model", "other-model"),
        ("training_cutoff", "2020-01-01"),
        ("predictions_sha256", "f" * 64),
        ("quarantined", 5),
    ],
)
def test_native_quality_metadata_must_match_recommendation(field: str, value: object) -> None:
    handoff = analytical_bundle(uuid4(), synthetic_inputs()[0])
    with pytest.raises(ValidationError, match="analytics_manifest_mismatch"):
        handoff.model_copy(update={"quality": handoff.quality.model_copy(update={field: value})})


def test_quality_values_are_bound_to_model_evaluation_source_digest() -> None:
    handoff = analytical_bundle(uuid4(), synthetic_inputs()[0])
    with pytest.raises(ValidationError, match="unbound_quality_manifest"):
        handoff.model_copy(
            update={"quality": handoff.quality.model_copy(update={"baseline_mae": 99})}
        )
    with pytest.raises(ValidationError):
        handoff.quality.model_copy(update={"baseline_mae": float("nan")})


def test_notebook_retry_reuses_run_and_refuses_changed_inputs(tmp_path: Path) -> None:
    """Execute the notebook's retry preflight without Spark, MLflow or network access."""
    import ast
    import hashlib
    import json
    from types import SimpleNamespace
    from typing import Any

    notebook = json.loads(
        (Path(__file__).resolve().parents[1] / "infra/fabric/inventory-trial.ipynb").read_text()
    )
    tree = ast.parse("".join(notebook["cells"][3]["source"]))
    start = next(
        i
        for i, node in enumerate(tree.body)
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "destination"
    )
    end = next(i for i in range(start, len(tree.body)) if isinstance(tree.body[i], ast.With))
    preflight = compile(ast.Module(body=tree.body[start:end], type_ignores=[]), "retry", "exec")
    bundle = analytical_bundle(uuid4(), synthetic_inputs()[0])
    params: dict[str, str] = {}
    namespace: dict[str, Any] = {
        "Path": lambda _path: tmp_path,
        "pipeline_run_id": bundle.recommendation.pipeline_run_id,
        "workspace_tenant_id": str(bundle.recommendation.tenant_id),
        "authority_version": "generation-2",
        "dataset_sha": bundle.recommendation.dataset_version,
        "batch": SimpleNamespace(raw_sha256=bundle.quality.raw_sha256),
        "contributing": [],
        "lead_bytes": b"synthetic-lead",
        "graph_bytes": b"synthetic-graph",
        "lead_days": 7,
        "hashlib": hashlib,
        "json": json,
        "InventoryAnalyticalHandoff": InventoryAnalyticalHandoff,
        "mlflow": SimpleNamespace(
            set_experiment=lambda _name: None,
            get_run=lambda _run_id: SimpleNamespace(data=SimpleNamespace(params=params)),
        ),
    }
    exec(preflight, namespace)
    assert namespace["prior_run_id"] is None
    params["input_sha256"] = namespace["input_sha"]
    target = namespace["target"]
    target.write_bytes(bundle.model_dump_json().encode())
    before = target.read_bytes()
    exec(preflight, namespace)
    assert namespace["prior_run_id"] == bundle.recommendation.forecast_run_id
    assert target.read_bytes() == before
    namespace["lead_days"] = 14
    with pytest.raises(ValueError, match="immutable_handoff_conflict"):
        exec(preflight, namespace)
    assert target.read_bytes() == before
