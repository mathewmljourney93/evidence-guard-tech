"""Known-answer dependency graph; deliberately local, not Cosmos execution proof."""

from typing import Literal

from evidenceguard_domain._base import DomainModel
from evidenceguard_domain.inventory import DependencyPath, Identifier


class DependencyEdge(DomainModel):
    source: Identifier
    target: Identifier
    relation: Literal["supplies", "used_by", "stocked_at"]
    source_id: Identifier


def affected_paths(supplier: str, edges: tuple[DependencyEdge, ...]) -> tuple[DependencyPath, ...]:
    paths: set[DependencyPath] = set()
    for a in edges:
        if a.source != supplier or a.relation != "supplies":
            continue
        for b in edges:
            if b.source != a.target or b.relation != "used_by":
                continue
            for c in edges:
                if c.source == b.target and c.relation == "stocked_at":
                    paths.add(
                        DependencyPath(
                            supplier=supplier,
                            component=a.target,
                            sku=b.target,
                            site=c.target,
                            edge_source_ids=(a.source_id, b.source_id, c.source_id),
                        )
                    )
    return tuple(sorted(paths, key=lambda p: (p.component, p.sku, p.site, p.edge_source_ids)))
