"""Phase 4: API -> technique tier mapping with distinct-API counting.

Hits from library, unknown (short obfuscated root) and native origins are
downgraded to the ``generic`` tier: a UI helper in a bundled library or an
unattributed R8 class must not produce feature-specific evidence.  App-origin
hits whose method no entry point reaches go to the separate ``dead_code``
bucket: they prove the code exists, never that it runs.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import Config
from ..evidence import eligible_api
from ..logging_util import get_logger
from ..models import ApiHit
from ..p2_disasm.disasm import iter_hits
from ..registry.feature_index import FeatureIndex
from ..registry.loader import Registries

log = get_logger(__name__)


@dataclass
class TechniqueHits:
    feature_id: str = ""
    tiers: dict[str, list[ApiHit]] = field(
        default_factory=lambda: {
            "primary": [],
            "supporting": [],
            "contextual": [],
            "generic": [],
            "dead_code": [],
        }
    )

    def distinct(self, tier: str) -> list[str]:
        return sorted({hit.api_id for hit in self.tiers.get(tier, [])})

    def to_json(self, cap: int) -> dict[str, Any]:
        payload: dict[str, Any] = {"feature_id": self.feature_id, "tiers": {}}
        for tier, hits in self.tiers.items():
            payload["tiers"][tier] = {
                "count": len(self.distinct(tier)),
                "api_ids": self.distinct(tier),
                "hits": [hit.model_dump() for hit in hits[:cap]],
                "hits_truncated": max(0, len(hits) - cap),
            }
        return payload


@dataclass
class PreliminaryMapping:
    techniques: dict[str, TechniqueHits]
    total_hits: int = 0
    mapped_hits: int = 0
    unmapped_hits: int = 0
    hit_cap: int = 0
    by_api: dict[str, list[ApiHit]] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "total_hits": self.total_hits,
            "mapped_hits": self.mapped_hits,
            "unmapped_hits": self.unmapped_hits,
            "hit_cap": self.hit_cap,
            "rule_api_hits": {key: len(value) for key, value in sorted(self.by_api.items())},
            "techniques": {
                technique_id: value.to_json(self.hit_cap)
                for technique_id, value in sorted(self.techniques.items())
            },
        }

    def write(self, path: Path) -> None:
        path.write_text(
            json.dumps(self.to_json(), indent=1, sort_keys=True) + "\n", encoding="utf-8"
        )


def map_hits(
    hits_path: Path,
    registries: Registries,
    feature_index: FeatureIndex,
    config: Config,
) -> PreliminaryMapping:
    mapping: dict[str, TechniqueHits] = {}
    rule_ids: set[str] = set()
    for technique in registries.techniques.values():
        rule = technique.evidence_rule
        for key in ("all_of", "any_of", "apis_corroboration"):
            for clause in rule.get(key) or []:
                rule_ids.update(str(api_id) for api_id in clause.get("ids") or [])
    by_api: dict[str, list[ApiHit]] = {}
    total = mapped = 0
    hit_cap = max(1, config.max_hits_in_json // 100)
    for hit in iter_hits(hits_path):
        total += 1
        if hit.api_id in rule_ids:
            bucket = by_api.setdefault(hit.api_id, [])
            bucket.append(hit)
        techniques = feature_index.techniques_for_api(hit.api_id)
        if not techniques:
            continue
        mapped += 1
        for feature_id, technique_id, tier in techniques:
            bucket = mapping.setdefault(technique_id, TechniqueHits(feature_id=feature_id))
            # A3: only app-origin hits may support a technique above the
            # generic tier, so unknown-origin evidence is never capability.
            # Reachability: an app-origin hit in dead code is its own bucket,
            # never a capability tier (phase 3.5).
            if hit.reachable_from_entry is False:
                effective = "dead_code"
            elif not eligible_api(hit, tier):
                effective = "generic" if hit.origin != "app" or tier == "generic" else tier
            else:
                effective = tier
            hits = bucket.tiers.setdefault(effective, [])
            hits.append(hit)
    log.debug(
        "mapped %d/%d hits onto %d techniques", mapped, total, len(mapping)
    )
    return PreliminaryMapping(
        techniques=mapping,
        total_hits=total,
        mapped_hits=mapped,
        unmapped_hits=total - mapped,
        hit_cap=hit_cap,
        by_api=by_api,
    )
