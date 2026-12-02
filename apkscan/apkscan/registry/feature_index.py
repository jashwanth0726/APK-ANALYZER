"""Mapping of API ids to (feature, technique, tier) and vice versa."""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from .loader import TIERS, Registries, TechniqueDef


class FeatureIndex:
    def __init__(self, registries: Registries) -> None:
        self.registries = registries
        self.api_to_techniques: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
        self.technique_tiers: dict[str, dict[str, list[str]]] = {}
        self.technique_api_ids: dict[str, set[str]] = {}
        for technique in registries.techniques.values():
            tiers = {tier: [] for tier in TIERS}
            for tier, api_id in technique.api_ids():
                tiers[tier].append(api_id)
                self.api_to_techniques[api_id].append(
                    (technique.feature_id, technique.technique_id, tier)
                )
            self.technique_tiers[technique.technique_id] = tiers
            self.technique_api_ids[technique.technique_id] = {
                api_id for ids in tiers.values() for api_id in ids
            }

    def tiers_for(self, technique_id: str) -> dict[str, list[str]]:
        return self.technique_tiers.get(technique_id, {tier: [] for tier in TIERS})

    def ids_for(self, technique_id: str, tier: str) -> list[str]:
        return self.tiers_for(technique_id).get(tier, [])

    def tier_of(self, technique_id: str, api_id: str) -> str | None:
        for tier, ids in self.tiers_for(technique_id).items():
            if api_id in ids:
                return tier
        return None

    def techniques_for_api(self, api_id: str) -> list[tuple[str, str, str]]:
        return self.api_to_techniques.get(api_id, [])

    def techniques(self) -> Iterable[TechniqueDef]:
        return self.registries.techniques.values()

    def clause_ids(self, technique_id: str, clause: dict) -> list[str]:
        """Resolve a clause's API ids, allowing ids outside the technique tiers.

        The registry intentionally references API000201 from F10_T01's ``any_of``
        even though it is not listed in that technique's ``apis`` block.  A
        clause that names ids is therefore looked up registry-wide; a clause
        without ids means "any id in this technique's tier".
        """
        explicit = [str(i) for i in clause.get("ids") or []]
        if explicit:
            return explicit
        src = str(clause.get("src") or "")
        if src.startswith("apis."):
            return self.ids_for(technique_id, src.split(".", 1)[1])
        return []
