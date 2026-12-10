"""Phase 9: generic rule evaluation over the loaded registry.

Evidence strength: only app-origin API hits, strong indicators, satisfied
manifest evidence and satisfied primitives can produce ``detected``.  Library
and unknown-origin hits are generic, and ``allow_generic_only_detection`` is
false in the registry.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..config import Config
from ..logging_util import get_logger
from ..models import (
    ApiHit,
    ClauseResult,
    EvidenceItem,
    FeatureResult,
    IndicatorHit,
    Location,
    ManifestEvidence,
    TechniqueResult,
)
from ..p4_mapping.mapping import PreliminaryMapping, TechniqueHits
from ..p5_manifest.manifest import ManifestInfo
from ..p6_indicators.indicators import IndicatorResult
from ..p7_args.args import ArgAnalysis
from ..p7_intent.intent import IntentResult, summarize_intent_types
from ..p7_uri.uri import ProviderAccessResult
from ..p8_primitives.primitives import PrimitiveResult
from ..p11_reach.reach import ReachResult
from ..registry.feature_index import FeatureIndex
from ..registry.loader import Registries, TechniqueDef
from ..registry.validator import topo_order

log = get_logger(__name__)

STATUS_RANK = {
    "not_detected": 0,
    "context_required": 1,
    "partial_evidence": 2,
    "detected": 3,
    "not_evaluated": -1,
}


@dataclass
class ClauseOutcome:
    clause: dict[str, Any]
    src: str
    satisfied: bool
    detail: str
    non_generic: int = 0
    generic: int = 0
    values: list[str] = field(default_factory=list)
    role: str = "required"
    types: list[str] = field(default_factory=list)
    label: str = ""

    def describe(self) -> str:
        mark = "PASS" if self.satisfied else "FAIL"
        return f"[{mark}] {self.label or self.src}: {self.detail}"


class Engine:
    def __init__(
        self,
        registries: Registries,
        feature_index: FeatureIndex,
        mapping: PreliminaryMapping,
        manifest: ManifestInfo,
        indicators: IndicatorResult,
        primitives: PrimitiveResult,
        arguments: ArgAnalysis,
        config: Config,
        payload_unresolved: bool = False,
        reachability: ReachResult | None = None,
        provider_access: ProviderAccessResult | None = None,
        intent_result: IntentResult | None = None,
    ) -> None:
        self.registries = registries
        self.feature_index = feature_index
        self.mapping = mapping
        self.manifest = manifest
        self.indicators = indicators
        self.primitives = primitives
        self.arguments = arguments
        self.config = config
        #: G: a packed/encrypted payload was not unpacked, so only the
        #: dropper-visible techniques (F35/F36/F37) are evaluated.
        self.payload_unresolved = payload_unresolved
        #: Phase 3.5 result.  ``None`` means the phase was disabled or never
        #: ran, in which case reachability never caps or demotes anything.
        self.reachability = reachability
        #: Phase 7b: resolved content-provider sink calls.  ``None`` means the
        #: phase did not run, in which case provider_access clauses simply have
        #: no evidence (never a false negative invented as a status).
        self.provider_access = provider_access
        #: Phase 7c: resolved intent sink calls.  ``None`` means the phase did
        #: not run; an intent clause then has no evidence.
        self.intent_result = intent_result
        self.results: dict[str, TechniqueResult] = {}

    # -- evidence access ---------------------------------------------------
    def _technique_hits(self, technique_id: str) -> TechniqueHits:
        return self.mapping.techniques.get(technique_id, TechniqueHits())

    @staticmethod
    def _is_non_generic(hit: ApiHit, tier: str) -> bool:
        """True only for app-origin hits reachable from an APP entry (FIX 3).

        A hit in the technique's ``generic`` tier is generic evidence even
        when its origin is ``app``, and a library-origin hit is generic for
        every tier.  A hit reached only from a library manifest component is
        ``library_driven``: app code exists, but no app entry point can drive
        it, so it is library evidence too.  None may reach ``detected`` alone.
        """
        # With a call graph only a method an APP root reaches is capability
        # evidence.  ``possibly_reachable`` (a heuristic root such as an
        # ordinary ``onCreate``) and ``library_driven`` are not (A1/A3).
        return (
            hit.origin == "app"
            and hit.reach_class in ("", "app_reachable")
            and tier not in ("generic", "dead_code")
        )

    def _hits_for_ids(
        self, technique_id: str, ids: list[str], tier: str = "primary"
    ) -> tuple[list[ApiHit], int, int]:
        wanted = set(ids)
        bucket = self._technique_hits(technique_id)
        non_generic: dict[str, ApiHit] = {}
        generic: dict[str, ApiHit] = {}

        def consider(hit: ApiHit, hit_tier: str) -> None:
            if hit.api_id not in wanted or hit.reachable_from_entry is False:
                # Dead code is never evidence, whichever bucket carries it.
                return
            if self._is_non_generic(hit, hit_tier):
                non_generic.setdefault(hit.api_id, hit)
            else:
                generic.setdefault(hit.api_id, hit)

        for hit_tier, hits in bucket.tiers.items():
            for hit in hits:
                consider(hit, hit_tier)
        for api_id in wanted:
            # ``by_api`` is a fallback for ids no tier bucket carries; when a
            # hit only exists there, the clause's own tier decides.
            for hit in self.mapping.by_api.get(api_id, []):
                consider(hit, tier)
        return (
            list(non_generic.values()),
            len(non_generic),
            len(set(generic) - set(non_generic)),
        )

    def _tier_hits(self, technique_id: str, tier: str) -> tuple[list[ApiHit], int, int]:
        bucket = self._technique_hits(technique_id)
        hits = bucket.tiers.get(tier, [])
        non_generic: dict[str, ApiHit] = {}
        generic: dict[str, ApiHit] = {}
        for hit in hits:
            if hit.reachable_from_entry is False:
                continue
            if self._is_non_generic(hit, tier):
                non_generic.setdefault(hit.api_id, hit)
            else:
                generic.setdefault(hit.api_id, hit)
        return list(non_generic.values()), len(non_generic), len(set(generic) - set(non_generic))

    def _clause_ids(self, technique: TechniqueDef, clause: dict[str, Any]) -> list[str]:
        return self.feature_index.clause_ids(technique.technique_id, clause)

    def _pair_hits(self, technique_id: str, ids: list[str]) -> list[ApiHit]:
        """Every app-origin call site of ``ids`` (not one hit per API id)."""
        wanted = set(ids)
        bucket = self._technique_hits(technique_id)
        hits: list[ApiHit] = []
        for tier, tier_hits in bucket.tiers.items():
            for hit in tier_hits:
                if hit.api_id in wanted and self._is_non_generic(hit, tier):
                    hits.append(hit)
        return sorted(hits, key=lambda hit: (hit.location.smali_file, hit.location.line))

    # -- clause evaluation -------------------------------------------------
    def _eval_clause(self, technique: TechniqueDef, clause: dict[str, Any]) -> ClauseOutcome:
        src = str(clause.get("src") or "")
        minimum = int(clause.get("min") or 1)
        if src.startswith("apis."):
            ids = self._clause_ids(technique, clause)
            tier = src.split(".", 1)[1]
            if not ids and tier != "generic":
                # Round 6 demoted a technique's only APIs to the generic tier
                # while leaving the rule's tier clause in place.  Evaluate the
                # demoted ids so the technique is context_required rather than
                # silently not_detected; generic hits still count as generic.
                ids = list(technique.apis.get("generic") or [])
            hits, capability, generic = self._hits_for_ids(
                technique.technique_id, ids, tier
            )
            if not ids:
                return ClauseOutcome(clause, src, False, "no API ids in clause")
            # The clause itself passes on app-origin hits in its own tier, as
            # before.  For ``apis.generic`` that count is generic evidence for
            # status derivation, never ``non_generic`` (FIX 3): a generic clause
            # can be a required precondition, but it can never be the evidence
            # that makes a technique ``detected``.
            generic_total = generic + (capability if tier == "generic" else 0)
            satisfied = (capability if tier != "generic" else generic_total) >= minimum
            non_generic = 0 if tier == "generic" else capability
            return ClauseOutcome(
                clause,
                src,
                satisfied,
                (
                    f"{capability} app-origin distinct API id(s) of {len(ids)} "
                    f"candidate(s), min {minimum} (generic {generic_total})"
                ),
                non_generic,
                generic_total,
                sorted({hit.api_id for hit in hits}),
            )
        if src == "indicators":
            types = [str(value) for value in clause.get("types") or []]
            hits = self._indicator_hits(technique.technique_id)
            if types:
                hits = [hit for hit in hits if hit.type in types]
            strong = {hit.value for hit in hits if hit.strength == "strong"}
            weak = {hit.value for hit in hits if hit.strength != "strong"}
            minimum = int(clause.get("min") or 1)
            satisfied = len(strong) >= minimum
            label = f"indicators[{','.join(types)}]" if types else ""
            return ClauseOutcome(
                clause,
                src,
                satisfied,
                f"{len(strong)} strong value(s), min {minimum} (weak {len(weak)})",
                len(strong),
                len(weak),
                sorted(strong),
                types=types,
                label=label,
            )
        if src == "indicator_set":
            set_id = str(clause.get("id") or "")
            ids = [str(value) for value in clause.get("ids") or []]
            hits = self.indicators.by_set.get(set_id, [])
            if ids:
                # ``ids`` is not used by v3.2; if a registry ever names the
                # accepted set members, filter without changing ``id``.
                hits = [hit for hit in hits if hit.set_id in ids or hit.value in ids]
            strong = {hit.value for hit in hits if hit.strength == "strong"}
            weak = {hit.value for hit in hits if hit.strength != "strong"}
            minimum = int(clause.get("min") or 1)
            satisfied = len(strong) >= minimum
            return ClauseOutcome(
                clause,
                src,
                satisfied,
                f"{set_id}: {len(strong)} strong value(s), min {minimum} (weak {len(weak)})",
                len(strong),
                len(weak),
                sorted(strong),
            )
        if src == "intent_destination":
            # The destination of the Intent that really reaches the sink decides
            # the technique.  A string constant with no sink, an unresolved
            # Intent, a partial ambiguity and the app's own components never
            # count.
            scope = str(clause.get("scope") or "")
            scopes = [scope] if scope else ["external_app", "system_capability", "system_settings"]
            set_id = str(clause.get("indicator_set") or "")
            actions: list[str] = []
            if set_id:
                definition = self.registries.indicator_sets.get(set_id) or {}
                actions = [str(value) for value in definition.get("values") or []]
            explicitness = str(clause.get("explicitness") or "")
            intent_types = self._intent_type_filter(clause)
            ussd = self._clause_ussd(clause)
            minimum = int(clause.get("min") or 1)
            rows = (
                self.intent_result.findings_for(
                    scopes, actions, explicitness, intent_types, ussd
                )
                if self.intent_result is not None
                else []
            )
            qualifying = [row for row in rows if self._intent_is_evidence(row)]
            contextual = [row for row in rows if row not in qualifying]
            return ClauseOutcome(
                clause,
                src,
                len(qualifying) >= minimum,
                (
                    f"{len(qualifying)} app-origin resolved intent destination(s) in "
                    f"{','.join(scopes)}"
                    + (f" with action in {set_id}" if set_id else "")
                    + (f" type {'/'.join(intent_types)}" if intent_types else "")
                    + (" with call-forwarding USSD data" if ussd else "")
                    + (f" ({explicitness})" if explicitness else "")
                    + f", min {minimum} (contextual {len(contextual)})"
                ),
                len(qualifying),
                len(contextual),
                sorted(
                    {
                        ":".join(
                            [
                                row.destination_label or row.destination_scope,
                                row.action or row.target_package or "-",
                                row.kind,
                            ]
                        )
                        for row in qualifying
                    }
                ),
            )
        if src == "provider_access":
            # Provider evidence is typed: the sink method decides the
            # operation, the resolved Uri decides the data.  A call with an
            # unresolved or non-app (library/unknown) Uri is context only.
            resource = str(clause.get("resource") or "")
            operations = [str(value) for value in clause.get("operations") or []]
            accepted = {
                str(value) for value in clause.get("resolution") or ["resolved", "partial"]
            }
            hits = (
                self.provider_access.for_resource(resource, operations)
                if self.provider_access is not None
                else []
            )
            qualifying = [
                hit
                for hit in hits
                if hit.resolution in accepted and self._provider_hit_is_evidence(hit)
            ]
            contextual = [hit for hit in hits if hit not in qualifying]
            return ClauseOutcome(
                clause,
                src,
                len(qualifying) >= minimum,
                (
                    f"{len(qualifying)} app-origin {resource} access(es) with a "
                    f"{'/'.join(accepted)} Uri, min {minimum} "
                    f"(contextual {len(contextual)})"
                ),
                len(qualifying),
                len(contextual),
                sorted(
                    {
                        f"{hit.sink_id}:{','.join(hit.authorities) or 'unresolved'}"
                        f":{hit.operation}:{hit.resolution}"
                        for hit in qualifying
                    }
                ),
            )
        if src == "api_pair_same_method":
            # A paired capability: one API obtains an object and another reads
            # its content in the *same method* (the actual content access, not
            # just the creation call).  An unpaired content getter is generic
            # evidence: the object can come from any path.
            obtain_tier = str(clause.get("obtain") or "primary")
            read_tier = str(clause.get("read") or "supporting")
            obtain_hits = self._pair_hits(
                technique.technique_id,
                self.feature_index.ids_for(technique.technique_id, obtain_tier),
            )
            read_hits = self._pair_hits(
                technique.technique_id,
                self.feature_index.ids_for(technique.technique_id, read_tier),
            )
            getters_by_method: dict[tuple[str, str], list[Any]] = {}
            for getter in read_hits:
                key = (
                    getter.location.smali_file or getter.calling_class,
                    getter.location.method,
                )
                getters_by_method.setdefault(key, []).append(getter)
            matched: list[tuple[Any, Any]] = []
            obtaining_methods: set[tuple[str, str]] = set()
            for obtain in obtain_hits:
                key = (
                    obtain.location.smali_file or obtain.calling_class,
                    obtain.location.method,
                )
                obtaining_methods.add(key)
                getters = getters_by_method.get(key) or []
                if getters:
                    matched.append((obtain, getters[0]))
            # A getter in a method that obtains the message is part of the pair;
            # only getters whose method never obtained anything are generic.
            unpaired = sum(
                1
                for getter in read_hits
                if (
                    getter.location.smali_file or getter.calling_class,
                    getter.location.method,
                )
                not in obtaining_methods
            )
            return ClauseOutcome(
                clause,
                src,
                len(matched) >= minimum,
                (
                    f"{len(matched)} method(s) both obtain and read the content, "
                    f"min {minimum} (unpaired content getters {unpaired})"
                ),
                len(matched),
                unpaired,
                [
                    f"{obtain.api_id}->{getter.api_id}@{obtain.location.method or '?'}"
                    for obtain, getter in matched
                ],
                label="api_pair_same_method",
            )
        if src == "primitive":
            primitive_id = str(clause.get("id") or "")
            primitive = self.primitives.get(primitive_id)
            required = int(clause.get("min_distinct") or primitive.get("min_distinct") or 1)
            distinct = int(primitive.get("distinct_count") or 0)
            satisfied = (
                primitive.get("status") == "satisfied"
                and distinct >= required
            )
            return ClauseOutcome(
                clause,
                src,
                satisfied,
                f"{primitive_id}: {primitive.get('status', 'missing')}, {distinct} distinct (min {required}), requires: {primitive.get('requires_detail', '')}",
                distinct,
            )
        if src == "manifest.permissions":
            # Same evidence objects the manifest evaluator produced, so the
            # engine and ``declared_unverified`` can never disagree: a shared
            # uid/privileged-permission entry also satisfies a permissions clause.
            evidence = [
                e
                for e in self.manifest.evidence.get(technique.technique_id, [])
                if e.kind in ("permission", "shared_uid_or_privileged_permission")
            ]
            required = [item for item in evidence if item.strength == "required"]
            pool = required or evidence
            satisfied = bool(pool) and all(item.satisfied for item in pool) and any(
                item.satisfied for item in pool
            )
            values = [value for item in pool if item.satisfied for value in item.values]
            return ClauseOutcome(
                clause,
                src,
                satisfied,
                (
                    f"{len(values)} permission/privileged value(s) satisfied"
                    if satisfied
                    else "required permissions missing"
                ),
                len(values),
                0,
                values,
            )
        if src in ("manifest.components", "manifest.accessibility_config"):
            kind = "component" if src.endswith("components") else "accessibility_config"
            evidence = [
                e for e in self.manifest.evidence.get(technique.technique_id, []) if e.kind == kind
            ]
            values = [value for item in evidence if item.satisfied for value in item.values]
            if (
                not evidence
                and kind == "component"
                and not (set(clause) - {"src", "min"})
            ):
                # A bare ``manifest.components`` clause with no component
                # evidence entry (F36_T02) means "the manifest declares a
                # component"; it must agree with launcher_absent evidence.
                values = [
                    str(component.get("name"))
                    for component in self.manifest.components
                    if component.get("name")
                ]
            satisfied = bool(values)
            return ClauseOutcome(
                clause,
                src,
                satisfied,
                f"{len(values)} {kind} match(es)" if satisfied else f"no {kind} match",
                len(values),
                0,
                values,
            )
        if src == "technique":
            ids = [str(value) for value in clause.get("ids") or []]
            detected = [
                technique_id
                for technique_id in ids
                if self.results.get(technique_id)
                and self.results[technique_id].status == "detected"
            ]
            satisfied = len(detected) >= minimum
            return ClauseOutcome(
                clause,
                src,
                satisfied,
                f"{len(detected)}/{len(ids)} prerequisite technique(s) detected, min {minimum}",
                len(detected),
                0,
                detected,
            )
        return ClauseOutcome(clause, src, False, f"unsupported clause src {src!r}")

    def _indicator_hits(self, technique_id: str) -> list[IndicatorHit]:
        return self.indicators.by_technique.get(technique_id, [])

    @staticmethod
    def _provider_hit_is_evidence(hit: Any) -> bool:
        """App-origin, not dead code, and reachable as far as the graph knows.

        The same rule ``_is_non_generic`` applies to API hits: library and
        unknown origins never carry capability, and ``possibly_reachable`` is a
        heuristic root rather than proof.
        """
        return (
            hit.origin == "app"
            and hit.reachable is not False
            and hit.reach_class in ("", "app_reachable")
        )

    @staticmethod
    def _intent_is_evidence(row: Any) -> bool:
        """An intent finding is capability evidence only from app code."""
        return bool(
            getattr(row, "is_finding", False)
            and getattr(row, "origin", "") == "app"
            and getattr(row, "reachable", None) is not False
            and getattr(row, "reach_class", "") in ("", "app_reachable")
        )

    @staticmethod
    def _intent_type_filter(clause: dict[str, Any]) -> list[str]:
        value = clause.get("intent_type")
        if not value:
            return []
        if isinstance(value, list):
            return [str(item) for item in value if str(item)]
        return [str(value)]

    @staticmethod
    def _clause_ussd(clause: dict[str, Any]) -> bool | None:
        if "ussd_forwarding" not in clause:
            return None
        return bool(clause.get("ussd_forwarding"))

    def _intent_clauses(self, technique: TechniqueDef) -> list[dict[str, Any]]:
        rule = technique.evidence_rule
        return [
            clause
            for key in ("all_of", "any_of")
            for clause in rule.get(key) or []
            if clause.get("src") == "intent_destination"
        ]

    def _intent_findings(self, technique: TechniqueDef) -> list[Any]:
        """Every intent finding relevant to this technique's clauses."""
        if self.intent_result is None:
            return []
        rows: list[Any] = []
        seen: set[int] = set()
        for clause in self._intent_clauses(technique):
            scope = str(clause.get("scope") or "")
            scopes = [scope] if scope else ["external_app", "system_capability", "system_settings"]
            set_id = str(clause.get("indicator_set") or "")
            actions: list[str] = []
            if set_id:
                definition = self.registries.indicator_sets.get(set_id) or {}
                actions = [str(value) for value in definition.get("values") or []]
            for row in self.intent_result.findings_for(
                scopes,
                actions,
                str(clause.get("explicitness") or ""),
                self._intent_type_filter(clause),
                self._clause_ussd(clause),
            ):
                if id(row) in seen:
                    continue
                seen.add(id(row))
                rows.append(row)
        return rows

    def _provider_clauses(self, technique: TechniqueDef) -> list[dict[str, Any]]:
        rule = technique.evidence_rule
        return [
            clause
            for key in ("all_of", "any_of")
            for clause in rule.get(key) or []
            if clause.get("src") == "provider_access"
        ]

    def _provider_hits(self, technique: TechniqueDef) -> list[Any]:
        """Every provider sink call relevant to this technique's clauses."""
        if self.provider_access is None:
            return []
        rows: list[Any] = []
        seen: set[int] = set()
        for clause in self._provider_clauses(technique):
            for hit in self.provider_access.for_resource(
                str(clause.get("resource") or ""),
                [str(value) for value in clause.get("operations") or []],
            ):
                if id(hit) in seen:
                    continue
                seen.add(id(hit))
                rows.append(hit)
        return rows

    # -- A3/C/E gates ------------------------------------------------------
    ACCESSIBILITY_PRIMITIVES = frozenset(
        {"PRIM_ACCESSIBILITY_READ", "PRIM_ACCESSIBILITY_ACT"}
    )
    DROPPER_VISIBLE = ("F35_", "F36_", "F37_")

    def _app_hits(self, technique_id: str) -> list[ApiHit]:
        bucket = self._technique_hits(technique_id)
        return [
            hit
            for hits in bucket.tiers.values()
            for hit in hits
            if hit.origin == "app"
            and hit.reachable_from_entry is not False
            and hit.reach_class in ("", "app_reachable")
        ]

    def _referenced_sets(self, technique: TechniqueDef) -> set[str]:
        rule = technique.evidence_rule
        return {
            str(clause.get("id"))
            for key in ("all_of", "any_of", "apis_corroboration")
            for clause in rule.get(key) or []
            if clause.get("src") == "indicator_set" and clause.get("id")
        }

    def _app_strong_indicators(self, technique: TechniqueDef) -> list[IndicatorHit]:
        """Strong indicator hits that come from app code, direct or by set."""
        hits = [
            hit
            for hit in self._indicator_hits(technique.technique_id)
            if hit.origin == "app" and hit.strength == "strong"
        ]
        for set_id in self._referenced_sets(technique):
            hits.extend(
                hit
                for hit in self.indicators.by_set.get(set_id, [])
                if hit.origin == "app" and hit.strength == "strong"
            )
        return hits

    def _requires_accessibility_service(self, technique: TechniqueDef) -> bool:
        rule = technique.evidence_rule
        for key in ("all_of", "any_of"):
            for clause in rule.get(key) or []:
                if (
                    clause.get("src") == "primitive"
                    and clause.get("id") in self.ACCESSIBILITY_PRIMITIVES
                ):
                    return True
        return any(
            "BIND_ACCESSIBILITY_SERVICE" in str(entry.get("permission") or "")
            for entry in technique.manifest_evidence
        )

    def _app_accessibility_service(self) -> dict[str, Any] | None:
        for service in self.manifest.accessibility_services:
            # Entries synthesised outside cli.py may not carry annotations;
            # default to accepting them so unit-level engines keep working.
            if service.get("app_origin", True) and service.get(
                "extends_accessibility_service", True
            ):
                return service
        return None

    def _missing_required_component(self, technique: TechniqueDef) -> str:
        """E: a required service/receiver permission with no declared component."""
        for entry in technique.manifest_evidence:
            if str(entry.get("strength") or "required") != "required":
                continue
            if str(entry.get("kind") or "") != "component":
                continue
            permission = str(entry.get("permission") or "")
            if not permission:
                continue
            declared = any(
                permission in (component.get("permission") or "")
                for component in self.manifest.components
            )
            if not declared:
                return permission
        return ""

    def _accessibility_text_events(self) -> bool:
        for service in self.manifest.accessibility_services:
            if not service.get("app_origin", True):
                continue
            names = set((service.get("config") or {}).get("event_type_names") or [])
            if names & {"typeViewTextChanged", "typeAllMask"}:
                return True
        return False

    def _target_package_evidence(self) -> bool:
        for set_id in ("IND_FINANCIAL_APP_PACKAGES", "IND_SECURITY_APP_PACKAGES"):
            if any(
                hit.origin == "app" and hit.strength == "strong"
                for hit in self.indicators.by_set.get(set_id, [])
            ):
                return True
        return False

    # -- rule evaluation ---------------------------------------------------
    def _evaluate_rule(self, technique: TechniqueDef) -> tuple[bool, list[ClauseOutcome]]:
        rule = technique.evidence_rule
        outcomes: list[ClauseOutcome] = []
        all_ok = True
        for clause in rule.get("all_of") or []:
            outcome = self._eval_clause(technique, clause)
            outcome.role = "required"
            outcomes.append(outcome)
            if not outcome.satisfied:
                all_ok = False
        any_of = rule.get("any_of") or []
        if any_of:
            any_outcomes = [self._eval_clause(technique, clause) for clause in any_of]
            for outcome in any_outcomes:
                outcome.role = "any_of"
            outcomes.extend(any_outcomes)
            if not any(outcome.satisfied for outcome in any_outcomes):
                all_ok = False
        total = sum(outcome.non_generic for outcome in outcomes if outcome.src.startswith("apis."))
        min_total = rule.get("min_distinct_total")
        if min_total is not None and total < int(min_total):
            all_ok = False
            outcomes.append(
                ClauseOutcome(
                    {"src": "min_distinct_total", "min": int(min_total)},
                    "min_distinct_total",
                    False,
                    f"{total} non-generic API id(s), need {min_total}",
                    total,
                    role="min_distinct_total",
                )
            )
        for clause in rule.get("apis_corroboration") or []:
            outcome = self._eval_clause(technique, clause)
            outcome.role = "corroboration"
            outcomes.append(outcome)
        return all_ok, outcomes

    # -- evidence basis ----------------------------------------------------
    @staticmethod
    def _evidence_basis(
        outcomes: list[ClauseOutcome],
    ) -> tuple[str, list[str], list[str]]:
        """Describe the clauses that actually satisfied the rule.

        Only required/any_of clauses decide the basis; ``apis_corroboration``
        and ``min_distinct_total`` are bookkeeping clauses, never evidence.
        """
        components: set[str] = set()
        confirming: set[str] = set()
        corroborating: set[str] = set()
        for outcome in outcomes:
            if outcome.role == "corroboration":
                if outcome.satisfied and outcome.src.startswith("apis."):
                    corroborating.update(outcome.values)
                continue
            if outcome.role not in ("required", "any_of") or not outcome.satisfied:
                continue
            if outcome.src.startswith("apis."):
                components.add(outcome.src.split(".", 1)[1])
                confirming.update(outcome.values)
            elif outcome.src in ("indicators", "indicator_set"):
                components.add("indicator")
            elif outcome.src.startswith("manifest."):
                components.add("manifest")
            elif outcome.src == "provider_access":
                components.add("provider_access")
            elif outcome.src == "intent_destination":
                components.add("intent_destination")
            elif outcome.src == "api_pair_same_method":
                components.add("primary")
            elif outcome.src == "primitive":
                components.add("primitive")
            elif outcome.src == "technique":
                components.add("technique")
        api_tiers = components & {"primary", "supporting", "contextual", "generic"}
        others = components - api_tiers
        basis = ""
        if not others:
            for tier in ("primary", "supporting", "contextual", "generic"):
                if tier in api_tiers:
                    basis = f"api_{tier}"
                    break
        elif others == {"indicator"} and not api_tiers:
            basis = "indicator_only"
        elif others == {"manifest"} and not api_tiers:
            basis = "manifest_only"
        elif others == {"primitive"} and not api_tiers:
            basis = "primitive"
        elif others == {"technique"} and not api_tiers:
            basis = "technique_chain"
        elif others == {"provider_access"} and not api_tiers:
            basis = "provider_access"
        elif others == {"intent_destination"} and not api_tiers:
            basis = "intent_destination"
        elif others == {"indicator"} and api_tiers:
            basis = "indicator_plus_api"
        elif components:
            basis = "mixed"
        return basis, sorted(confirming), sorted(corroborating)

    # -- status ------------------------------------------------------------
    def _layer_available(self, technique: TechniqueDef) -> tuple[bool, str]:
        rule_srcs = {
            str(clause.get("src"))
            for key in ("all_of", "any_of")
            for clause in technique.evidence_rule.get(key) or []
        }
        needs_manifest = technique.detection_layer in ("manifest_only", "api+manifest") or any(
            src.startswith("manifest.") for src in rule_srcs
        )
        if technique.detection_layer == "manifest_only" and not self.manifest.available:
            return False, "manifest layer unavailable"
        if needs_manifest and not self.manifest.available and any(
            src.startswith("manifest.") for src in rule_srcs
        ):
            return False, "rule needs manifest evidence but the manifest is unavailable"
        return True, ""

    def _required_manifest_ok(self, technique: TechniqueDef) -> tuple[bool, list[str]]:
        missing = [
            item.detail
            for item in self.manifest.evidence.get(technique.technique_id, [])
            if item.strength == "required" and not item.satisfied
        ]
        return not missing, missing

    @staticmethod
    def _rule_ok_ignoring(
        outcomes: list[ClauseOutcome],
        *,
        permissions: bool = False,
        manifest: bool = False,
    ) -> bool:
        """True when the rule holds with some clauses treated as satisfied.

        E1 uses ``permissions=True``: a missing runtime permission must not
        promote a technique that is still missing its API/indicator evidence.
        E2 uses ``manifest=True``: manifest declarations are not behavioral
        evidence, so ``partial_evidence`` needs the rest of the rule to hold.
        """

        def ignored(outcome: ClauseOutcome) -> bool:
            if permissions and outcome.src == "manifest.permissions":
                return True
            if manifest and outcome.src.startswith("manifest."):
                return True
            return False

        for outcome in outcomes:
            if outcome.role == "required" and not ignored(outcome) and not outcome.satisfied:
                return False
            if outcome.role == "min_distinct_total" and not outcome.satisfied:
                return False
        alternatives = [
            outcome
            for outcome in outcomes
            if outcome.role == "any_of" and not ignored(outcome)
        ]
        if alternatives and not any(outcome.satisfied for outcome in alternatives):
            return False
        return True

    def evaluate_technique(self, technique: TechniqueDef) -> TechniqueResult:
        result = TechniqueResult(
            technique_id=technique.technique_id,
            feature_id=technique.feature_id,
            technique_name=technique.name,
            status="not_detected",
            severity=technique.severity,
            confidence=float(technique.data.get("confidence_weight") or 0.0),
            manifest=[
                item.model_copy(update={"technique_id": technique.technique_id})
                for item in self.manifest.evidence.get(technique.technique_id, [])
            ],
        )
        available, unavailable_reason = self._layer_available(technique)
        if not available:
            result.status = "not_evaluated"
            result.reasons.append(unavailable_reason)
            return result

        rule_ok, outcomes = self._evaluate_rule(technique)
        result.reasons.extend(outcome.describe() for outcome in outcomes)
        # ``apis_corroboration`` clauses and generic-tier hits are generic
        # evidence only; they can never make a technique ``detected`` (FIX 3).
        # A satisfied ``technique`` clause is real evidence: the prerequisite
        # was detected, so a chain rule (e.g. boot + foreground service) can
        # reach ``detected``.
        non_generic = sum(
            outcome.non_generic
            for outcome in outcomes
            if outcome.role in ("required", "any_of")
            and outcome.src.startswith(
                (
                    "apis.",
                    "indicators",
                    "indicator_set",
                    "primitive",
                    "manifest.",
                    "technique",
                    "provider_access",
                    "intent_destination",
                    "api_pair_same_method",
                )
            )
        )
        generic = sum(outcome.generic for outcome in outcomes)
        # E2: manifest declarations (a permission or a component) prove what
        # the app *asks for*, not what it *does*.  They may still satisfy a
        # rule and raise confidence, but they cannot make a technique partial
        # on their own.  Only behavioral evidence (API, indicator, primitive,
        # technique chain) can.
        behavioral_non_generic = sum(
            outcome.non_generic
            for outcome in outcomes
            if outcome.role in ("required", "any_of")
            and not outcome.src.startswith("manifest.")
        )
        required_ok, missing = self._required_manifest_ok(technique)
        if missing:
            result.reasons.append("[FAIL] required manifest evidence: " + "; ".join(missing))

        corroboration = [
            outcome
            for outcome in outcomes
            if outcome.src in {"apis.generic"} and outcome.clause.get("_corroboration")
        ]
        # apis_corroboration clauses are optional: flag only.
        rule_corroboration = technique.evidence_rule.get("apis_corroboration") or []
        if rule_corroboration:
            corroborated = any(
                self._eval_clause(technique, clause).satisfied for clause in rule_corroboration
            )
            result.corroborated = corroborated
            result.reasons.append(
                f"[{'PASS' if corroborated else 'FAIL'}] optional apis_corroboration "
                "(never required for detected)"
            )
            if corroborated and result.confidence is not None:
                result.confidence = min(1.0, result.confidence + 0.1)

        layer = technique.detection_layer
        bucket = self._technique_hits(technique.technique_id)
        app_tiers = {
            tier
            for tier, hits in bucket.tiers.items()
            if any(hit.origin == "app" for hit in hits)
        }
        arg_status = self.arguments.constraint_status.get(technique.technique_id)
        arg_gate_status = str(technique.data.get("arg_gate_status") or "")
        arg_gate_satisfied = (
            arg_gate_status == "context_required" and arg_status == "satisfied"
        )
        if rule_ok and required_ok and non_generic > 0:
            status = "detected"
            if layer == "supporting_only":
                status = "partial_evidence"
                result.reasons.append(
                    "[CAP] detection_layer supporting_only cannot reach detected"
                )
        elif behavioral_non_generic > 0 and (
            not any(
                outcome.src.startswith("apis.")
                and outcome.role in ("required", "any_of")
                for outcome in outcomes
            )
            or self._rule_ok_ignoring(outcomes, manifest=True)
        ):
            # Behavioral evidence is present.  When the rule has API clauses,
            # those must otherwise hold and only manifest declarations may be
            # missing (E2); an indicator-backed rule (no API clause) is partial
            # as soon as one of its indicators is present.
            status = "partial_evidence"
        elif rule_ok and layer == "supporting_only":
            status = "partial_evidence"
        elif generic > 0 or result.corroborated:
            status = "context_required"
        else:
            status = "not_detected"

        # B: a technique needs a primary/supporting app-origin API, or required
        # manifest/indicator evidence.  Contextual+generic evidence alone caps
        # at context_required, and library/unknown origins never get here at all
        # because mapping already demoted them to the generic tier.
        non_api_confirmed = any(
            outcome.satisfied
            and outcome.role in ("required", "any_of")
            and not outcome.src.startswith("apis.")
            for outcome in outcomes
        )
        if (
            status == "detected"
            and app_tiers
            and app_tiers <= {"contextual"}
            and not non_api_confirmed
            and not arg_gate_satisfied
        ):
            status = "context_required"
            result.cap_reason = "contextual_only"
            result.reasons.append(
                "[CAP] only contextual app-origin API evidence; a primary or "
                "supporting API (or required manifest/indicator evidence) is "
                "required for detected"
            )

        # Reachability (phase 3.5): ``detected`` needs app-origin evidence in a
        # method an entry point can actually reach.  Unreachable hits never
        # leave the dead_code bucket; when reachability itself is unknown the
        # strongest honest status is partial_evidence.
        app_capability_hits = [
            hit
            for tier, tier_hits in bucket.tiers.items()
            if tier not in ("generic", "dead_code")
            for hit in tier_hits
            if hit.origin == "app"
        ]
        if (
            status == "detected"
            and self.reachability is not None
            and self.reachability.enabled
            and app_capability_hits
            and not any(
                hit.reachable_from_entry is True for hit in app_capability_hits
            )
            and any(
                hit.reachable_from_entry is None for hit in app_capability_hits
            )
        ):
            status = "partial_evidence"
            result.cap_reason = "reachability_unknown"
            result.reasons.append(
                "[CAP] reachability_unknown: app-origin API evidence exists, but "
                "no entry point could be resolved to it"
            )

        # A3/B1: name the reason when a partial technique's app evidence is not
        # app-reachable.  ``possibly_reachable`` is a heuristic root, and
        # ``None`` means the graph could not decide -- neither is dead code.
        if (
            self.reachability is not None
            and self.reachability.enabled
            and status in ("detected", "partial_evidence")
            and app_capability_hits
            and not any(
                hit.reachable_from_entry is True
                and hit.reach_class == "app_reachable"
                for hit in app_capability_hits
            )
        ):
            if any(
                hit.reach_class == "possibly_reachable" for hit in app_capability_hits
            ):
                result.cap_reason = result.cap_reason or "reachability_possibly_reachable"
            elif any(
                hit.reachable_from_entry is None for hit in app_capability_hits
            ):
                result.cap_reason = result.cap_reason or "reachability_unknown"
            elif all(
                hit.reachable_from_entry is False for hit in app_capability_hits
            ):
                result.cap_reason = result.cap_reason or "dead_code_only"

        missing_evidence = [
            item
            for item in self.manifest.evidence.get(technique.technique_id, [])
            if item.strength == "required" and not item.satisfied
        ]
        # E1: a missing required runtime permission is reported, never used to
        # change a status.  The old gate promoted partial_evidence to detected
        # whenever a strong indicator existed, which could promote a technique
        # whose API/indicator rule was still unsatisfied.  Behavioural evidence
        # alone decides detected vs partial; the analyst sees the declaration
        # gap through permission_missing.
        missing_permissions = [
            item for item in missing_evidence if item.kind == "permission"
        ]
        if missing_permissions and status in ("detected", "partial_evidence"):
            result.permission_missing = True
            result.reasons.append(
                "[INFO] required runtime permission(s) not declared ("
                + "; ".join(item.detail for item in missing_permissions)
                + "); permission_missing=true, status unchanged"
            )

        # Provider access: an app-origin ContentResolver call whose Uri could
        # not be resolved is context for the provider techniques it could
        # belong to -- never a detection.
        if status == "not_detected" and self.provider_access is not None:
            for clause in self._provider_clauses(technique):
                operations = [str(value) for value in clause.get("operations") or []]
                unresolved = [
                    hit
                    for hit in self.provider_access.unresolved_for(operations)
                    if hit.origin == "app" and hit.reachable is not False
                ]
                if not unresolved:
                    continue
                locations = ", ".join(
                    sorted({f"{hit.caller_class}->{hit.caller_method}" for hit in unresolved})[:3]
                )
                status = "context_required"
                result.cap_reason = "provider_uri_unresolved"
                result.reasons.append(
                    "[GATE] ContentResolver call with unresolved URI ("
                    f"{', '.join(sorted({hit.sink_id for hit in unresolved}))} in "
                    f"{locations}): the data touched cannot be decided, context_required"
                )
                break

        # FIX 4: only *required* manifest evidence may lift the loader cap.
        # Corroborating permissions (e.g. storage access) never do, and library
        # hits are not capability evidence at all.
        capability_hits = [
            hit
            for tier, tier_hits in bucket.tiers.items()
            if tier != "generic"
            for hit in tier_hits
            if hit.origin == "app"
        ]
        required_manifest = any(
            item.strength == "required" and item.satisfied
            for item in self.manifest.evidence.get(technique.technique_id, [])
        )
        if (
            status == "detected"
            and capability_hits
            and all(hit.loader_context for hit in capability_hits)
            and not required_manifest
        ):
            status = "partial_evidence"
            result.loader_context_capped = True
            result.reasons.append(
                "[CAP] evidence only from loader/unpacker classes "
                "(corroborating permissions do not lift this cap)"
            )

        # E: manifest-required components and capability preconditions.
        if status not in ("not_detected", "not_evaluated") and self.manifest.available:
            if (
                self._requires_accessibility_service(technique)
                and self._app_accessibility_service() is None
            ):
                status = "not_detected"
                result.cap_reason = "no_accessibility_service"
                result.reasons.append(
                    "[GATE] no app-origin AccessibilityService declared with "
                    "BIND_ACCESSIBILITY_SERVICE; accessibility APIs in androidx "
                    "or other library classes are not evidence"
                )
            missing_component = self._missing_required_component(technique)
            if missing_component:
                status = "not_detected"
                result.cap_reason = "required_component_missing"
                result.reasons.append(
                    f"[GATE] no manifest component declares {missing_component}"
                )
            if technique.technique_id == "F25_T02":
                overlay_ids = set(
                    (self.registries.primitives.get("PRIM_OVERLAY_WINDOW") or {}).get(
                        "apis"
                    )
                    or []
                )
                app_overlay = any(
                    hit.api_id in overlay_ids for hit in self._app_hits(technique.technique_id)
                )
                permission = "android.permission.SYSTEM_ALERT_WINDOW" in set(
                    self.manifest.permissions
                )
                if not (permission and app_overlay):
                    status = "context_required"
                    result.cap_reason = "overlay_permission_or_api_missing"
                    result.reasons.append(
                        "[GATE] F25 needs SYSTEM_ALERT_WINDOW and app-origin "
                        "TYPE_APPLICATION_OVERLAY/TYPE_PHONE window creation; the "
                        "permission alone (or library-only overlay code) is not detected"
                    )
            if technique.technique_id.startswith("F26_"):
                ime = any(
                    "BIND_INPUT_METHOD" in (component.get("permission") or "")
                    for component in self.manifest.components
                )
                if not (ime or self._accessibility_text_events()):
                    status = "context_required"
                    result.cap_reason = "no_keylogging_source"
                    result.reasons.append(
                        "[GATE] F26 needs accessibility typeViewTextChanged "
                        "handling or a custom IME; generic text APIs are not keylogging"
                    )
            if technique.technique_id == "F29_T01":
                overlay_primitive = self.primitives.get("PRIM_OVERLAY_WINDOW") or {}
                has_form = overlay_primitive.get("status") == "satisfied" or bool(
                    self.indicators.by_set.get("IND_WEBVIEW_FAKE_FORM")
                )
                if not (has_form and self._target_package_evidence()):
                    status = "not_detected"
                    result.cap_reason = "no_target_package_list"
                    result.reasons.append(
                        "[GATE] F29 needs an overlay or WebView form plus a "
                        "target-package check against a known list; "
                        "getRunningAppProcesses alone is not phishing"
                    )

        if technique.max_status:
            cap = technique.max_status
            if STATUS_RANK.get(status, 0) > STATUS_RANK.get(cap, 3):
                result.reasons.append(f"[CAP] max_status={cap} lowers {status}")
                result.cap_reason = result.cap_reason or f"max_status:{cap}"
                status = cap

        if technique.requires_arg_tracking:
            constraint_status = self.arguments.constraint_status.get(technique.technique_id)
            if arg_gate_status == "context_required":
                # D: an unresolved state/target/flags argument is context, not
                # partial; a violated one (wrong state, not DONT_KILL_APP, not
                # the app's own launcher) is no evidence at all.
                if constraint_status == "violated":
                    status = "not_detected"
                    result.cap_reason = "arg_gate_violated"
                    result.reasons.append(
                        "[GATE] argument constraint violated (state must be "
                        "COMPONENT_ENABLED_STATE_DISABLED=2 with DONT_KILL_APP)"
                    )
                elif constraint_status != "satisfied":
                    if STATUS_RANK.get(status, 0) > STATUS_RANK.get(
                        "context_required", 0
                    ):
                        status = "context_required"
                    result.arg_gate_unresolved = True
                    result.cap_reason = result.cap_reason or "arg_gate_unresolved"
                    result.reasons.append(
                        "[GATE] argument gate unresolved (state/flags/launcher "
                        "target); context_required, not partial"
                    )
            elif constraint_status == "violated":
                result.arg_gate_unresolved = False
                if status == "detected":
                    status = "partial_evidence"
                result.reasons.append(
                    "[GATE] argument constraint violated; manual review required"
                )
            elif constraint_status in (None, "unresolved"):
                if constraint_status is None and technique.technique_id not in self.arguments.constraint_details:
                    result.reasons.append("[GATE] no constant argument could be analyzed")
                if status == "detected":
                    status = "partial_evidence"
                    result.arg_gate_unresolved = True
                    result.reasons.append(
                        "[GATE] argument gate unresolved; downgraded to partial_evidence "
                        "and flagged for manual review"
                    )

        if technique.exclusive_with:
            suppressed = [
                other
                for other in technique.exclusive_with
                if self.results.get(other) and self.results[other].status == "detected"
            ]
            if suppressed:
                result.suppressed_by = suppressed
                result.reasons.append(
                    "[SUPPRESS] exclusive_with detected: " + ", ".join(suppressed)
                )
                status = "not_detected"

        basis, confirming, corroborating = self._evidence_basis(outcomes)
        result.clause_results = [
            ClauseResult(
                src=outcome.src,
                satisfied=outcome.satisfied,
                detail=outcome.detail,
                evidence=list(outcome.values),
                role=outcome.role,
                types=list(outcome.types),
            )
            for outcome in outcomes
        ]
        result.evidence_basis = basis
        result.confirming_apis = confirming
        result.corroborating_apis = corroborating
        result.evidence_origin_summary = self._evidence_origin_summary(technique)
        result.fields_read = self._fields_read(technique)
        result.status = status  # type: ignore[assignment]
        result.evidence = self._collect_evidence(technique, outcomes)
        result.provider_access = [
            hit.model_dump() for hit in self._provider_hits(technique)[:20]
        ]
        intent_rows = self._intent_findings(technique)
        result.intent_findings = [row.model_dump() for row in intent_rows[:20]]
        if self._intent_clauses(technique) and self.intent_result is not None:
            # The type summary counts what the rows show; one extra line counts
            # the Intents the resolver could not follow (never evidence).
            result.intent_summary = summarize_intent_types(intent_rows)
            result.intent_internal = [
                finding.model_dump()
                for finding in self.intent_result.findings
                if not finding.is_finding and finding.intent_type == "internal"
            ][:20]
            unresolved = self.intent_result.unresolved_count()
            result.intent_unresolved = unresolved
            if unresolved and result.status == "not_detected":
                result.reasons.append(
                    f"[INFO] {unresolved} intents could not be resolved; an "
                    "unresolved intent never detects a technique"
                )
        result.library_evidence = self._library_evidence(technique)
        result.dead_code_evidence = self._dead_code_evidence(technique)
        return result

    def _evidence_origin_summary(self, technique: TechniqueDef) -> str:
        """``app``, ``library_only`` or ``mixed`` for the technique's evidence.

        Renamed-library roots, native strings and asset names all count as
        non-app evidence; only a technique with no evidence at all is reported
        as ``app`` by default (FIX 5).
        """
        origins: set[str] = set()
        bucket = self._technique_hits(technique.technique_id)
        for tier, hits in bucket.tiers.items():
            if tier == "dead_code":
                # Dead code is not evidence that anything runs.
                continue
            for hit in hits:
                origins.add(hit.origin)
        for hit in self._indicator_hits(technique.technique_id):
            origins.add(hit.origin)
        for hit in self._provider_hits(technique):
            origins.add(hit.origin)
        non_app = origins - {"app"}
        if not origins or not non_app:
            return "app"
        if "app" in origins:
            return "mixed"
        return "library_only"

    @staticmethod
    def _uses_api_clauses(technique: TechniqueDef) -> bool:
        """True when the rule rests on API tiers (so API rows are evidence).

        A technique whose rule is decided by intent destinations or provider
        access does not list its incidental ``startActivity`` / provider hits
        as evidence: a bare start call is not what the technique means.
        """
        rule = technique.evidence_rule
        for key in ("all_of", "any_of", "apis_corroboration"):
            for clause in rule.get(key) or []:
                if str(clause.get("src") or "").startswith("apis"):
                    return True
        return False

    @staticmethod
    def _is_paired_technique(technique: TechniqueDef) -> bool:
        return any(
            str(clause.get("src")) == "api_pair_same_method"
            for key in ("all_of", "any_of")
            for clause in technique.evidence_rule.get(key) or []
        )

    def _fields_read(self, technique: TechniqueDef) -> list[str]:
        """"Fields read": sender / body / timestamp, in call order."""
        roles = {
            str(key): str(value)
            for key, value in (technique.data.get("field_roles") or {}).items()
        }
        if not roles:
            return []
        order: list[str] = []
        for hit in self._pair_hits(technique.technique_id, list(roles)):
            role = roles.get(hit.api_id)
            if role and role not in order:
                order.append(role)
        return order

    def _collect_evidence(
        self, technique: TechniqueDef, outcomes: list[ClauseOutcome]
    ) -> list[EvidenceItem]:
        """I: every detected/partial technique reports origin, API, class,
        method and line for the evidence behind its status."""
        items: list[EvidenceItem] = []
        bucket = self._technique_hits(technique.technique_id)
        if self._is_paired_technique(technique):
            # A paired technique's evidence is every call site in call order:
            # the app obtains the message and then reads its content.
            ordered = sorted(
                (
                    (tier, hit)
                    for tier, hits in bucket.tiers.items()
                    if tier != "dead_code"
                    for hit in hits
                    if hit.origin == "app"
                ),
                key=lambda pair: (pair[1].location.smali_file, pair[1].location.line),
            )
            seen: set[tuple[str, str, int]] = set()
            for tier, hit in ordered:
                key = (hit.api_id, hit.location.smali_file, hit.location.line)
                if key in seen:
                    continue
                seen.add(key)
                items.append(
                    EvidenceItem(
                        kind=f"api.{tier}",
                        detail=f"{hit.api_id} {hit.match_type}",
                        location=hit.location,
                        origin=hit.origin,
                        api_id=hit.api_id,
                        class_name=hit.calling_class,
                        method=hit.location.method,
                        caller_method=hit.location.method,
                        line=hit.location.line,
                        reachable=hit.reachable_from_entry,
                        reach_entry=hit.reach_entry,
                        reach_path=hit.reach_path,
                        reach_class=hit.reach_class,
                        reach_intent_frame=hit.reach_intent_frame,
                        dex_source=(hit.location.source if hit.location.source not in ("", "dex") else "base"),
                    )
                )
            bucket = self._technique_hits(technique.technique_id)
        skip_tiers = self._is_paired_technique(technique) or not self._uses_api_clauses(
            technique
        )
        for tier, hits in ({} if skip_tiers else bucket.tiers).items():
            if tier == "dead_code":
                continue
            for hit in hits[:10]:
                if hit.origin != "app":
                    continue
                items.append(
                    EvidenceItem(
                        kind=f"api.{tier}",
                        detail=f"{hit.api_id} {hit.match_type}",
                        location=hit.location,
                        origin=hit.origin,
                        api_id=hit.api_id,
                        class_name=hit.calling_class,
                        method=hit.location.method,
                        caller_method=hit.location.method,
                        line=hit.location.line,
                        reachable=hit.reachable_from_entry,
                        reach_entry=hit.reach_entry,
                        reach_path=hit.reach_path,
                        reach_class=hit.reach_class,
                        reach_intent_frame=hit.reach_intent_frame,
                        dex_source=(hit.location.source if hit.location.source not in ("", "dex") else "base"),
                    )
                )
                break
        for hit in self._indicator_hits(technique.technique_id)[:5]:
            items.append(
                EvidenceItem(
                    kind="indicator",
                    detail=f"{hit.value} ({hit.strength})",
                    location=hit.location,
                    origin=hit.origin,
                    class_name=hit.location.class_name,
                    method=hit.location.method,
                    caller_method=hit.location.method,
                    line=hit.location.line,
                )
            )
        for hit in self._provider_hits(technique)[:6]:
            # ``location``/``line`` stay the sink call (report.json
            # compatibility); the HTML links the feature line first and shows
            # the sink call as the second, smaller link.
            items.append(
                EvidenceItem(
                    kind="provider_access",
                    detail=(
                        f"{hit.sink_id} {hit.operation} "
                        f"{','.join(hit.authorities) or '<unresolved>'} "
                        f"({','.join(hit.resources) or 'none'}, {hit.resolution})"
                    ),
                    location=Location(
                        dex="",
                        class_name=hit.caller_class,
                        method=hit.caller_method,
                        descriptor=hit.descriptor,
                        offset=hit.offset,
                        smali_file=hit.smali_file,
                        line=hit.line,
                    ),
                    origin=hit.origin,
                    class_name=hit.caller_class,
                    method=hit.caller_method,
                    caller_method=hit.caller_method,
                    line=hit.line,
                    dex_source=(
                        hit.dex_source
                        or (
                            hit.sink_location.source
                            if hit.sink_location is not None
                            else ""
                        )
                        or "base"
                    ),
                    reachable=hit.reachable,
                    reach_entry=hit.reach_entry,
                    reach_class=hit.reach_class,
                    feature_location=hit.feature_location,
                    sink_location=hit.sink_location,
                    feature_shows=hit.feature_shows,
                    feature_parts=list(hit.origin_parts),
                    feature_origin=hit.origin_state,
                )
            )
        for item in self.manifest.evidence.get(technique.technique_id, []):
            if item.satisfied:
                items.append(EvidenceItem(kind=f"manifest.{item.kind}", detail=item.detail))
        for outcome in outcomes:
            if outcome.satisfied and outcome.src == "primitive":
                items.append(EvidenceItem(kind="primitive", detail=outcome.detail))
        return items

    def _dead_code_evidence(self, technique: TechniqueDef) -> list[dict[str, Any]]:
        """App-origin hits in methods no entry point reaches (phase 3.5).

        Reported separately and never counted as capability: dead code proves
        the bytes exist, not that the app can execute them.
        """
        bucket = self._technique_hits(technique.technique_id)
        rows: list[dict[str, Any]] = []
        for hit in bucket.tiers.get("dead_code", []):
            rows.append(
                {
                    "kind": "api.dead_code",
                    "technique_id": technique.technique_id,
                    "api_id": hit.api_id,
                    "origin": hit.origin,
                    "origin_reason": hit.origin_reason,
                    "class": hit.calling_class,
                    "method": hit.location.method,
                    "line": hit.location.line,
                    "smali_file": hit.location.smali_file,
                    "reachable": False,
                    "reach_class": "unreachable",
                    "reach_entry": hit.reach_entry,
                    "reach_path": hit.reach_path,
                    "reach_intent_frame": hit.reach_intent_frame,
                }
            )
        return rows[:40]

    def _library_evidence(self, technique: TechniqueDef) -> list[dict[str, Any]]:
        """A3: non-app hits are reported separately, never as capability."""
        rows: list[dict[str, Any]] = []
        bucket = self._technique_hits(technique.technique_id)
        for tier, hits in bucket.tiers.items():
            for hit in hits:
                if hit.origin == "app" and hit.reach_class in (
                    "",
                    "app_reachable",
                ):
                    continue
                rows.append(
                    {
                        "kind": f"api.{tier}",
                        "technique_id": technique.technique_id,
                        "api_id": hit.api_id,
                        "origin": hit.origin,
                        "origin_reason": hit.origin_reason,
                        "class": hit.calling_class,
                        "method": hit.location.method,
                        "line": hit.location.line,
                        "smali_file": hit.location.smali_file,
                        "reachable": hit.reachable_from_entry,
                        "reach_class": hit.reach_class,
                        "reach_entry": hit.reach_entry,
                        "reach_path": hit.reach_path,
                        "reach_intent_frame": hit.reach_intent_frame,
                    }
                )
        for hit in self._indicator_hits(technique.technique_id):
            if hit.origin == "app":
                continue
            rows.append(
                {
                    "kind": "indicator",
                    "api_id": "",
                    "value": hit.value,
                    "origin": hit.origin,
                    "origin_reason": hit.origin_reason,
                    "class": hit.location.class_name,
                    "method": hit.location.method,
                    "line": hit.location.line,
                    "smali_file": hit.location.smali_file,
                }
            )
        return rows[:40]

    def _related_hits(self, technique: TechniqueDef) -> list[ApiHit]:
        if not self._uses_api_clauses(technique):
            return []
        bucket = self._technique_hits(technique.technique_id)
        hits: list[ApiHit] = []
        for tier, tier_hits in bucket.tiers.items():
            # Dead code has its own evidence list; repeating it in the API
            # table would report the same hit twice.
            if tier == "dead_code":
                continue
            hits.extend(tier_hits)
        rule_ids = {
            str(api_id)
            for key in ("all_of", "any_of")
            for clause in technique.evidence_rule.get(key) or []
            for api_id in clause.get("ids") or []
        }
        if rule_ids:
            for tier, tier_hits in bucket.tiers.items():
                if tier == "dead_code":
                    continue
                for hit in tier_hits:
                    if hit.api_id in rule_ids and hit not in hits:
                        hits.append(hit)
        return hits

    # -- orchestration -----------------------------------------------------
    def run(self) -> tuple[list[FeatureResult], list[TechniqueResult]]:
        dependencies = {
            technique_id: {
                str(dep)
                for key in ("all_of", "any_of")
                for clause in technique.evidence_rule.get(key) or []
                if clause.get("src") == "technique"
                for dep in clause.get("ids") or []
            }
            for technique_id, technique in self.registries.techniques.items()
        }
        pass1 = sorted(
            technique_id
            for technique_id, deps in dependencies.items()
            if not deps
        )
        for technique_id in pass1:
            technique = self.registries.techniques[technique_id]
            self.results[technique_id] = self.evaluate_technique(technique)
        order, cycles = topo_order(self.registries)
        for technique_id in order:
            if technique_id in self.results:
                continue
            technique = self.registries.techniques[technique_id]
            self.results[technique_id] = self.evaluate_technique(technique)
        # G: a packed or encrypted payload was not unpacked.  Only the
        # dropper-visible techniques (install/launch F35, hide-icon F36 and
        # persistence F37) can be judged from the loader; everything else is
        # not_evaluated(payload_unresolved) rather than partial from loader
        # or library noise.
        if self.payload_unresolved:
            for technique_id, result in self.results.items():
                if result.status == "not_evaluated":
                    continue
                if technique_id.startswith(self.DROPPER_VISIBLE):
                    continue
                result.status = "not_evaluated"
                result.cap_reason = "payload_unresolved"
                result.reasons.append(
                    "[CAP] payload_unresolved: analysis completeness is "
                    "incomplete because a packed/encrypted payload was not "
                    "unpacked; this technique may be implemented in that payload"
                )
        for cycle in cycles:
            for technique_id in cycle:
                technique = self.registries.techniques.get(technique_id)
                if technique is None or technique_id in self.results:
                    continue
                result = self.evaluate_technique(technique)
                result.status = "not_evaluated"
                result.reasons.append("technique dependency cycle: " + ", ".join(cycle))
                self.results[technique_id] = result

        features: list[FeatureResult] = []
        techniques: list[TechniqueResult] = []
        for feature in self.registries.features:
            results = [
                self.results[technique.technique_id]
                for technique in feature.techniques
                if technique.technique_id in self.results
            ]
            for result in results:
                result.hits = self._related_hits(self.registries.techniques[result.technique_id])
                result.indicator_hits = self._indicator_hits(result.technique_id)
                techniques.append(result)
            if feature.composite_rule:
                status, reasons = self._composite_status(feature.composite_rule, results)
            else:
                status, reasons = self._highest_status(results)
            strongest = self._strongest(results)
            features.append(
                FeatureResult(
                    feature_id=feature.feature_id,
                    feature_name=feature.name,
                    category=feature.category,
                    severity=feature.severity,
                    status=status,  # type: ignore[arg-type]
                    composite=bool(feature.composite_rule),
                    evidence_basis=strongest.evidence_basis if strongest else "",
                    evidence_origin_summary=(
                        strongest.evidence_origin_summary if strongest else "app"
                    ),
                    reasons=reasons,
                    techniques=results,
                )
            )
        log.info(
            "evaluated %d techniques across %d features",
            len(techniques),
            len(features),
        )
        return features, techniques

    @staticmethod
    def _strongest(results: list[TechniqueResult]) -> TechniqueResult | None:
        ranked = [result for result in results if result.status != "not_evaluated"]
        if not ranked:
            return None
        return max(ranked, key=lambda item: STATUS_RANK.get(item.status, 0))

    @classmethod
    def _highest_status(cls, results: list[TechniqueResult]) -> tuple[str, list[str]]:
        best = cls._strongest(results)
        if best is None:
            return "not_evaluated", ["all techniques unavailable"]
        return best.status, [f"highest technique status from {best.technique_id}"]

    def _composite_status(
        self, rule: dict[str, Any], results: list[TechniqueResult]
    ) -> tuple[str, list[str]]:
        by_id = {result.technique_id: result for result in results}
        conditions = (rule.get("detected_when") or {}).get("all_of") or []
        reasons: list[str] = []
        all_ok = True
        for condition in conditions:
            if "techniques" in condition:
                for technique_id in condition["techniques"]:
                    ok = by_id.get(technique_id) is not None and by_id[technique_id].status == "detected"
                    all_ok = all_ok and ok
                    reasons.append(
                        f"[{'PASS' if ok else 'FAIL'}] composite requires {technique_id} detected"
                    )
            elif "any_of_techniques" in condition:
                ids = list(condition["any_of_techniques"])
                detected = [
                    technique_id
                    for technique_id in ids
                    if by_id.get(technique_id) is not None
                    and by_id[technique_id].status == "detected"
                ]
                all_ok = all_ok and bool(detected)
                reasons.append(
                    f"[{'PASS' if detected else 'FAIL'}] composite needs one of {', '.join(ids)}"
                )
        if all_ok:
            return "detected", reasons + ["composite rule satisfied"]
        status, extra = self._highest_status(results)
        if status == "detected":
            status = "partial_evidence"
        return status, reasons + extra
