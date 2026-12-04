"""The one evidence policy shared by mapping, primitives, indicators and rules.

Every API hit carries a contract with the same five separated concepts:

* API **presence** (``invocation_present``) -- an instruction matched;
* **code origin** (``code_origin``) -- who wrote the calling class, and why;
* **graph reachability** (``reachability``) -- can an entry point get here;
* **runtime execution** (``runtime_execution``) -- never evaluated statically;
* **coverage** (``coverage``) -- which layers were actually analysed.

Keeping them apart is the point: presence is not execution, origin never
changes a registry tier, and a reachable library call to a primary API is still
a primary API.  Nothing here decides a status; the engine does, using these
fields.
"""
from __future__ import annotations

from typing import Any

from .models import ApiHit

#: Static analysis never observes execution.
RUNTIME_EXECUTION = "not_evaluated"

#: ``reach_class`` -> the uncertainty-aware state used in JSON and HTML.
_REACH_STATE = {
    "app_reachable": "reachable",
    "library_driven": "reachable",
    "possibly_reachable": "possibly_reachable",
    "unreachable": "not_reached",
    "unknown": "unknown",
    "": "not_evaluated",
}

#: Declaration-only matches: the code names a type but invokes nothing.
_DECLARATION_MATCHES = frozenset({"class_reference"})


def reach_state(hit: ApiHit) -> str:
    if hit.reach_state:
        return hit.reach_state
    return _REACH_STATE.get(hit.reach_class, "not_evaluated")


def reachability(hit: ApiHit) -> dict[str, Any]:
    """Reachability as its own concept, with the entry category that proves it."""
    state = reach_state(hit)
    return {
        "state": state,
        "from_app_entry": "app" in hit.reach_root_categories or hit.reach_class == "app_reachable",
        "from_library_entry": "manifest_library" in hit.reach_root_categories or hit.reach_class == "library_driven",
        "resolution_confidence": (
            "high"
            if hit.reach_class in ("app_reachable", "library_driven")
            else "low"
        ),
        "entry": hit.reach_entry,
        "path": list(hit.reach_path),
        "total_hops": hit.reach_total_hops,
        "intent_frame": hit.reach_intent_frame,
    }


def code_origin(hit: ApiHit) -> dict[str, Any]:
    reasons: list[str] = []
    if hit.origin_reason:
        reasons.append(hit.origin_reason)
    if hit.origin == "app" and hit.origin_confidence == "low":
        reasons.append("no_manifest_package_or_fingerprint")
    return {
        "type": hit.origin,
        "confidence": hit.origin_confidence,
        "reasons": reasons,
    }


def location(hit: ApiHit) -> dict[str, Any]:
    loc = hit.location
    return {
        "dex": loc.dex,
        "class": loc.class_name,
        "method": loc.method,
        "descriptor": loc.descriptor,
        "instruction_offset": loc.offset,
        "smali_file": loc.smali_file,
        "smali_line": loc.line,
    }


def contract(
    hit: ApiHit,
    *,
    coverage: dict[str, Any] | None = None,
    tier: str | None = None,
) -> dict[str, Any]:
    """The per-hit evidence contract (A1).  Additive and always present."""
    return {
        "api_id": hit.api_id,
        "registry_tier": tier if tier is not None else hit.registry_tier,
        "code_origin": code_origin(hit),
        "reachability": reachability(hit),
        "invocation_present": hit.match_type not in _DECLARATION_MATCHES,
        "runtime_execution": RUNTIME_EXECUTION,
        "coverage": dict(coverage or {}),
        "location": location(hit),
    }


def annotate(hit: ApiHit, coverage: dict[str, Any], tier: str = "") -> None:
    """Attach the contract in place (hits are shared objects)."""
    if tier:
        hit.registry_tier = tier
    hit.contract = contract(hit, coverage=coverage, tier=hit.registry_tier or tier)


def eligible_api(hit: ApiHit, tier: str = "primary") -> bool:
    """Conservative capability evidence; provenance alone is not a veto.

    In normal mode retain app-origin presence evidence. In graph mode require
    a modeled confirmed root path. A path does not prove runtime execution.
    """
    if tier in ("generic", "dead_code") or hit.reachable_from_entry is False:
        return False
    if hit.match_type in _DECLARATION_MATCHES:
        return False
    if hit.reach_class:
        return hit.reach_class in ("app_reachable", "library_driven") and hit.reachable_from_entry is True
    return hit.origin == "app"
