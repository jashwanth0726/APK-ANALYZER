"""Manifest-versus-DEX consistency and the analysis-completeness verdict."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..config import COMPLETENESS_COMPLETE_RATIO, COMPLETENESS_PARTIAL_RATIO
from ..models import ExtractionFinding, TechniqueResult
from .manifest import ManifestInfo


@dataclass
class ConsistencyResult:
    declared: list[str] = field(default_factory=list)
    present: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    present_ratio: float = 0.0

    def to_json(self) -> dict[str, Any]:
        return {
            "declared": self.declared,
            "present": self.present,
            "missing": self.missing,
            "present_ratio": round(self.present_ratio, 4),
        }


def declared_classes(manifest: ManifestInfo) -> list[str]:
    """Every class the manifest promises: components, application, factory."""
    names: list[str] = []
    for component in manifest.components:
        name = str(component.get("name") or "")
        if name:
            names.append(name)
    for name in (manifest.application_class, manifest.app_component_factory):
        if name:
            names.append(name)
    return list(dict.fromkeys(names))


def _descriptor(name: str) -> str:
    if name.startswith("L") and name.endswith(";"):
        return name
    return "L" + name.replace(".", "/") + ";"


def compute_consistency(
    manifest: ManifestInfo, class_names: set[str]
) -> ConsistencyResult:
    declared = declared_classes(manifest)
    normalized = {_descriptor(name) for name in class_names}
    present = [name for name in declared if _descriptor(name) in normalized]
    missing = [name for name in declared if _descriptor(name) not in normalized]
    ratio = len(present) / len(declared) if declared else 0.0
    return ConsistencyResult(
        declared=declared, present=present, missing=missing, present_ratio=ratio
    )


def completeness(
    consistency: ConsistencyResult,
    findings: list[ExtractionFinding],
    analyst_supplied: bool = False,
) -> tuple[str, list[str]]:
    """Return ``(verdict, reasons)`` for the report banner.

    A high-entropy payload named like a DEX makes the analyzed code an
    incomplete view of the app.  When the analyst supplies the unpacked DEX
    themselves the payload is accounted for, so that reason is waived; the
    declared-component ratio still has to pass.
    """
    encrypted = [finding for finding in findings if finding.code == "encrypted_payload"]
    if not consistency.declared:
        if encrypted and not analyst_supplied:
            return "incomplete", ["encrypted or unknown executable payload was not decoded"]
        return "complete", [
            "the manifest declares no component classes, so there is nothing to "
            "verify against the analyzed DEX"
        ]
    ratio = consistency.present_ratio
    reasons = [
        f"{len(consistency.present)} of {len(consistency.declared)} declared component "
        f"class(es) ({ratio:.1%}) are present in the analyzed DEX files"
    ]
    if encrypted and not analyst_supplied:
        reasons.append(
            f"{len(encrypted)} encrypted or unknown payload(s) were found but "
            "not decoded; their code is not part of this analysis"
        )
        return "incomplete", reasons
    if ratio >= COMPLETENESS_COMPLETE_RATIO:
        return "complete", reasons
    if ratio >= COMPLETENESS_PARTIAL_RATIO:
        return "partial", reasons
    reasons.append(
        "most declared components are absent: the visible DEX is likely a stub, "
        "loader or unpacker"
    )
    return "incomplete", reasons


def declared_unverified(
    techniques: list[TechniqueResult], manifest: ManifestInfo
) -> list[dict[str, Any]]:
    """Techniques whose required manifest evidence is present but whose code is not.

    A technique whose rule references a manifest clause the manifest does not
    satisfy is not "declared": the declaration itself is incomplete (E3).  For
    example, a boot permission without a boot receiver is not a declared boot
    capability, so it must not appear here.
    """
    rows: list[dict[str, Any]] = []
    for technique in techniques:
        evidence = manifest.evidence.get(technique.technique_id, [])
        required = [item for item in evidence if item.strength == "required"]
        if not required:
            continue
        if not all(item.satisfied for item in required):
            continue
        if any(
            clause.src.startswith("manifest.")
            and clause.role in ("required", "any_of")
            and not clause.satisfied
            for clause in technique.clause_results
        ):
            continue
        if technique.status not in ("not_detected", "partial_evidence"):
            continue
        rows.append(
            {
                "technique_id": technique.technique_id,
                "feature_id": technique.feature_id,
                "technique_name": technique.technique_name,
                "manifest_evidence_satisfied": [item.detail for item in required],
                #: The same evidence with the manifest line each item sits on.
                "manifest_evidence": [
                    {
                        "detail": item.detail,
                        "kind": item.kind,
                        "line": item.manifest_line,
                        "shows": item.manifest_shows,
                    }
                    for item in required
                ],
                "api_status": technique.status,
            }
        )
    return rows


def check_declared_unverified_consistency(
    techniques: list[TechniqueResult], manifest: ManifestInfo
) -> list[str]:
    """Invariant: a declared_unverified row can never fail a manifest clause.

    The engine's ``manifest.*`` clauses reuse the very same evaluated evidence
    as this function, so any disagreement is a bug rather than analysis output.
    """
    problems: list[str] = []
    listed = {row["technique_id"] for row in declared_unverified(techniques, manifest)}
    for technique in techniques:
        if technique.technique_id not in listed:
            continue
        for clause in technique.clause_results:
            if clause.role not in ("required", "any_of"):
                continue
            if clause.src.startswith("manifest.") and not clause.satisfied:
                problems.append(
                    f"{technique.technique_id}: declared_unverified but {clause.src} "
                    f"clause failed ({clause.detail})"
                )
    return problems
