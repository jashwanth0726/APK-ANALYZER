"""Pydantic models shared by every phase and by the report schema."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Status = Literal[
    "detected",
    "partial_evidence",
    "context_required",
    "not_detected",
    "not_evaluated",
]
#: ``native`` and ``asset_name`` are indicator-only origins: strings read from
#: an ELF or an asset path.  They are never app-origin evidence.
Origin = Literal["app", "library", "unknown", "native", "asset_name"]
OriginConfidence = Literal["high", "low"]
MatchVia = str
ArgState = Literal["resolved", "partial", "unresolved"]


_NODE_SOURCE = "\x1f"


def method_node(
    class_name: str, method: str, descriptor: str, source: str = ""
) -> str:
    """Canonical call-graph node key: ``Lcls;->name(desc)``.

    ``source`` namespaces the node when it is not base code.  The base DEX
    keeps the historical key, so existing reports and tests stay readable;
    payload DEXes get a source prefix.  Android loads a payload in its own
    class loader, so the same descriptor can be two real classes there.
    """
    prefix = "" if source in ("", "base", "dex") else f"{source}{_NODE_SOURCE}"
    return f"{prefix}{class_name}->{method}{descriptor}"


def node_source(node: str) -> str:
    """The DEX source encoded in a node key, or ``base``."""
    if _NODE_SOURCE in node:
        return node.split(_NODE_SOURCE, 1)[0]
    return "base"


def node_label(node: str) -> str:
    """A node key without its internal source prefix, for display."""
    return node.split(_NODE_SOURCE, 1)[1] if _NODE_SOURCE in node else node


class Location(BaseModel):
    """Where an observation was made. Offsets are in 16-bit code units."""

    dex: str
    class_name: str
    method: str = ""
    descriptor: str = ""
    offset: int = 0
    absolute_offset: int | None = None
    smali_file: str = ""
    line: int = 0
    source: str = "dex"

    @property
    def class_label(self) -> str:
        """The class name as other locations display it: dotted, no ``L...;``."""
        name = self.class_name or ""
        if name.startswith("L") and name.endswith(";"):
            name = name[1:-1]
        return name.replace("/", ".")


class ArgResolution(BaseModel):
    index: int
    state: ArgState
    value: str | int | None = None
    detail: str = ""


class ApiHit(BaseModel):
    api_id: str
    location: Location
    origin: Origin
    origin_confidence: OriginConfidence = "low"
    #: Why the origin was assigned, when it was not the simple prefix rule
    #: (currently ``renamed_library:<family>:<root>``).
    origin_reason: str = ""
    loader_context: bool = False
    calling_class: str
    matched_via: MatchVia = "direct"
    match_type: str = ""
    instruction_text: str = ""
    args: list[ArgResolution] = Field(default_factory=list)
    #: Reachability (phase 3.5).  ``None`` means unknown: reachability was
    #: disabled, the method is not in the analysed code, or no entry point
    #: could be resolved.  ``False`` means the method is dead code.
    reachable_from_entry: bool | None = None
    reach_entry: str = ""
    reach_path: list[str] = Field(default_factory=list)
    #: ``app_reachable``, ``library_driven``, ``unreachable`` or ``unknown``.
    reach_class: str = ""
    #: First app-origin frame whose callee is library/unknown code: the frame
    #: where app code hands control to a bundled library on the way to the hit.
    reach_intent_frame: str = ""
    #: Total hop count of the shortest entry -> hit path, even when the
    #: reported path is truncated to ``reach_max_path_hops``.
    reach_total_hops: int = 0
    #: ``reachable``, ``possibly_reachable``, ``not_reached``, ``unknown`` or
    #: ``not_evaluated`` -- the uncertainty-aware state of A1/A3.
    reach_state: str = ""
    reach_root_categories: list[str] = Field(default_factory=list)
    #: Registry tier of the API entry this hit matched (never changed by
    #: origin: a library call to a primary API stays primary).
    registry_tier: str = ""
    #: The shared per-hit evidence contract (see ``apkscan.evidence``).
    contract: dict[str, Any] = Field(default_factory=dict)
    #: Provenance of the DEX this hit came from ("base" or a layer path).
    dex_source: str = ""


class ProviderAccessHit(BaseModel):
    """One content-provider sink call and the data its Uri argument names.

    ``resolution`` describes how well the argument could be resolved:
    ``resolved`` (every candidate is known), ``partial`` (at least one
    candidate is known, others are not) or ``unresolved``.  ``resources`` holds
    only resources at least one candidate really maps to, so a ``partial`` hit
    never invents a resource.
    """

    sink_id: str
    operation: str
    authorities: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    resolution: Literal["resolved", "partial", "unresolved"] = "unresolved"
    candidates: list[str] = Field(default_factory=list)
    caller_class: str = ""
    caller_method: str = ""
    descriptor: str = ""
    smali_file: str = ""
    line: int = 0
    offset: int = 0
    origin: Origin = "unknown"
    origin_reason: str = ""
    reachable: bool | None = None
    reach_class: str = ""
    reach_entry: str = ""
    detail: str = ""
    #: Provenance of the DEX that contains the sink call.
    dex_source: str = ""
    #: Where the Uri's decisive authority/path literal is defined.  This can be
    #: a different method -- or a different class -- than the sink call.
    feature_location: Location | None = None
    #: The sink call itself (the ``ContentResolver``/provider invoke).
    sink_location: Location | None = None
    #: ``literal`` (a const-string), ``field`` (an sget of a Uri field) or
    #: ``unresolved`` (no origin was found: ``feature_location`` is the sink).
    origin_state: str = "unresolved"
    #: A short rendering of what the feature line shows, e.g. ``"content://sms"``.
    feature_shows: str = ""
    #: The other literals that compose the Uri (appended path, builder, concat).
    origin_parts: list[Location] = Field(default_factory=list)


class IntentData(BaseModel):
    """The data Uri of an intent: the full value and its scheme."""

    uri: str = ""
    scheme: str = ""


class IntentFinding(BaseModel):
    """One Intent sink call and the destination it really reaches.

    ``explicitness`` is ``explicit`` when a package or component names the
    destination (including a package-specific launch-intent factory),
    ``implicit`` when only an action/data pair decides it, and ``unresolved``
    when the Intent argument could not be followed.  Only resolved findings
    with a non-``own_app`` scope can detect a technique.
    """

    sink_id: str
    sink_api: str = ""
    kind: Literal["activity", "service", "broadcast"] = "activity"
    explicitness: Literal["explicit", "implicit", "unresolved"] = "unresolved"
    action: str = ""
    target_package: str = ""
    target_component: str = ""
    data: IntentData = Field(default_factory=IntentData)
    mime: str = ""
    categories: list[str] = Field(default_factory=list)
    extras_keys: list[str] = Field(default_factory=list)
    destination_scope: Literal[
        "own_app", "external_app", "system_capability", "system_settings", "unknown"
    ] = "unknown"
    destination_label: str = ""
    #: One of the fixed type names in ``registries/intent_destinations.json``
    #: (``camera``, ``dialer_call``, ``internal``, ``unresolved``, ...).
    intent_type: str = "unresolved"
    #: The data is a ``tel:`` Uri that starts with a call-forwarding USSD code
    #: from ``IND_USSD_FORWARDING``.  F11_T03 uses it as evidence.
    ussd_forwarding: bool = False
    resolution: Literal["resolved", "partial", "unresolved"] = "unresolved"
    #: True when the destination is a resolved intent that is not the app itself.
    is_finding: bool = False
    caller_class: str = ""
    caller_method: str = ""
    descriptor: str = ""
    smali_file: str = ""
    line: int = 0
    offset: int = 0
    origin: Origin = "unknown"
    origin_reason: str = ""
    reachable: bool | None = None
    reach_class: str = ""
    reach_entry: str = ""
    dex_source: str = ""
    detail: str = ""
    candidates: list[str] = Field(default_factory=list)
    #: The literal/field that names the package, component or action.
    destination_location: Location | None = None
    #: The ``new Intent(...)`` (or factory call) that built the Intent.
    construction_location: Location | None = None
    #: The sink call itself.
    sink_location: Location | None = None


class IndicatorHit(BaseModel):
    set_id: str = ""
    technique_id: str = ""
    value: str = ""
    #: The registry indicator type (``mime_type``, ``intent_action``, ...).
    type: str = ""
    strength: Literal["strong", "weak"] = "weak"
    location: Location
    origin: Origin = "unknown"
    origin_reason: str = ""
    kind: str = "indicator_set"


class ManifestEvidence(BaseModel):
    technique_id: str
    kind: str
    strength: Literal["required", "corroborating"] = "required"
    satisfied: bool
    detail: str = ""
    values: list[str] = Field(default_factory=list)
    #: Physical line of the decoded ``manifest.xml`` that carries this item
    #: (the permission, component, intent-filter action, or meta-data).  ``0``
    #: means the line could not be located, so the report shows plain text.
    manifest_line: int = 0
    #: What that line shows, for the link label.
    manifest_shows: str = ""


class EvidenceItem(BaseModel):
    kind: str
    detail: str
    location: Location | None = None
    #: Reporting detail (I): where the evidence came from and how strongly.
    origin: str = ""
    api_id: str = ""
    class_name: str = ""
    method: str = ""
    #: Method that contains the call site (an alias of ``method`` kept for
    #: tooling that names the caller explicitly, e.g. provider-access hits).
    caller_method: str = ""
    line: int = 0
    reachable: bool | None = None
    reach_entry: str = ""
    reach_path: list[str] = Field(default_factory=list)
    reach_class: str = ""
    reach_intent_frame: str = ""
    #: Provider evidence (``provider_access``) only: the line that shows the
    #: feature (where the authority literal is defined) and the sink call line.
    #: ``location``/``line`` keep pointing at the sink for compatibility.
    feature_location: Location | None = None
    sink_location: Location | None = None
    feature_shows: str = ""
    feature_parts: list[Location] = Field(default_factory=list)
    feature_origin: str = ""
    #: Provenance of the DEX this evidence came from ("base" or layer path).
    dex_source: str = ""


class ClauseResult(BaseModel):
    """One evaluated evidence clause, kept for the report's "why" block."""

    src: str
    satisfied: bool
    detail: str = ""
    evidence: list[str] = Field(default_factory=list)
    role: str = "required"
    types: list[str] = Field(default_factory=list)


class TechniqueResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    technique_id: str
    feature_id: str
    technique_name: str = ""
    status: Status
    severity: str = "low"
    confidence: float | None = None
    evidence: list[EvidenceItem] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    hits: list[ApiHit] = Field(default_factory=list)
    indicator_hits: list[IndicatorHit] = Field(default_factory=list)
    manifest: list[ManifestEvidence] = Field(default_factory=list)
    primitive: str | None = None
    arg_gate_unresolved: bool = False
    corroborated: bool = False
    loader_context_capped: bool = False
    suppressed_by: list[str] = Field(default_factory=list)
    #: What actually satisfied the rule (see ``Engine._evidence_basis``).
    evidence_basis: str = ""
    #: ``app``, ``library_only`` or ``mixed``.  Library-only techniques are
    #: grouped separately in the HTML report and never change a status.
    evidence_origin_summary: str = ""
    confirming_apis: list[str] = Field(default_factory=list)
    corroborating_apis: list[str] = Field(default_factory=list)
    clause_results: list[ClauseResult] = Field(default_factory=list)
    #: What a paired content-read technique actually reads ("sender",
    #: "body", "timestamp"), in call order.  Report summary only.
    fields_read: list[str] = Field(default_factory=list)
    #: API+indicator evidence in app code, but a required runtime permission
    #: is missing from the manifest (C): reported as detected with this flag.
    permission_missing: bool = False
    #: The rule/detector that limited the status (I), e.g. ``contextual_only``.
    cap_reason: str = ""
    #: Non-app API hits kept out of the technique's capability evidence (A3).
    library_evidence: list[dict[str, Any]] = Field(default_factory=list)
    #: App-origin hits in methods no entry point reaches (dead code).  They are
    #: evidence that the capability exists, never evidence that it runs.
    dead_code_evidence: list[dict[str, Any]] = Field(default_factory=list)
    #: Provider sink calls whose Uri argument resolves to this technique's
    #: resource (``provider_access`` evidence).
    provider_access: list[dict[str, Any]] = Field(default_factory=list)
    #: Intent sink calls whose Intent argument resolves to this technique's
    #: destination (``intent_destination`` evidence).
    intent_findings: list[dict[str, Any]] = Field(default_factory=list)
    #: ``{intent_type: {count, destinations[]}}`` over this technique's findings.
    intent_summary: dict[str, dict[str, Any]] = Field(default_factory=dict)
    #: Intents that target the app itself.  Report context only, never a finding.
    intent_internal: list[dict[str, Any]] = Field(default_factory=list)
    #: ``N`` for the F10 section's "N intents could not be resolved" line.
    intent_unresolved: int = 0


class FeatureResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    feature_id: str
    feature_name: str
    category: str = ""
    severity: str = "low"
    status: Status
    composite: bool = False
    #: ``evidence_basis`` of the strongest technique of this feature.
    evidence_basis: str = ""
    #: ``evidence_origin_summary`` of the strongest technique.
    evidence_origin_summary: str = ""
    reasons: list[str] = Field(default_factory=list)
    techniques: list[TechniqueResult] = Field(default_factory=list)


class RegistryIssue(BaseModel):
    code: str
    severity: Literal["info", "warning", "error"] = "info"
    message: str
    context: dict[str, Any] = Field(default_factory=dict)


class ExtractionFinding(BaseModel):
    code: str
    message: str
    path: str = ""
    severity: Literal["info", "low", "medium", "high"] = "info"
    detail: dict[str, Any] = Field(default_factory=dict)


class SampleInfo(BaseModel):
    path: str = ""
    file_name: str = ""
    size: int = 0
    sha256: str = ""
    sha1: str = ""
    md5: str = ""
    mode: Literal["apk", "dex"] = "apk"
    package: str | None = None
    version_name: str | None = None
    version_code: str | None = None
    min_sdk: str | None = None
    target_sdk: str | None = None


class Limitation(BaseModel):
    kind: str
    message: str
    count: int = 0
    value: float | None = None


class AnalysisStats(BaseModel):
    dex_files: int = 0
    classes: int = 0
    methods: int = 0
    instructions: int = 0
    api_hits: int = 0
    distinct_api_ids: int = 0
    indicator_hits: int = 0
    class_errors: int = 0
    unknown_origin_hits: int = 0
    app_origin_hits: int = 0
    low_confidence_app_hits: int = 0
    library_origin_hits: int = 0
    generic_only_techniques: int = 0
    not_evaluated_techniques: int = 0
    unresolved_args: int = 0
    entry_points: int = 0
    reachable_hits: int = 0
    library_driven_hits: int = 0
    unreachable_hits: int = 0
    unknown_reach_hits: int = 0


class Report(BaseModel):
    model_config = ConfigDict(extra="allow")

    #: ``normal`` (reachability not analysed) or ``call_graph`` (opt-in).
    mode: Literal["normal", "call_graph"] = "normal"
    tool: str = "apkscan"
    tool_version: str = ""
    generated_at: str = ""
    registry: dict[str, Any] = Field(default_factory=dict)
    sample: SampleInfo = Field(default_factory=SampleInfo)
    analysis_completeness: Literal["complete", "partial", "incomplete"] = "complete"
    analysis_completeness_reasons: list[str] = Field(default_factory=list)
    consistency: dict[str, Any] = Field(default_factory=dict)
    declared_unverified: list[dict[str, Any]] = Field(default_factory=list)
    manifest_signals: list[dict[str, Any]] = Field(default_factory=list)
    #: ``{intent_type: {count, destinations[]}}`` over every intent sink call
    #: of the phase 7c result (the same content as ``intent_findings.json``).
    intent_summary: dict[str, dict[str, Any]] = Field(default_factory=dict)
    extraction: dict[str, Any] = Field(default_factory=dict)
    manifest: dict[str, Any] = Field(default_factory=dict)
    features: list[FeatureResult] = Field(default_factory=list)
    techniques: list[TechniqueResult] = Field(default_factory=list)
    api_matches: list[ApiHit] = Field(default_factory=list)
    api_matches_truncated: bool = False
    api_matches_file: str = "api_matches.jsonl"
    indicator_hits: list[IndicatorHit] = Field(default_factory=list)
    argument_results: list[dict[str, Any]] = Field(default_factory=list)
    primitives: dict[str, Any] = Field(default_factory=dict)
    registry_issues: list[RegistryIssue] = Field(default_factory=list)
    limitations: list[Limitation] = Field(default_factory=list)
    app_role_hints: list[str] = Field(default_factory=list)
    renamed_libraries: list[dict[str, Any]] = Field(default_factory=list)
    native_libraries: list[dict[str, Any]] = Field(default_factory=list)
    packer_findings: list[dict[str, Any]] = Field(default_factory=list)
    payload_inventory: list[dict[str, Any]] = Field(default_factory=list)
    #: Report-only behaviour locator (FIX 6): dropper/decrypt/installer chains.
    behavior_findings: dict[str, Any] = Field(default_factory=dict)
    dropper_verdict: str = "none"
    #: I: one row per partial/context_required technique with the evidence it
    #: is still missing (its unsatisfied required clauses).
    why_not_detected: list[dict[str, Any]] = Field(default_factory=list)
    #: Child-sample links written by opt-in static decryption (FIX 7).
    parent_sha256: str = ""
    children: list[dict[str, Any]] = Field(default_factory=list)
    status_legend: dict[str, str] = Field(default_factory=dict)
    status_legend_note: str = ""
    #: Phase 3.5 result: entry points, reachable/unreachable/unknown counts and
    #: the call-graph limits that were applied.  Only present in call-graph mode.
    reachability: dict[str, Any] = Field(default_factory=dict)
    #: Dynamic code loading (always evaluated, with or without --call-graph).
    dynamic_code_loading: dict[str, Any] = Field(default_factory=dict)
    #: Runtime execution is never evaluated by a static analyzer.  Kept as its
    #: own concept so it cannot be confused with API presence or reachability.
    runtime_execution: dict[str, Any] = Field(default_factory=dict)
    #: Per-layer coverage (extraction, manifest, dex/classes/methods, native,
    #: payloads, graph), separate from reachability.
    coverage: dict[str, Any] = Field(default_factory=dict)
    #: Short summaries so registry_issues.json / disasm_errors.json are only
    #: written when non-empty without losing the information.
    registry_issue_summary: dict[str, Any] = Field(default_factory=dict)
    disasm_error_summary: dict[str, Any] = Field(default_factory=dict)
    stats: AnalysisStats = Field(default_factory=AnalysisStats)
    scope: Literal["matched_technique_only", "full"] = "matched_technique_only"
