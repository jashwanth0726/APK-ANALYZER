# Assumptions and interpretation decisions

Everything the specification left open, and how `apkscan` resolves it. No
question was asked; each item below is implemented as described.

## Registry provenance (v3)

1. **The v3 pair is generated, never edited.** `registries/api_registry_v3.json`
   and `registries/feature_registry_v3.json`, plus the byte-identical packaged
   copies in `apkscan/apkscan/registries/`, are written only by
   `tools/build_registries_v3.py`. `--check` fails when a checked-in file
   differs from the generated text. The script asserts that every API id,
   provider sink and indicator set a technique references exists, that no API
   signature or sink is unreferenced, and that all ids are unique.

2. **What v3 contains.** 55 API signatures, 29 provider sinks, 26 intent
   sinks, 3 URI resources (contacts, call_log, sms) reachable through 33 static
   `Uri` fields, 15 features, 28 techniques and 4 indicator sets. The generated
   `registries/intent_destinations.json` adds the action, data and package
   labels the intent techniques print. No primitives and no composite rules.

3. **The deleted registry is gone on purpose.** Items 2–7 of this file used to
   describe it (API000344 `Builder` normalisation, the `F10_T01`/`API000201`
   cross-reference, `apis_corroboration`, the `F45` composite list, `F09_T04`
   `apis_inactive`, the `F29` composite rule). The loader still accepts those
   shapes, but no v3 entry uses them, so the corresponding informational
   findings no longer appear in `registry_issues.json`.

## Evidence and origin

8. **Origin classification.** `library` if the calling class descriptor starts
   with a denylist prefix (exact prefix, no substring matching, so
   `Lcom/google/android/gmsevil/` is *not* library). Every other well-formed,
   non-framework class is `app`, whether or not it sits under the manifest
   package: obfuscated and repackaged apps keep their code in unrelated root
   packages (`Lbc/a;`), and the previous manifest-package rule made every
   `apis.*` clause fail with zero app-origin evidence.

   *Interpretation note:* the bug report's item 2 excludes framework
   namespaces from `app`, while item 4 asks to keep `unknown` only for
   malformed descriptors. `Landroid/`, `Ljava/`, `Ljavax/`, `Ldalvik/`,
   `Lsun/`, `Ljunit/`, `Lorg/json/`, `Lorg/xml/` and `Lorg/w3c/` therefore
   stay `unknown` (generic) rather than becoming app evidence — treating
   bundled framework-namespace code as app would weaken the non-generic
   policy, which the task forbids. `Lkotlin/` is on the denylist and is
   `library`. Empty, non-`L...;` and otherwise malformed descriptors are
   `unknown`; `library` and `unknown` remain generic.

8a. **Origin confidence.** `origin_confidence` is `high` when the calling class
    is under the manifest package or under a prefix derived from the declared
    components (the first two package segments of each activity, service,
    receiver, provider and the application class, e.g. `com.rockliffe.Sync` ->
    `Lcom/rockliffe/`); otherwise `low`. The prefixes are extracted from the
    manifest after phase 1 and before phase 2. Low-confidence app hits still
    count as non-generic, and `report.json` exposes their share as the
    `low_confidence_app_share` limitation (`stats.low_confidence_app_hits`)
    so an analyst can review them first. The limitation is omitted when the
    sample has no app-origin hits at all, because the fraction is undefined.

9. **Evidence strength.** Only `app`-origin API hits, strong indicators,
   satisfied manifest evidence and satisfied primitives count as non-generic.
   `library` and `unknown` hits are generic because the registry scope is
   `app_code_only`. `allow_generic_only_detection` is `false`.

10. **Indicator sets have no declared strength.** A set hit is `strong`
    (non-generic) unless it was found in library code, in which case it is
    downgraded to `weak`. Technique-level `indicators` use their declared
    strength.

11. **Indicator matching is literal.** Every type (`string_contains`,
    `host_or_path`, `package_name`, `uri_scheme`, `content_uri`, `mime_type`,
    `intent_action`) is matched case-insensitively as a literal substring, so
    `\d{4,8}` is matched as that text, never compiled. `package_name`
    additionally requires token boundaries. `intent_action` requires equality.

12. **Manifest evidence `permission` / `component` / `accessibility_config`
    rule clauses** are satisfied by the technique's own evaluated manifest
    evidence of that kind; they never scan all declarations globally.

## Arguments

13. **`arg_index` is the 1-based position of an explicit parameter**, skipping
    the receiver for non-static calls. This makes `F31_T01`/`F32_T01`
    (`arg_index: 1` = the `AudioSource` value) and `F36_T01`
    (`arg_index: 2` = the enabled state) consistent with their notes.

14. **Unresolved or partial arguments** apply the registry gate: the technique
    is downgraded from `detected` to `partial_evidence`, `arg_gate_unresolved`
    is set, and a manual-review reason is recorded. A *violated* constraint
    also downgrades and records the violation.

15. **`target` constraints** are interpreted pragmatically:
    `own_launcher_component` compares against manifest MAIN/LAUNCHER
    activities; `other_package_or_nonlauncher_component` checks the argument is
    not under the app package; `package_in_IND_SECURITY_APP_PACKAGES` compares
    against the indicator set values.

16. **Tracking is intra-procedural** and follows `const*`, `const-string`,
    `move*` chains, `move-result*` (reported `partial`), static/instance field
    reads (reported `partial`) and `/range` invokes. Anything else is
    `unresolved` after a 96-instruction backward window.

## Extraction and manifest

17. **Fake encryption flag.** Android ignores ZIP bit 0, so the entry is read
    with the flag cleared in memory. A DEX is accepted only if magic, declared
    `file_size` and the Adler-32 header checksum all validate; otherwise the
    entry is recorded as `extraction_failed` and skipped. The bypass is
    recorded as an anti-analysis finding.

18. **Defensive limits** are configurable in `config.Config`: total
    uncompressed bytes, per-entry compression ratio, entry count, DEX count,
    per-file string count, JSON array size. Exceeding one records a finding and
    skips the entry instead of aborting.

19. **Plain-text manifests** are accepted as a lenient fallback when binary
    AXML decoding fails (used by the synthetic fixtures and by re-signed debug
    builds). Real APKs go through Androguard's AXML parser.

20. **DEX-only mode** treats every rule that needs manifest evidence as
    unavailable, so those techniques are `not_evaluated`, never
    `not_detected`.

21. **`res/xml` accessibility/device-admin configs** are associated with a
    component through its `meta-data android:resource="@xml/name"` by file
    name. Compiled resource IDs are not decoded.

22. **`max_class_errors`** stops class processing once exceeded; the remaining
    classes are not silently reported as clean — `error_limit_reached` is in
    the stats and `disasm_errors.json` lists every failure.

23. **Report scope** defaults to `matched_technique_only` from the registry;
    `--full` lists all techniques. `evaluation.json` always contains all of
    them.

24. **HTML viewer.** Hit links point at `viewer/<smali path>.html#L<line>`
    rather than raw `.smali` files, so links work offline in a browser. The
    raw smali remains under `disasm/`.

24a. **Disassembly index scope.** `disassembly_index.jsonl` defaults to
    `--index-mode hits-only`: one record per method header plus one per
    instruction that yielded an API hit or a collected string. `--index-mode
    full` restores one record per instruction. Line numbers are identical in
    both modes because they come from the smali writer's counter.

24b. **Unpaired surrogates.** DEX string pools can contain lone UTF-16
    surrogates that Python cannot encode as UTF-8. `textutil.safe_text`
    encodes with `errors="backslashreplace"` and decodes again, so
    `\ud800` becomes the literal text `\ud800` in smali, `strings.jsonl` and
    the hit records. JSONL streams also use `ensure_ascii=True`. Only content
    changes, never the line count. Hits are buffered per class and flushed in
    a `finally` block, so a later failure still preserves the hits already
    matched in that class.

24c. **Compressed media and entropy.** The high-entropy `possible_packed_payload`
    rule is skipped when the file's magic bytes match a compressed format that
    agrees with its extension (`EXEMPT_MEDIA_FORMATS` in `config.py`: MP3
    `ID3`/frame sync, OGG, PNG, JPEG, GIF, WEBP, `ftyp` containers, and ZIP
    only for `.zip`/`.jar`/`.apk`). A magic-byte/extension mismatch (a DEX
    named `.png`, an ELF named `.mp3`) is still reported, at `high` severity;
    high entropy with an unknown or non-media extension stays `medium`.

24d. **Primitive `requires` conditions.** String items are accepted directly
    (`accessibility_service_declared`, `permission:<name>`,
    `service_permission:<name>`) and are equivalent to
    `{"manifest": "<item>"}`; a dict key other than `manifest`/
    `manifest_any_of`, or an unrecognised string, makes the condition
    unsatisfiable and is reported in `registry_issues.json` as
    `unknown_primitive_condition` (warning). Unknown
    `manifest_evidence.kind` values are reported the same way as
    `unknown_manifest_evidence_kind`.

24e. **Extraction metadata.** `extraction_report.json` is rewritten after
    phase 5 with the parsed `ManifestInfo` values (`package`, `min_sdk`,
    `target_sdk`, `version_code`, `version_name`) so it agrees with
    `report.json`. When no manifest is available these fields are `null`, not
    empty strings.

## Not implemented by design

25. No dynamic analysis, no APK installation, no emulation, no decryption of
    packed payloads, no inter-procedural dataflow. Resource tables are used for
    numeric manifest references (see 26); obfuscated attribute values outside
    the resource table are still not decoded.

## Second review round (packed sample)

26. **Config resolution bookkeeping.** `@xml/name` references resolve directly
    from `res/xml`; because the specified `config_resolution` enum has no
    "direct" member, they are recorded as `arsc` (the value comes from the
    APK's resource namespace). Numeric `@7F120000`/`@0x7f120000` IDs are
    resolved through `resources.arsc` and also recorded as `arsc`. When ARSC is
    missing or does not map the ID, `res/xml/*` is scanned for the expected
    root tag: one match is `root_tag_fallback`, several are `ambiguous` (all
    are parsed and merged), none is `unresolved`. `@android:...` is ignored.

27. **Merged configs.** For `ambiguous`, the parsed configs are merged
    (booleans OR, flags OR, event types joined, names unioned) so evidence is
    not lost; both `config_paths` and the resolution are kept per service in
    `manifest_evidence.json`.

28. **Nested-payload limits.** Defaults: depth 3, 64 MiB total unpacked,
    5,000 entries, 100x compression ratio. A `classes*.dex` entry that is not a
    valid DEX and whose entropy exceeds 7.9 bits/byte is `encrypted_payload`
    (high) with the first 16 bytes in hex; the tool never decrypts. Stored-block
    and truncated zlib streams are decompressed with `zlib.decompressobj`; a
    truncated stream is reported and its partial output inspected.

29. **Fake encryption aggregate.** The flag is counted on every non-directory
    ZIP entry. When the ratio is greater than 0.5, one
    `fake_encryption_flag_all_entries` finding records `total_entries`,
    `flagged_entries`, `flagged_ratio` and the archive DEX names; per-DEX
    `fake_encryption_flag_bypassed` findings are kept. The limitation uses the
    same ratio. Entries are read with the flag cleared in memory as before.

30. **Completeness versus `--extra-dex`.** A manifest with no declared
    component classes is `complete` (there is nothing to verify). Otherwise
    the ratio decides `complete` (`>= 0.9`), `partial` (`>= 0.3`) or
    `incomplete`. An `encrypted_payload` finding forces `incomplete` **unless**
    the analyst supplied a DEX with `--extra-dex`; without that waiver the two
    requirements ("encrypted payload means incomplete" and "extra DEX can move
    the verdict to complete") cannot both hold. The waiver is stated in the
    report reasons.

31. **Loader context.** A class is loader context when it invokes at least two
    distinct signatures from `LOADER_API_SIGNATURES`; every class in the same
    package directory (descriptor up to the last `/`) is marked too. The engine
    cap applies only when every non-generic hit for the technique is
    loader-context **and no manifest evidence at all is satisfied**. The
    stronger wording ("no satisfied required evidence") would also cap F08
    when a storage permission is present, contradicting the required test that
    the storage-permission fixture stays `detected`; F08's permission is
    corroborating, so "any satisfied evidence" is the workable rule.

32. **`declared_unverified`.** A technique is listed only when it has required
    manifest evidence, every required item is satisfied, and its status is
    `not_detected` or `partial_evidence`. Engine statuses and
    `evaluation.json` are untouched.

33. **Signal semantics.** Within one `match` object all keys are ANDed;
    `any_of` is an OR list. `component_action` supports component types,
    actions, `exported` and `foreign_action_prefix`; a foreign action is one
    whose prefix is neither the app package nor `android.`/`com.android.`/
    `com.google.`. Signals are evaluated after phase 5, appear only when
    matched, and never alter a status. Unknown keys are validator errors.

34. **`--extra-dex` provenance.** Each supplied file must pass the same magic,
    size and checksum validation as an archive DEX; failure exits 2 with a
    clear message. Its `source` is `analyst-supplied:<file name>` and its
    sha256/size are in `extraction.extra_dex`. Supplied DEX files are added
    after the `max_dex_files` limit is applied to the archive so an analyst can
    always include the payload they unpacked outside the tool.

## Third review round (real Launcher3-based sample)

35. **Indicator types.** `IndicatorHit.type` is the registry indicator type
    (`mime_type`, `intent_action`, `uri_scheme`, `string_contains`, ...). A
    clause with a `types` list counts only strong values whose type is listed;
    a clause without `types` is unchanged. `indicator_set` clauses that name
    `ids` (none in v3.2) are filtered to hits whose set id or value is listed.
    The reason names the counted types, e.g.
    `[FAIL] indicators[intent_action]: 0 strong value(s), min 1 (weak 2)`.
    This stops `image/*` (a `mime_type` value) from satisfying F09_T04's
    `intent_action` clause; the weak `androidx` intent actions no longer count.

36. **`evidence_basis`.** Computed from the required/`any_of` clauses that
    actually passed. `apis_corroboration` and `min_distinct_total` are
    bookkeeping and never decide the basis. One API tier only gives
    `api_primary`/`api_supporting`/`api_contextual`/`api_generic` (primary wins
    if several tiers passed); only indicators gives `indicator_only`; only
    manifest evidence gives `manifest_only`; only a primitive gives `primitive`;
    only prerequisite techniques gives `technique_chain`; indicators plus APIs
    gives `indicator_plus_api`; every other combination is `mixed`. A
    technique with no passing clause (including every `not_evaluated` technique)
    has an empty basis. `confirming_apis` lists the API ids from passing
    `apis.*` clauses; `corroborating_apis` lists those from a passing
    `apis_corroboration` clause. A feature takes the basis of its strongest
    technique. `clause_results` keeps every clause's pass/fail, role, types and
    evidence for the report's "Why this status" block.

37. **HTML evidence presentation.** The API table is split into "Confirming
    APIs" and "Other matched APIs of this technique", ordered app-origin
    before library, high confidence before low, then class name and API id.
    Each group shows at most 25 rows and then says
    `showing 25 of N, full list in report.json`; `report.json` never caps the
    hits. Indicator evidence shows value, registry type, strength, origin and a
    smali viewer link (resource hits are shown without a link). Techniques whose
    basis is `indicator_only` or `manifest_only` show the notice "No API call
    confirms this technique. The status rests on string constants/manifest
    entries." No status is changed by this presentation.

38. **Launcher definition.** `launcher_present` is true when an `activity` or
    `activity-alias` has `android.intent.action.MAIN` and at least one of
    `LAUNCHER`, `HOME`, `LEANBACK_LAUNCHER`, `CAR_LAUNCHER`. `launcher_kind`
    records the strongest role with priority car > tv > home_launcher >
    launcher_icon (`none` when absent), so a HOME-only app is `home_launcher`
    and is not "no launcher". `launcher_absent`, `SIG_NO_LAUNCHER` and the
    argument launcher list use the same definition. A bare
    `manifest.components` clause with no component evidence entry (F36_T02)
    means "the manifest declares a component"; its result therefore agrees with
    `launcher_absent` instead of contradicting it.

39. **Foreign-action exclusions.** `SIG_FOREIGN_PACKAGE_ACTION` skips a
    component whose class name starts with the dotted form of a registry
    library denylist prefix (`Landroidx/` -> `androidx.`), and skips actions
    starting with the same library prefixes, `android.`, `com.android.`,
    `com.google.`, or the app's own package. Every skipped component/action is
    listed under the signal's `exclusions` in `report.json` and the HTML. Each
    matched component says whether its class exists in the analyzed DEX
    (`class present in DEX` / `class not in DEX`); the check uses the phase 2
    descriptor set, which is also the consistency input.

40. **Shared uid semantics.** `shared_uid_or_privileged_permission` is
    satisfied only when `sharedUserId` is one of the entry's non-permission
    `any_of` values (for example `android.uid.system`) or a listed permission
    is held. Any other `sharedUserId` is recorded in the detail as
    "not privileged" without satisfying the entry. The engine's
    `manifest.permissions` clause reads the same evaluated evidence objects
    (`permission` and `shared_uid_or_privileged_permission`), required items
    first, so the engine and `declared_unverified` cannot disagree. The CLI
    asserts that invariant after phase 9: a technique listed in
    `declared_unverified` may not have a failed required/`any_of` `manifest.*`
    clause (`check_declared_unverified_consistency`). Violations are internal
    bugs, not analysis output, and abort with a clear message.

41. **App role hints.** `app_role_hints` is derived from the manifest only:
    `home_launcher` (HOME category), `input_method` (BIND_INPUT_METHOD
    service), `system_app` (`android.uid.system`), `accessibility_helper`
    (accessibility service), `sms_app` (SMS_DELIVER/WAP_PUSH_DELIVER/
    RESPOND_VIA_MESSAGE/CARRIER_MESSAGING_SERVICE action) and `dialer`
    (DIAL/CALL/InCallService action). The HTML header prints them with the
    note that these capabilities are expected for such an app and that
    "detected" means present in code, not malicious. Statuses and severity are
    untouched.

42. **Status legend.** `report.json` gains `status_legend` (all five statuses,
    with `detected` labelled "detected (capability present)") and
    `status_legend_note` explaining that the label reflects the technique's
    registry rule, not a malware verdict. The HTML shows the same legend and a
    feature table with an `evidence_basis` column for the strongest technique;
    status values themselves are unchanged.

43. **Renamed (re-rooted) libraries.** Classes are grouped by their first
    package segment. A root with at least `RENAMED_LIB_MIN_CLASSES` (50)
    classes is compared with `registries/library_fingerprints.json`: each class
    contributes to a family when its second-level (`media3`) or third-level
    (`media3/exoplayer`) sub-package is listed for that family, and the
    class-count-weighted ratio must reach `RENAMED_LIB_MATCH_RATIO` (0.6). A
    matching root is reported in `renamed_libraries` and every class under its
    descriptor prefix becomes `origin: library`, `origin_confidence: low`,
    `origin_reason: renamed_library:<family>:<root>`. Detection runs after all
    DEX files are parsed and before any hit is classified, so API hits,
    indicators, stats and `low_confidence_app_share` all see the corrected
    origin without an engine change. Two guards keep it conservative: roots
    that hold the manifest package, a declared component, the application class
    or `appComponentFactory` are never reclassified, and shared namespaces
    (`com`, `org`, `net`, `io`, `gov`, `edu`, `java`, `javax`, `android`) are
    never treated as a renamed root, so a lookalike such as
    `Lcom/google/android/gmsevil/` stays app code. The exact denylist lookup is
    unchanged and is still checked first.

44. **Why `origin_reason` exists.** `ApiHit` and `IndicatorHit` gain an
    `origin_reason` string, empty for prefix-based classification. It is filled
    only for renamed-library classes so the report can explain a `library`
    origin that does not come from a known denylist prefix. It never changes a
    status or a strength beyond the existing library rule.

45. **Native scanning.** Every ELF under `lib/` and `assets/` (and every ELF
    found inside a nested ZIP/zlib payload) is parsed without execution.
    `pyelftools` is used when installed (`pip install apkscan[native]`); the
    pure-Python fallback reads the ELF header, section table, `.dynsym` and
    `.symtab` directly for both 32- and 64-bit, little- and big-endian files.
    Exports are defined symbols of function/object/ifunc type; imports are
    undefined ones. JNI exports are `Java_*` and `JNI_OnLoad`; `dlopen`,
    `ptrace`, `mmap`, `mprotect` and `fork` imports are flagged. Printable
    strings are runs of at least six characters, deduplicated and bounded by
    `max_native_files`, `max_native_strings`, `max_native_string_length` and
    `max_native_string_bytes`. A parse failure is logged, recorded as a
    `native_parse_failed` finding and never aborts the scan. ELFs under
    `assets/` also produce a `native_elf_in_assets` finding.

46. **Packer fingerprints.** `registries/packer_fingerprints.json` holds
    `{packer_id, name, string_any_of, symbol_any_of, asset_name_any_of,
    asset_extension_any_of, jni_prefix_any_of}` entries. All comparisons are
    case-insensitive substring matches, except `asset_extension_any_of` (path
    suffix) and `jni_prefix_any_of` (exported-symbol prefix). A finding lists
    the evidence (`kind`, `value`, `path`) and is `high` confidence when at
    least two distinct evidence kinds matched, `low` otherwise. Any unknown key
    or missing `packer_id` is a registry error in `registry_issues.json` rather
    than being ignored.

47. **Native evidence is corroboration only.** Native strings and asset paths
    are added to phase 6 with origins `native` and `asset_name`; hits from them
    are always `weak`, exactly like library-origin strings, so they can never
    satisfy a strong indicator clause or change a technique status on their own.
    They are surfaced through `packer_findings`, `native_libraries` and the
    analysis-completeness reasons ("native shell with JNI exports detected").

48. **Generic encrypted payloads.** Any `assets/` or `res/raw/` file of at
    least 256 KB whose entropy over the first 1 MB is at least 7.9 bits/byte and
    which matches no recognised magic (ZIP, DEX, ELF, image/audio/video
    containers, XML/JSON text, gzip/bzip2/xz/zstd, SQLite, ARSC) is reported as
    `encrypted_payload` (severity high) with its size, entropy and first 16
    bytes in hex. The check is name-independent, so `assets/pt` and
    `assets/*.vex` are covered; a high-entropy PNG/MP3 whose own header matches
    is exempt. The older nested check for DEX-like payloads is unchanged.

49. **Payload inventory.** `payload_inventory` has one row per candidate
    (`path`/`layers`, `kind`, `size`, `entropy`, `outcome`), with outcomes
    `unpacked_valid_dex`, `unpacked_other`, `encrypted_or_unknown`,
    `native_elf` and `failed`. Containers (ZIP/zlib) get their own row and the
    inflated DEX gets a `#inflated` row, so the layers followed are explicit.
    The old generic `packed_payload` limitation is replaced by a summary
    generated from the inventory, and the completeness wording no longer
    assumes the encrypted payload is DEX-named. When a native shell finding and
    an `encrypted_or_unknown` payload coexist, the completeness reasons add
    "an encrypted payload and a native loader are present; the declared
    components probably live in the encrypted payload". No verdict or status is
    changed by these strings.

50. **Launcher priority (supersedes the ordering in item 38).**
    `launcher_kind` now prefers `launcher_icon` (MAIN + LAUNCHER) over
    `home_launcher` (HOME) over `tv` (LEANBACK only) over `car`, with `none`
    when absent. `launcher_categories` records every category seen on a MAIN
    activity/alias. `launcher_present` semantics are unchanged, so a sample
    with LAUNCHER and LEANBACK_LAUNCHER reports `launcher_icon`, not `tv`.

51. **Additional manifest signals.** `registries/manifest_signals.json` (the
    overlay file only) gains `SIG_INSTALL_AND_DELETE_PACKAGES` (both
    REQUEST_INSTALL_PACKAGES and REQUEST_DELETE_PACKAGES, via the new
    `permissions_all_of` key), `SIG_RECORD_AUDIO_NO_VISIBLE_FEATURE`
    (RECORD_AUDIO with no service declaring the `microphone` foreground type,
    via `no_foreground_service_type`), `SIG_NATIVE_SHELL_IN_ASSETS`
    (`native_elf_in_assets`) and `SIG_RANDOM_COMPONENT_NAMES`
    (`random_component_names`). A component name is random-looking when its
    last segment has at least six alphanumerics and either mixes at least two
    digits with two letters or is at least 70% consonants; the signal fires
    when more than half of the declared components qualify. These signals only
    annotate; they never alter a technique status.

52. **Regression fixture form.** The sample-shaped fixture
    (`renamed_packed_sample`) is a builder in
    `tests/fixtures/build.py`, not a committed binary directory, so the
    repository stays small and the bytes are reproducible. It builds a
    99-component manifest with the five sample permissions, a 66-class
    `Ltlydtdl/` androidx re-root, a synthetic ELF with the np-protect JNI
    symbols under `assets/.../x86/`, two high-entropy blobs (`rpaaTzm.vex`,
    `pt`) and a zlib-wrapped valid DEX. Two existing test expectations were
    updated because the registry now legitimately has 14 signals and the packed
    fixture also matches the new microphone signal; no assertion was weakened.

53. **Indicator origin parity (FIX 1).** Phase 6 classifies the class holding a
    string with the *same* `OriginClassifier` as API hits, including the
    renamed-library prefixes found in phase 2 (`DisasmResult.renamed_prefixes`).
    Hits from `library`, `native` and `asset_name` origins are always `weak`,
    whatever the registry strength, so a `password` string in
    `Ltlydtdl/credentials/...` cannot satisfy a strong indicator clause while
    the same string in an app class is `strong`. Native strings and asset names
    keep their own origins; only the origin classifier changed, not the
    registry.

54. **Boundary-aware indicator matching (FIX 2).** `string_contains` values are
    matched by one of four rules: values of at most four alphanumeric
    characters match whole tokens (split on non-alphanumerics and camelCase
    boundaries); values that start with a dot are file extensions and must end
    the string or precede a quote, slash, backslash or whitespace; longer pure
    alphabetic values must be a whole token; everything else keeps
    case-insensitive substring matching. `package_name` (token boundaries) and
    `intent_action` (exact) keep their semantics; `uri_scheme`, `host_or_path`,
    `content_uri` and `mime_type` keep substring matching because their values
    are punctuation-heavy fragments. CamelCase counts as a token boundary, so
    `XposedBridge` matches `xposed` while `exposeDummy` does not. No registry
    value was edited.

55. **Generic-tier evidence (FIX 3).** A hit is capability (non-generic)
    evidence only when its origin is `app` *and* its tier for that technique is
    not `generic`. App-origin hits in the `generic` tier, library-origin hits in
    any tier, `apis.generic` clause outcomes and `apis_corroboration` clauses all
    contribute to `generic` only. The clause itself still passes on app-origin
    hits in its own tier (as before), so `detected` remains reachable when the
    rule also contains non-generic evidence, but a technique whose only matched
    evidence is generic now lands on `context_required`.

56. **Loader cap (FIX 4).** `manifest_any` became `required_manifest`: only
    manifest evidence with `strength == "required"` that is satisfied may lift
    the cap. Corroborating permissions (storage access for F08) never do, and
    library hits are not capability evidence. The cap applies when every
    app-origin non-generic hit comes from a loader-context class, and the
    reason text is "[CAP] evidence only from loader/unpacker classes
    (corroborating permissions do not lift this cap)". Because this is a
    deliberate behaviour change, `test_storage_permission_keeps_f08_detected`
    was renamed to `test_storage_permission_does_not_lift_the_loader_cap` and
    now asserts `partial_evidence`; no assertion was weakened.

57. **Library-only grouping (FIX 5).** Every technique and feature carries
    `evidence_origin_summary` (`app`, `library_only`, `mixed`) derived from the
    origins of its related hits and indicator hits; no evidence counts as
    `app`. In the HTML only, features whose strongest technique is
    `context_required` and `library_only` move to a collapsed "Library-only
    evidence (not attributed to app code)" section, and the header card counts
    them. `report.json` is unchanged, and no status is affected.

58. **Dropper locator (FIX 6).** The instruction trace lives in
    `p2_disasm/trace.py` rather than in `p7_args/droppers.py`: importing the
    phase-4/7 packages from the disassembler creates an import cycle
    (`p7_args -> p4_mapping -> p2_disasm`). The tracer records only the
    instructions the locator needs (asset/file read or write, cipher, key
    material, XOR, installer steps, `setComponentEnabledSetting`, the current
    method's strings and integer constants). Findings are report-only and stay
    in memory until serialised; the key value is excluded from `to_json`.
    Heuristics documented as approximations: the algorithm is the nearest
    constant containing a cipher name; the key is the last printable 16/24/32-
    byte constant in the method (XOR accepts the last printable constant); the
    asset resolves only when a constant equals an extracted asset path/basename;
    the toggle state is the last integer constant in the method and the target
    is the last string constant, with `target_launcher` true when that string
    names a declared launcher or the class is the launcher itself. The
    completeness used for `dropper_verdict` is the same verdict phase 5
    computed, and `encrypted_payload` findings count as the second condition.

59. **Opt-in static decryption (FIX 7).** `--try-static-decrypt` (default off)
    decrypts only when the locator recorded `key_source: constant_string`, the
    asset resolved, and the algorithm is AES/ECB, AES/CBC with a constant
    16-byte IV, or XOR with a constant key. `cryptography` is an optional
    dependency (`apkscan[crypto]`); its absence is reported as
    `static_decrypt_failed`. PKCS#5/PKCS#7 padding is tried first and the raw
    output second; the result is accepted only with DEX, ZIP/APK or ELF magic.
    Valid bytes are written to `<sample>/unpacked/`; DEX and ZIP payloads get a
    full child report under `<sample>/child/<sha256>/` (linked through
    `parent_sha256`/`children`), while a validated ELF is linked without a DEX
    pipeline. Recursion is limited to depth 2 and 64 MB per payload, and the
    key value is never serialised -- only `key_source` and `key_length`.

60. **Round-5 fixture and one compatibility fix.** `build.dropper_apk` builds
    the sample's shape in `tests/fixtures/build.py`: a `tlydtdl` androidx
    re-root with `password`/`otp`/`xposed`/`.so`/`.enc` strings, a decryptor
    class with `Cipher.getInstance` + `SecretKeySpec` + a constant key +
    `AssetManager.open` + `File.createTempFile`/`FileWriter`, an installer class
    with the full `PackageInstaller` chain, a receiver with
    `setComponentEnabledSetting` and the five false substrings from the sample,
    and a loader class that supplies the F08 evidence. The decryptor writes with
    `FileWriter` rather than `FileOutputStream` so the only F08 write evidence
    stays in the loader class; the sample uses `FileOutputStream`, and that
    difference is deliberate in the fixture only. `_kind_name` in
    `androguard_compat.py` now catches Androguard's own `IndexError` from
    `DALVIK_OPCODES_FORMAT`, which previously aborted kind resolution for
    `const/4` and lost the integer constant needed by the toggle state; the
    literal fallback then runs as intended.

61. **Origin: app means trusted, not "not a library" (round 6, A).** A class is
    `app` only under the manifest package, under the package of a
    manifest-declared component (including the Application and launcher class),
    or in a package whose root is longer than two characters. R8/ProGuard roots
    of one or two characters (`La/a/`, `Lq/a;`, `Lt7/`, `Lk6/`) are `unknown`
    unless a manifest component lives there. `library_fingerprints.json` gained
    `structural_ancestors`: a class whose hierarchy contains a library class
    (for example `Landroidx/appcompat/app/AppCompatActivity;`) is `library`
    even when its own name is obfuscated. The check runs after the trusted-prefix
    check, so an app activity in the manifest package is never reclassified.
    Phase 4 maps every non-app origin to the generic tier, and each technique
    exposes `library_evidence` (api, origin, reason, class, method, line) so the
    report can show it separately.

62. **Seed-level demotions (B).** `registries/seeds/feature_registry.tsv` moved
    these ids to the generic tier: F01_T01 (all view/window capture),
    F19_T03 (MediaProjection, Bitmap, Canvas, decor view), F29_T01
    `getRunningAppProcesses`, F40_T02 `Build.MODEL`, F54_T01 `WifiManager`,
    F10_T04 SharedPreferences/Cursor/SQLite, F15_T04 `Uri.parse`/`URL`,
    F08_T01/T02/T03 File, FileInputStream/OutputStream and BufferedReader,
    F05_T01/F06_T01/F07_T01/F09_T01 `ContentResolver.query/openInputStream/delete`,
    F50_T02 `SmsManager`, and the MediaRecorder output methods in F31_T01/F32_T01.
    The audio source call (`setAudioSource`) stays contextual and is
    argument-gated. `JobScheduler.schedule` moved the other way, from contextual
    to supporting for F37_T03, because it is a direct scheduling capability.
    Rule tiers were adjusted only where the demotion emptied a clause. The API
    registry is
    unchanged.

63. **Indicators: exact provider URIs, shell commands and C2 dispatch (C/F).**
    Six sets were added to `feature_registry_meta.json`:
    `IND_SMS_URI`, `IND_CALL_LOG_URI`, `IND_BROWSER_HISTORY_URI`,
    `IND_SHELL_COMMANDS`, `IND_C2_TOKENS` and the synthetic `IND_C2_DISPATCH`;
    `IND_CONTACTS_URI` gained `content://contacts`. `content_uri` matching is
    anchored (start boundary plus end, `/`, `?`, `#` or `;`) and the new
    `command` type matches whole tokens/phrases. F05_T01, F06_T01 and F07_T01
    now require their provider URI set plus the permission; when the permission
    is absent but app-origin API and indicator evidence exist, the technique is
    `detected` with `permission_missing: true`. `IND_C2_DISPATCH` is synthesised
    when three or more distinct `IND_C2_TOKENS` values occur in one class method,
    and is optional corroboration for F28_T03. F15_T01 also accepts the Chrome
    bookmark/history provider URIs; F35_T03 lists shell command strings weakly.
    The registry count check moved from 22 to 28 sets.

64. **`setComponentEnabledSetting` and audio are argument-gated (D).** F36_T01,
    F39_T01, F31_T01 and F32_T01 carry `arg_gate_status: context_required` and
    `arg_constraints` for state 2, `DONT_KILL_APP` 1 and the target
    ComponentName, or for the audio source constant. An unresolved argument
    caps at `context_required`; a violated one is `not_detected`. A string where
    an integer constant is required now counts as unresolved rather than
    violated (`p7_args/args.py`).

65. **Manifest and capability gates (E).** Accessibility techniques are
    `not_detected` unless a declared service with `BIND_ACCESSIBILITY_SERVICE`
    is app-origin and extends `AccessibilityService`; the CLI annotates the
    parsed services after disassembly. Any technique with required component
    evidence (notification listener, device admin, custom IME) is
    `not_detected` when no component declares that permission. F25_T02 requires
    `SYSTEM_ALERT_WINDOW` and app-origin overlay window calls; F26_* require
    `typeViewTextChanged`/`typeAllMask` or a custom IME; F29_T01 requires an
    overlay or WebView form plus a known target-package list.

66. **Packed payloads (G).** `Engine` takes `payload_unresolved` from
    `bool(encrypted_payloads) and verdict != "complete"`. In that mode every
    technique outside F35/F36/F37 becomes `not_evaluated` with
    `cap_reason: payload_unresolved`, replacing partial evidence from loader or
    library classes. This supersedes the older loader-cap expectation on the
    packed fixture; the loader cap itself still applies to complete samples.

67. **Report and tests (H/I).** Every technique evidence item now carries
    `origin`, `api_id`, `class_name`, `method` and `line`; techniques expose
    `cap_reason`, `permission_missing` and `library_evidence`. `report.json` and
    the HTML gained a "Why not detected" table with the unsatisfied required
    clauses and the cap for each partial/context-required technique.
    `tests/fixtures/build_round6.py` models the file-manager, cleaner and
    SMS/contact/call-log shapes; `tests/test_review_round6.py` covers them, the
    demoted-API matrix, library evidence, anchored URI/command matching and the
    packed `not_evaluated` rule. The obsolete expectations in
    `test_matching.py`, `test_obfuscated_origin.py`, `test_packed_sample.py` and
    `test_review_round5.py` were rewritten to the new policy rather than
    loosening assertions. The suite is 159 passed.

## Seventh review round (J: scan-all, evidence origin, reachability)

68. **No class is skipped.** Every class in every DEX (including nested and
    analyst-supplied DEX) is disassembled and every actual `invoke-*`
    instruction is matched. No package prefix short-circuits scanning. The
    `library_policy.denylist_prefixes` list is now only a **hint** in origin
    classification: a prefix match without structural or signature evidence
    yields `unknown` + `origin_reason=library_name_hint:<prefix>`, never
    `library` and never `app`.

69. **Evidence for an origin.** App: the manifest package and declared
    components (high confidence). Library: a structural ancestor from
    `library_fingerprints.json`, a renamed-library root, or at least
    `LIBRARY_METHOD_SIGNATURE_MIN` (2) distinct method signatures the class
    itself declares, matched against the new `method_signatures` section
    (okhttp3, okio, retrofit2, gson, glide). Manifest ownership is checked
    before the structural rules so an app `MainActivity extends
    AppCompatActivity` stays app; a manifest-declared library component is
    treated as app-owned by declaration. Unattributed non-obfuscated classes
    remain `app` with `origin_confidence=low` (needed for `analyze-dex` and
    obfuscated samples), reported by the `low_confidence_app_share` limitation.

70. **Reachability phase (`p11_reach`, phase 3.5).** The graph is built during
    disassembly: `invoke-*` operands are edges, and `const-string` values that
    name an analysed class are reflection targets. Targets are resolved against
    the class hierarchy (`Lcls;->member(desc)` on the class or an app ancestor).
    Entry points: manifest components and the Application class, lifecycle and
    callback methods (`LIFECYCLE_METHODS`), `<clinit>`, `Thread`/`Runnable`/
    `AsyncTask`/`Callable`/`Handler` targets, listener callbacks
    (`CALLBACK_INTERFACES`), and reflected classes. BFS is multi-source and
    bounded by `reach_max_bfs_hops` (64); reported paths are capped at
    `reach_max_path_hops` (12). With no resolvable entry point every hit is
    `unknown`, so nothing is called dead without evidence.

71. **Behaviour gating.** Mapping routes app-origin hits with
    `reachable_from_entry is False` to a separate `dead_code` bucket; the
    engine excludes that bucket (and any hit flagged unreachable) from
    non-generic and generic counts, lists it in `technique.dead_code_evidence`
    and the `dead_code_evidence` limitation, and never raises a status from it.
    `detected` additionally requires at least one reachable app-origin
    capability hit when reachability ran; if only unknown-reachability app hits
    exist the status is capped at `partial_evidence` with
    `cap_reason: reachability_unknown`. Library-origin hits remain
    `library_evidence` regardless of reachability. `--no-reachability` skips
    annotation entirely (`enabled: false`) and restores the phase-6 statuses.

72. **Reporting.** `report.json` gains `reachability` (enabled, entry-point
    kinds/counts, graph and reached node counts) and `stats.entry_points`,
    `reachable_hits`, `unreachable_hits`, `unknown_reach_hits` (app-origin hits
    only). The HTML adds reachability cards, a Reachability section, and
    reachability/entry-path columns in the evidence and API tables, plus a
    separate dead-code table per technique (dead hits are not repeated in the
    API table). The CLI echoes phase 4 (reachability) before phase 5 (mapping)
    and writes `reachability.json` on every run.

73. **Manifest-signal overlay unchanged.** The `SIG_FOREIGN_PACKAGE_ACTION`
    overlay still excludes platform/library-prefix actions and components from
    its own annotation. Signals never change a technique status or evaluation,
    so this presentation-only heuristic is not an origin or scan decision; it
    was left as the round-3 false-positive fix it is.

74. **Tests.** `tests/fixtures/build_reach.py` models the three-way case in one
    APK (reachable app call, unreachable app call, structurally-library
    `La/b;` class); `tests/test_reachability.py` checks detection,
    `dead_code_evidence`, `library_evidence`, the `--no-reachability` restore
    and the per-hit fields. Existing fixtures whose worker methods had no
    caller gained the declared launcher that calls them
    (`build_round6.cleaner_dex`, `build_round6.nobra_dex`,
    `build.dropper_dex`, `build.packed_components_dex`) instead of weakening
    assertions. `test_matching.py` now asserts that a denylist prefix is only a
    hint. No real sample (Launcher3 or otherwise) is present in this workspace,
    so the round's report was verified on the synthetic fixtures only.

75. **Intent frames and reach classes.** Each reached method records which
    entry point reached it (`entry_origins`) and a `reach_class`:
    `app_reachable` for an app entry, `library_driven` for a library manifest
    component (WorkManager's `SystemJobService`), `unknown` when the entry's own
    ownership cannot be decided. A path is only app capability when its entry
    is app-origin, and `reach_intent_frame` records the first app-origin frame
    whose callee is library/unknown code. A `library_driven` app-origin hit is
    excluded from `_is_non_generic` and reported in `library_evidence`; it can
    never raise a status. Entries from unknown-origin classes are annotated
    `reachable_from_entry=None` so their techniques cap at `partial_evidence`
    (`reachability_unknown`) instead of claiming they run. Declared components
    contribute their lifecycle methods as entry points whatever their origin,
    so a declared library service is a LIBRARY entry, not a dead end.

76. **Fingerprint fixes.** `method_signatures` never matched real DEX output
    before: Androguard's `EncodedMethod.descriptor` contains a space between
    parameters (`(Ljava/lang/String; Ljava/lang/Class;)...`) while the registry
    stores compact descriptors, and the phase-2 classifier received an empty
    `class_signatures` dict by value (`... or {}`), so signatures found during
    the pass never reached the hits. Both are fixed; the dict is now shared by
    reference. `library_fingerprints.json` gains androidx
    (appcompat/fragment/recyclerview/lifecycle/work/room/core), google
    (gms/firebase) and grpc method signatures, plus a `characteristic_strings`
    section (two distinct literals per family) for renamed copies whose methods
    are renamed as well. Class string constants are collected during the same
    disassembly pass (`DisasmResult.class_strings`, bounded sample). Explicit
    library fingerprints now outrank the package of a declared component;
    an exactly declared class is app/high even in a short obfuscated root.

77. **Tests (round 7b).** `build_reach.py` now also models a library wrapper
    (gson signatures) called by the app entry point, which calls back into app
    code (intent frame, `detected`), and a manifest-declared library service
    (`Lq/z;`, gson signatures) that is `library_driven` and cannot raise F20.
    `test_reachability.py` asserts the intent frame, `reach_class`,
    `library_driven_hits`, the 8-hop cap and the library-only APK; it also
    asserts a library component's hits are `library_evidence`, not dead code.
    `test_matching.py` adds characteristic-string and declared-component
    fingerprint cases. Suite: 167 passed.

78. **Reachability is opt-in (round 9).** Phase 3.5 only runs with
    `--call-graph`; without it `Disassembly` records neither method nodes nor
    edges, `analyze_reachability` is never called, hits keep their origin only,
    and `report.json`/`api_matches.json` omit every `reach_*` key (a recursive
    prune is applied at write time). `--no-reachability` is a deprecated alias
    that does nothing in normal mode and falls back to the graph-free engine.
    `reachability.json` is written only with `--call-graph --debug`.

79. **Graph edges beyond invoke-*.** With `--call-graph` the same pass also
    records `new-instance` constructor edges and callback edges: listener
    registration (`setOnClickListener`, `setOnCheckedChangeListener`, …),
    `Handler.post`/`postDelayed`, `Thread.start`, `Executor.execute`/`submit`/
    `executeOnExecutor`. A name-only edge (`Lcls;->run`) resolves to the first
    overload with that name, so the target need not have been seen yet.
    Thread/Runnable targets are also direct entry points, which over-approximates
    reachability but never hides an app entry point.

80. **Incomplete reachability, not dead code.** Unreached methods are reported
    `unreachable` only when the analysis can prove absence. App-origin loader
    or native-load sites, unresolved reflective calls, an unpacked
    encrypted/unknown payload, a native loader with JNI exports, or a
    manifest component missing from the analysed DEX make the result
    `unknown` (`reachability incomplete: <reason>`), so those techniques cap at
    `partial_evidence` instead of being called dead. This is deliberately
    conservative: with `DexClassLoader` in app code, almost nothing is provably
    unreachable.

81. **Dynamic loading needs no graph.** All loader/reflection call sites are
    recorded during disassembly in both modes; only their origin (and, in
    call-graph mode, reach class) is decided afterwards. The constant loaded
    path/class name comes from a per-method register map of `const-string`
    values that is cleared on any other write to the register; anything else is
    `unresolved`. The banner requires an app (or unknown) origin and, for
    reflective/class-loading APIs, an unresolved target, so an ordinary
    `Class.forName("com.example.Foo")` does not raise it. Library call sites
    stay in `library_dynamic_loading` unless `--call-graph` proves app code
    drives them.

82. **Two report layouts and verified links.** `report.html` is a single
    template with clearly separated sections selected by `mode`; normal mode
    contains no reachability columns, paths, dead-code or "why not detected"
    table. Viewer pages are written only for files the report references
    (at most 300). Links are relative, percent-encoded and point at
    `#L<line>` anchors whose ids are emitted from the same line counter as the
    smali files. A missing target or a path escape renders as plain text;
    nothing is ever emitted as a link to a file that was not written. Manifest
    components link to a rendered `viewer/manifest.xml.html` line when the
    decoded manifest is textual, otherwise to `manifest.xml`.

83. **Tests (round 9).** `build_callgraph.py` adds the four-case fixture (same
    SMS API reachable, dead, library-driven, and via `Thread.start`), loader
    fixtures with a missing declared component and an optional encrypted blob,
    a library-only loader APK and an inner class (`Foo$1`). Normal-mode
    `test_reachability.py` now passes `--call-graph`; the old
    `--no-reachability` test became a normal-mode test. Suite: 178 passed.

84. Reachability is computed once per root category (app, manifest-library,
    heuristic) and classification reads the whole set of categories that reach
    a method. BFS discovery order is never used to decide app versus library
    (An earlier implementation labelled an app path library_driven when a library component was
    closer).
85. A heuristic root (ordinary lifecycle method, static initializer, thread or
    listener target) yields `possibly_reachable`, not `app_reachable`, and never
    raises a technique to detected on its own.
86. Constant class-name strings are call edges from the caller, never entry
    points: a reflected class name in dead code cannot make that class run.
87. The dynamic-loading banner needs proven app origin. Unknown origin is not
    app evidence; library and constant-target reflection is informational.
88. Only a real loader reachable from app code, an undecrypted payload, a
    native loader or a missing declared component may make reachability
    incomplete. Reflection never does.
89. Debug artefacts are opt-in. The default report keeps the extracted `dex/`
    directory (the analysed input) but no per-phase JSON/JSONL files.
90. An installed wheel resolves registries from its own packaged copies; the
    repository copies under `registries/` stay the source of truth and a test
    asserts the two are byte-identical.
91. Class, method and location columns of every evidence table link to the same
    recorded `smali_file` + evidence line. The link target is the location the
    disassembler recorded, never a path rebuilt from a class descriptor, so
    multidex, inner classes, overloaded methods and unusual filenames resolve
    correctly.
92. `ReportLinks.prepare()` still stops pre-generating viewer pages at 300, but
    a page a displayed finding needs is written on demand up to 1500 pages. A
    missing source file or an out-of-range line renders as plain text rather
    than a dead anchor.
93. The HTML dynamic-loading section shows at most 20 findings across all five
    collections combined, deduplicated and prioritised for the analyst. The
    detection result, the banner, completeness and `report.json` are unchanged;
    the limit is presentation only.
94. Viewer pages are generated for displayed dynamic findings only; findings
    omitted from the HTML do not cause extra viewer files unless some other
    displayed evidence (for example a reach path) needs the page.
95. Registry count validation reads expected_counts from the registry when present. A mismatch is still a warning; the count
    check is never removed to silence it.
96. Registry errors and warnings are shown as such in the HTML; informational
    validation messages (optional corroboration, inactive APIs, the
    registry-wide API000201 reference in F10_T01, composite technique
    requirements, the acyclic dependency graph and the registry counts) stay in
    a collapsed section and in `report.json`.

## v3 registry and provider access

97. **Contacts, call log and the SMS database are detected by URI, not by API.**
    A `ContentResolver` call means nothing on its own, so the sink method decides
    the operation and the *resolved* `Uri` decides the data. Everything else
    (incoming SMS, sending SMS, SIM/IMEI/operator, call control, notification
    listener, intents, boot/foreground persistence) stays API-based with a
    handful of distinctive APIs each.

98. **Provider sinks reuse the API machinery.** Each entry of
    `provider_sinks` becomes an `ApiEntry` in `Registries.sink_entries` and is
    matched by the normal `ApiIndex`/`Matcher`, so origin classification,
    contract checks, reachability and library handling are identical to API
    hits. Sinks are excluded from `api_entries`, so `expected_counts["apis"]`
    stays the API-only count (55).

99. **`uri_arg.index` is the explicit-argument index** (receiver dropped, wide
    pairs collapsed), the same convention as `arg_index` everywhere else:
    `ContentResolver.query`/`insert`/`update`/`delete`/`bulkInsert`/
    `open*`/`registerContentObserver`/`applyBatch`/`acquireContentProviderClient`
    are 0, `CursorLoader(Context, Uri, ...)` is 1,
    `AsyncQueryHandler.startQuery(token, cookie, uri, ...)` is 2, and the static
    `ContentProviderOperation.newInsert(uri)` is 0.

100. **Operation mapping.** `openInputStream` → `read`, `openOutputStream` →
     `write`, `openFileDescriptor`/`openAssetFileDescriptor`/
     `acquireContentProviderClient` → `open`, `registerContentObserver` →
     `observe`, `applyBatch` → `write`. Read techniques accept
     `["read","open"]`, write techniques accept `["write","delete"]`.
     *Documented limitation:* an `openFileDescriptor(uri, "w")` is reported as
     `open` and therefore only satisfies the read technique; the mode string is
     not modelled. `applyBatch(String authority, ...)` names an authority with
     no per-operation detail, so it can only raise the write technique.

101. **Resolution levels.** `resolved` = every candidate is known, `partial` =
     some candidates known (or a base `Uri` known and the appended segment
     not), `unresolved` = nothing known. `detected` accepts `resolved` and
     `partial`; a `partial` hit is flagged in the report with its authority
     set, and the sink provably touches the resource through at least one
     candidate. `unresolved` never detects.

102. **The unresolved-URI gate is per operation.** An app-origin sink call
     whose `Uri` cannot be resolved turns `not_detected` provider techniques
     whose clause lists that operation into `context_required`,
     `cap_reason: provider_uri_unresolved`, with a reason containing
     `ContentResolver call with unresolved URI`. Because contact, call-log and
     SMS reads share `read`, one unresolved read call marks all three read
     techniques as context, never as a detection. The gate runs only for a
     `not_detected` technique and only for `reachable != False` app hits.

103. **Permissions never decide a provider technique.** `READ_CONTACTS`,
     `WRITE_CONTACTS`, `READ_CALL_LOG`, `WRITE_CALL_LOG`, `READ_SMS`,
     `WRITE_SMS` are corroborating: a missing one sets `permission_missing=true`
     and changes no status (this is the E1 fix — the old `[GATE]` block promoted
     `partial_evidence` to `detected` for a permission plus a strong indicator
     without checking the rule).

104. **E2.** A satisfied `manifest.permissions`/`manifest.components` clause is
     never non-generic behavioural evidence, so an APK that only declares
     permissions stays `not_detected` with no `partial_evidence`.

105. **E3.** `_pipelines` no longer raises when a technique is
     `declared_unverified` while its `manifest.components` clause failed;
     `check_declared_unverified_consistency` records a limitation
     (`declared_unverified_inconsistent`) instead of aborting. A manifest that
     declares `RECEIVE_BOOT_COMPLETED` with no boot receiver therefore yields
     `not_detected` for F12_T01, no crash, and F12_T01 is not listed in
     `declared_unverified` (its required component clause failed).

106. **"Intent access" (F10) rests on the resolved destination.** The three
     techniques are: F10_T01 *launch a sensitive system settings action* — the
     action of the Intent that really reaches a sink is in
     `IND_SENSITIVE_SETTINGS_ACTIONS`; F10_T02 *start another app or component
     by package/class* — an explicit `external_app` destination; F10_T03
     *invoke a system capability through an implicit intent* — a
     `system_capability` destination (camera, dialer, messaging, browser, share
     sheet, picker). It is **not** a claim that the settings change happens, nor
     that data is exfiltrated. A settings string with no sink call is not a
     detection, and a `startActivity` call whose Intent cannot be followed never
     is either: unresolved intents are counted, not reported as findings. An
     Intent that targets the app's own package or a declared component is
     `own_app` and never a finding. A package-specific factory
     (`getLaunchIntentForPackage`) counts as explicit because it pins the app.

107. **Call intent strengths.** `android.intent.action.CALL` is `strong` and can
     satisfy F11_T01 on its own (it dials immediately);
     `android.intent.action.DIAL` and the `tel:` scheme are `weak`, so a plain
     dialer link is recorded but never detected. `IND_USSD_FORWARDING`
     (`tel:*21*` …) is `strong` but F11_T03 also requires `CALL_PHONE` in the
     manifest, because the code must be dialled.

108. **API-status assumptions.** `TelephonyManager.getLine1Number`,
     `getSimOperator*`, `getSimSerialNumber`, `getImei`/`getMeid`/`getDeviceId`,
     `SubscriptionInfo.*` and `ServiceState.*` are treated as primary evidence:
     they have no other common use in ordinary apps. Permissions
     (`READ_PHONE_STATE`, `READ_PHONE_NUMBERS`, `CALL_PHONE`, `SEND_SMS`) are
     corroborating except for F02_T01 (`SEND_SMS` required) and F11_T03
     (`CALL_PHONE` required). API levels are not modelled: `getImei` (26+),
     `sendTextMessageWithoutPersisting` (31+), `SubscriptionManager.getPhoneNumber`
     (33+) are matched by signature only.

109. **One API belongs to one feature.** No signature is referenced by two
     features (checked when building the table below: 55 of 55 signatures are
     used). `createFromPdu`/`getMessagesFromIntent` appear in both F01
     techniques (same feature): F01_T01 for the receive call, F01_T02 as the
     "obtain" side of the content read.

110. **Notification listener overrides.** `onNotificationPosted`/
     `onNotificationRemoved` are `callback_override` entries, matched when the
     app class overrides the callback, so a listener that never calls
     `getActiveNotifications` still satisfies F09_T01 as long as the service is
     declared with `BIND_NOTIFICATION_LISTENER_SERVICE`. F09_T02 (content
     extraction) requires F09_T01 plus a `StatusBarNotification`/
     `Notification.extras` call.

111. **Resolver is a basic-block dataflow, not a linear scan.** Reaching
     definitions are computed per method so a branch merge yields two candidate
     Uris while ordinary register reuse (a `StringBuilder` scratch register)
     does not. Inter-procedural resolution follows parameters to app call sites
     (depth 3, 8 call sites per parameter), fields are indexed once
     (one pass, 20 writes per field) and each sink call has a 1.5 s budget. A
     switch's non-fall-through successors are not followed, so a candidate can
     be missed there (never invented); misses degrade to `partial`/`unresolved`.

112. **Known non-target authorities resolve to `other`.** MediaStore,
     Settings, CalendarContract, Browser/Downloads and the CallLog providers not
     in the table map to `other` (with their static fields), so they produce no
     detection *and* no `context_required` noise.

113. **Fixtures and tests.** `tests/fixtures/build_v3.py` builds the APKs in
     memory (dexgen), and `tests/test_registry_v3.py` asserts the status of
     **every** technique (not only the target) for 16 provider positives,
     6 provider negatives and 30 API/feature scenarios, plus the E1/E2/E3
     regressions and the generator's consistency check.

114. **Every emitted smali line is exactly one physical line.**
     `apkscan/common/lines.py` owns both directions: the disassembly
     `LineBuffer` passes every line through `escape_control_characters`, and a
     `const-string` literal is re-rendered from `insn.literal` through
     `_smali_escape` (= `escape_smali_string`), which escapes backslash, double
     quote, `\n`/`\r`/`\t`, every other character below 0x20, 0x7f-0x9f and
     U+2028/U+2029 (as `\uXXXX`). Androguard's `get_output()` embeds the raw
     constant, which is why the re-render exists: a raw form feed or U+2028
     used to split one instruction into two physical lines.

115. **The viewer splits on `\n` and nothing else.**
     `common.lines.split_lines` replaces `str.splitlines` for smali and manifest
     text in `p10_report` (viewer pages, component lines, manifest view), so the
     viewer cannot number a file differently from the writer's counter. A
     single trailing terminator is dropped, so element `n - 1` is line `n`.

116. **Evidence points at the matched instruction.** `EvidenceItem.line` is the
     written line of the matched `invoke-*` (the same counter that writes the
     file), `method`/`caller_method` name the containing method and
     `class_name` the containing class. A `callback_override` match points at
     the `.method` declaration itself. The HTML evidence tables always show
     class AND method next to the link plus a `line N` link, so two obfuscated
     classes with the same method name stay unambiguous.

117. **Exported components are computed, not copied.**
     `manifest.components[].exported` is now the effective bool:
     `android:exported="true"` when the attribute is present, otherwise true
     only when the component declares an intent filter **and** targetSdk < 31
     (an unknown/empty targetSdk predates the API-31 rule and keeps the old
     default). `exported_attr` keeps the raw attribute text, `exported_bool` its
     parsed value (used by the signal matcher) and `exported_implicit` marks the
     intent-filter case. report.json keeps every declared component.

118. **The HTML lists only exported components that have a permission guard.**
     Heading `Exported components with a permission guard (X of Y exported,
     Z total)`, and the table holds exactly the components that are exported
     *and* declare a non-empty `android:permission`. An exported component
     without a guard is counted in the heading but not listed (it is startable
     by any app, so it says nothing about how the app protects itself); an
     empty set renders "No exported component with a permission guard." The
     TYPE column is the bare type with `implicit export` as a small muted
     second line. `report.json` keeps every declared component with `exported`
     and the derived `permission_guard` bool.

119. **No "reachability not analysed" noise.** The normal-mode info banner and
     the `Modelled reachability | not analysed` table row were removed. With
     `--call-graph` the reachability section, the stats cards and the table row
     are shown exactly as before.

120. **Manifest signals are pruned to the 15 features.**
     `registries/manifest_signals.json` (catalog `manifest_signals_2_0`) keeps
     `SIG_SMS_PERMISSIONS`, `SIG_NOTIFICATION_LISTENER`, `SIG_BOOT_RECEIVER`,
     `SIG_FOREGROUND_SERVICE` and the pre-existing
     `SIG_ACCESSIBILITY_SCREENSHOT`. Removed: default SMS role,
     `SIG_KEYGUARD_FULLSCREEN`, `SIG_BATTERY_EXEMPTION`, call-state monitor,
     usage stats, media projection, foreign-package action, cleartext, no
     launcher, installer role, microphone, native-shell-in-assets and
     random-component-names. The HTML shows name, severity (status) and at most
     three matched items plus `+N more`; `exclusions` is no longer rendered
     (it stays in report.json) and the description column was dropped.
     Manifest signals still never change a technique status.

121. **Regression coverage for the format changes.** `tests/test_report_links.py`
     opens the written smali for every evidence item of every v3 fixture
     scenario, asserts the recorded line is the matched instruction (or the
     callback declaration), that the sink `Class;->member` appears there, that
     the nearest preceding `.method` is the evidence's caller method and that
     the viewer's `id="L<N>"` span contains the same text. It also covers a new
     `provider_control_chars` fixture that puts every line-breaking character
     in a const-string before the sink call, and the exported/signal/reachability
     presentation rules above.

122. **Provider evidence links the feature line, not only the sink call.**
     `UriResolver` records, for every resolved/partial sink call, the
     instruction that supplies the decisive authority/path literal: a
     `const-string` (`origin_state="literal"`) or an `sget` of a Uri field
     (`origin_state="field"`). The location is a full `feature_location`
     (`smali_file`, physical `line`, `offset`, `class_name`, `method`,
     `instruction`), so it can name a different method or class than the sink
     (a parameter from a caller, an app field written in `<clinit>`, an
     inter-procedural read). Composed Uris (withAppendedPath, Uri.Builder,
     StringBuilder) use the part that carries the authority as the feature
     line and list the other literals as `origin_parts`. The line comes from
     the written smali file through `split_lines` with a
     `(method, descriptor, offset) -> line` index, never from a recomputation,
     so it cannot drift from the viewer. When no origin can be followed,
     `feature_location` is a copy of `sink_location` and
     `origin_state="unresolved"`; nothing is guessed. Detection, resolution
     level and resources are unchanged.

123. **`report.json` compatibility for provider evidence.** `line`,
     `smali_file` and `location` keep pointing at the sink call (the
     `ContentResolver` invoke); `sink_location` states that explicitly and
     `feature_location`/`origin_parts`/`origin_state` are additive. The HTML
     evidence row links the feature line first, labelled with what it shows
     (`line 246 · "content://sms"`), and adds a smaller `call: line N` link for
     the sink; the class/method column names the method that contains the
     feature line and adds `sink in Class -> method` when the sink differs.
     Both lines are anchored in the viewer.

## v3 feature and technique table

| id | evidence | rule | why safe |
| --- | --- | --- | --- |
| F01_T01 | `SmsMessage.createFromPdu`, `Telephony$Sms$Intents.getMessagesFromIntent`; strong action `Telephony.SMS_RECEIVED` | any_of: `apis.primary` ≥1 **or** `intent_action` indicator ≥1; `RECEIVE_SMS`/`READ_SMS` + declared SMS receiver corroborating | only SMS receivers parse PDUs; permission and receiver alone satisfy no clause |
| F01_T02 | the F01_T01 obtaining APIs (primary) plus `SmsMessage.getMessageBody`/`getDisplayMessageBody`/`getOriginatingAddress`/`getDisplayOriginatingAddress`/`getEmailBody`/`getEmailFrom`/`getTimestampMillis`/`getPdu`/`getUserData`/`getServiceCenterAddress` (supporting) | `api_pair_same_method`: one obtaining call **and** one content getter, both app-origin, in the same method; a getter alone is generic (≤ `context_required`) | a content getter can be called on an `SmsMessage` built anywhere, so it is never evidence on its own; the same method ties the read to the obtained message |
| F02_T01 | `SmsManager.sendTextMessage`, `sendMultipartTextMessage`, `sendDataMessage`, `sendTextMessageWithoutPersisting` | all_of: `apis.primary` ≥1; `SEND_SMS` **required** (missing → at most `partial_evidence`) | these APIs only send SMS; no supporting/generic tier |
| F02_T02 | `IND_SMS_COMPOSE_URI` + `IND_ACTION_SENDTO` | all_of: both sets ≥1 | both required, so a plain `ACTION_SENDTO` (mail/share) or a bare `sms:` string fails |
| F03_T01 | `getSimState`, `hasIccCard`; strong action `SIM_STATE_CHANGED` | any_of: `apis.primary` ≥1 **or** `intent_action` ≥1 | API pair is SIM-specific; the broadcast action is a system constant |
| F04_T01 | `getNetworkOperator`, `getNetworkOperatorName`, `ServiceState.getOperatorNumeric`, `getOperatorAlphaLong` | all_of: `apis.primary` ≥1; `ACCESS_NETWORK_STATE` corroborating | operator getters have no UI-only use; permission cannot decide |
| F05_T01 | `getSimOperator`, `getSimOperatorName`, `SubscriptionInfo.getCarrierName`/`getMccString`/`getMncString` | all_of: `apis.primary` ≥1 | SIM (not network) operator; `read` of a subscription record |
| F06_T01 | `TelephonyManager.getLine1Number`, `SubscriptionInfo.getNumber`, `SubscriptionManager.getPhoneNumber`, `TelecomManager.getLine1Number` | all_of: `apis.primary` ≥1; `READ_PHONE_NUMBERS`/`READ_PHONE_STATE` corroborating | number getters are the capability itself; no permission gate needed |
| F07_T01 | `getImei` (both overloads), `getDeviceId`, `getMeid` | all_of: `apis.primary` ≥1; `READ_PHONE_STATE` corroborating | hardware identifiers, single-purpose APIs |
| F08_T01 | `getSimSerialNumber`, `SubscriptionInfo.getIccId` | all_of: `apis.primary` ≥1 | ICCID only; distinct from F07 (no API shared) |
| F09_T01 | `getActiveNotifications` or an override of `onNotificationPosted`/`onNotificationRemoved`; declared `NotificationListenerService` with `BIND_NOTIFICATION_LISTENER_SERVICE` | all_of: `manifest.components` ≥1 **and** `apis.primary` ≥1; component evidence **required** | needs both the declared listener and listener code; the permission string alone cannot pass |
| F09_T02 | `StatusBarNotification.getNotification`/`getPackageName`, `Notification.extras` | all_of: `apis.primary` ≥1 **and** technique F09_T01 | content extraction is only meaningful inside a working listener |
| F10_T01 | `IND_SENSITIVE_SETTINGS_ACTIONS` (10 actions); `Activity`/`Context.startActivity` supporting | all_of: `indicator_set` ≥1 **and** `apis.supporting` ≥1 | see assumption 106: action **and** start call; neither alone detects |
| F11_T01 | `TelecomManager.placeCall`; indicators `ACTION_CALL` strong, `ACTION_DIAL`/`tel:` weak | any_of: `apis.primary` ≥1 **or** strong `intent_action` ≥1; `CALL_PHONE` corroborating | only `ACTION_CALL` is strong, so a dialer link stays `not_detected` |
| F11_T02 | `TelephonyManager.sendUssdRequest` | all_of: `apis.primary` ≥1; `CALL_PHONE` corroborating | USSD is only reachable through this API |
| F11_T03 | `IND_USSD_FORWARDING` (`tel:*21*`…) | all_of: `indicator_set` ≥1 **and** `manifest.permissions` ≥1 (`CALL_PHONE` **required**) | a USSD forwarding code in a string is not a capability without the call permission |
| F11_T04 | `acceptRingingCall`, `endCall`, `Call.answer`/`disconnect`/`reject`, `InCallService.onCallAdded` | all_of: `apis.primary` ≥1; `ANSWER_PHONE_CALLS`/`CALL_PHONE` corroborating | call-state manipulation APIs only |
| F12_T01 | `RECEIVE_BOOT_COMPLETED` **and** a declared boot receiver | all_of: `manifest.permissions` ≥1 **and** `manifest.components` ≥1; both **required** | permission alone is not a capability (E3 case) |
| F12_T02 | `Service.startForeground`, `Service`/`Context.startForegroundService`; declared service | all_of: `apis.primary` ≥1 **and** `manifest.components` ≥1; service **required** | needs foreground code *and* a declared service; the string alone fails |
| F13_T01 | provider `read`/`open` on `contacts` (`com.android.contacts`, legacy `contacts`, `icc`) | all_of: `provider_access` resource=contacts, operations=read/open, min 1, resolution resolved/partial | a URI alone is not evidence; the sink decides the operation |
| F13_T02 | provider `write`/`delete` on `contacts` | same clause with operations=write/delete | a read-only contacts app can never satisfy it |
| F14_T01 | provider `read`/`open` on `call_log` | `provider_access` resource=call_log, read/open | CallLog authority only |
| F14_T02 | provider `write`/`delete` on `call_log` | resource=call_log, write/delete | requires a write-type sink |
| F15_T01 | provider `read`/`open` on `sms` (`sms`, `mms`, `mms-sms`) | resource=sms, read/open | SMS database URIs only |
| F15_T02 | provider `write`/`delete` on `sms` | resource=sms, write/delete | requires a write-type sink |
| F15_T03 | `registerContentObserver` on a `sms` URI | resource=sms, observe | observation only fires for the observe sink, so a read app stays clear |

124. **Non-standard ZIP compression methods are an anti-analysis trick.**
     `zipfile` only knows stored/deflate/bzip2/lzma; Android's loader supports
     stored and deflate and ignores the method field. A `NotImplementedError`
     (or, for a method such as 14 that Python knows but Android does not, a
     decompressor error) triggers a lenient read: the local header is parsed for
     the data offset and the raw bytes are tried as stored (when the sizes
     agree), then as a raw deflate stream, then as stored anyway. A candidate
     is accepted only when it passes a per-entry sanity check (AXML magic or a
     leading `<` for `AndroidManifest.xml`, DEX magic for `classes*.dex`,
     `resources.arsc` magic, and exact `file_size` for anything else), bounded
     by `max_uncompressed_bytes`. The finding
     `nonstandard_compression_method` records the method and the fallback that
     recovered the entry (high for the manifest and DEX, medium otherwise);
     `extraction_failed` is only emitted when every fallback fails, together
     with `manifest_decode_failed` (high) when the entry was the manifest.
     `static_unpack.read_asset` uses the same recovery so an opt-in decryption
     never crashes the run.

125. **ART baseline profiles are never packed payloads.** `assets/dexopt/
     baseline.prof`, `assets/dexopt/baseline.profm`, and any file starting with
     `pro\0`/`prm\0` are exempt from the high-entropy payload check: they are
     high entropy by design and their magic is known.

126. **F01_T02 requires the same *method*, not the same class.** The engine can
     express the pair, so no fallback to class scope is used. An obtaining call
     and a content getter in different methods (even of the same class) do not
     pair; the getter stays generic and the technique is at most
     `context_required`.

127. **Presentation: dynamic code loading is the first section after the
     behaviour findings.** Its banner and findings table were moved there from
     the top of the report; the old duplicate banner is gone and the section
     renders nothing when there are no dynamic findings.

128. **Renamed features.** F01 is "Read incoming SMS" (was "Incoming SMS";
     F01_T01 keeps "Receive incoming SMS (broadcast)") and F13 is
     "Contacts Access" (was "Contacts provider access"). Ids are unchanged.

129. **A class lookup is namespaced by `(dex_source, descriptor)`.** The
     disassembly index, trace, URI resolver, caller/field resolution and
     reachability all keep the source with the descriptor. Base-APK multidex
     keeps Android's first-wins rule: a second base DEX copy of the same
     descriptor is recorded and skipped. Payload DEXes are separate class
     loaders, so the same descriptor is analysed in each payload namespace and
     both copies are written. `duplicate_class_across_dex` is informational.

130. **Smali and viewer paths are short and hashed.** The path is
     `<2 hex>/<sanitized last class name, at most 40 chars>.<10 hex>.smali`
     (and `.smali.html` for the viewer), with the hash over the DEX source and
     the full descriptor. Two DEX files with the same descriptor therefore
     never overwrite each other. On Windows the output root is checked against
     a 255-character budget (`len(str(outdir.resolve())) + 150`); a too-deep
     root falls back to `out/<sha256[:12]>/`. Writes use the `\\?\`
     extended-length prefix. A file that still cannot be written is shown as
     plain text with `(file not written)` and counted in Limitations.

131. **`extraction.dex_sources` is keyed by the written DEX file name.** The
     base `classes.dex` keeps its name; a payload copy gets a hash suffix
     (`classes_1ce72a7a.dex`), so both entries remain distinct in
     `report.json` and `extraction_report.json`.

132. **Payload analysis is a report section, not a new status input.** It
     follows Behaviour findings and Dynamic code loading and shows Path,
     Layers, Outcome, DEX count, Classes and Features found. Recognised
     containers are ZIP/JAR/APK, gzip, bzip2, xz/lzma, tar, zlib, raw DEX and
     ELF; 7z, odex and vdex are recorded only. Encrypted payloads say
     `encrypted - not analysed (use --try-static-decrypt for literal-key
     cases)`. HTML shows 50 rows; `report.json` keeps all rows.

133. **Report layout is fixed.** Tables use `table-layout: fixed`, wrap long
     class names with `word-break: break-all` and `overflow-wrap: anywhere`,
     and never scroll sideways. The component section lists exported
     components that also declare a permission guard. Extraction findings are
     grouped by kind, sorted by severity then entropy, with the first 10 rows
     per kind visible and the rest in a collapsed block.

134. **Intent destinations are resolved over register state.** The resolver
     (`p7_intent/intent.py`) mirrors the URI resolver: reaching definitions,
     setters applied in program order, parameters, fields and helper return
     values followed to depth 3, the same time and size budgets, and the same
     `(dex_source, descriptor)` namespace. It recognises the constructors,
     setters and factories listed in `docs/REGISTRY_CONTRACT.md`, plus
     `const-string` and `sget-object` framework constants. A destination it
     cannot decide is `unresolved` and never detects.

135. **Manifest evidence links point at the exact line.**
     `ManifestEvidence.manifest_line` comes from lxml's `sourceline` over the
     same decoded text the report writes as `manifest.xml`, so the link is
     `viewer/manifest.xml.html#L<n>`: the `uses-permission` element for a
     permission, the owning `<action>` for an intent-filter action, and the
     component's opening tag for a component or its `android:permission`. The
     heading and the highlighted band name the line, and the page scrolls to
     centre it. The "Manifest signals" and "Declared in manifest, not
     confirmed" sections use the same anchors. A binary AXML manifest has no
     viewer page, so the evidence is plain text instead of a link to bytes the
     reader cannot open.

136. **F10 is a table, not an API list.** The report prints one row per
     destination (`WhatsApp (com.whatsapp)`, `Camera app (image capture)`, …)
     with the action/data, the sink kind and three links per finding:
     `destination: line N`, `built: line N`, `call: line N`. The generic
     `startActivity` API rows are no longer listed under F10, because the start
     call alone is not evidence for this feature.

137. **Every intent finding has one type from a fixed list.** The list lives in
     `registries/intent_destinations.json` (`intent_types`) and has 19 names,
     from `launch_other_app` and `camera` to `internal` and `unresolved`. The
     action decides the type first, then the data rule, then an explicit
     package (`launch_other_app`); a resolved intent that no row covers is
     `other_implicit`. `internal` and `unresolved` are never findings. The
     report starts the F10 section with `Intent type | count | destinations`
     and groups the detail rows by type; internal intents sit in a collapsed
     `<details>` block.

138. **A call-forwarding MMI code in a `tel:` intent is F11_T03 evidence.** The
     prefixes are read from `IND_USSD_FORWARDING` itself (`tel:*21*`, `*61*`,
     `*62*`, `*67*`, `*002*`), so the resolver and the rule cannot disagree. A
     match gets the label `Dialer: call forwarding code`, the type
     `dialer_call` and `ussd_forwarding: true`. F11_T03 accepts either the old
     indicator string or this intent evidence (`any_of`) and still requires a
     manifest permission (`all_of`), which CALL_PHONE must be for `detected`.
     A plain `tel:12345` stays `dialer_call` but is not forwarding evidence.

139. **The type summary is a count, not new evidence.** `intent_summary` only
     sums rows the technique already consumed (`intent_findings`), so it can
     never change a status. The unresolved count stays a separate field
     (`intent_unresolved`) and a separate report line.

140. **One sink call is one row.** An Intent can satisfy two techniques, for
     example a `tel:*21*...` dial that is both F10_T03 and F11_T03. The F10
     table and the grouped rows come from the single `intent_findings.json`
     list, deduplicated by `(sink_id, line, dex_source)`, so the count is the
     number of sink calls, not the number of technique attachments. The same
     summary is written at the top level of `report.json` for tooling.

141. **The payload tables are bounded views of `payload_inventory`.**
     `report.html` shows the first 10 rows of each payload table, ordered by
     relevance (encrypted/unknown blobs, then DEX, ELF, nested containers, then
     the rest; by size descending inside a group). The buttons
     `Show all N payloads` open `viewer/payload-inventory.html` and
     `viewer/payload-analysis.html`, which hold the same columns and the full
     list; a `<details>` block repeats the list inside `report.html` only while
     it is under 200 rows. Resource entries inside a nested archive (`res/**`,
     `resources.arsc`, `AndroidManifest.xml`, `META-INF/**`, and any entry whose
     magic is PNG/WebP/JPEG/GIF/XML/AXML) collapse into one
     `N resource files (not listed)` row per container. Every row stays in
     `report.json`.

142. **Media magic decides, never the name.** A payload with a valid PNG,
     JPEG, WebP, GIF, ICO, OGG, MP3, MP4, TTF/OTF, WOFF or PDF header is
     classified `media` / `unpacked_other` and is never reported as
     `encrypted_or_unknown` or `possible_packed_payload`, whatever its entropy
     or extension. An extension-less `ic_launcher_foreground` is a PNG; random
     bytes named `logo.png` are still an encrypted or unknown blob.

143. **Every encrypted or suspicious payload has a viewer page.**
     `viewer/payload/<hash10>.html` shows the full path, size, entropy, first
     16 magic bytes, SHA-256, container layers, outcome and a numbered hex and
     ASCII dump of the first 512 bytes. The page name is a 10-character hash of
     the payload path, so a 300-character nested path never approaches the
     Windows path limit. The raw blob is also written to `payloads/<hash10>.bin`
     when it is at most `--payload-save-max-bytes` (20 MB) and the running total
     stays under `--payload-save-total-bytes` (200 MB); outside the budget the
     page says `raw bytes not saved` and has no `.bin` link. Path cells in the
     extraction findings and both payload tables link to the page (long paths
     are shortened in the cell, and the `title` attribute stops at 300
     characters). A page is linked only after it was written. Nothing is
     decrypted or executed.
