# Assumptions and interpretation decisions

Everything the specification left open, and how `apkscan` resolves it. No
question was asked; each item below is implemented as described.

## Registry provenance

1. **The two attached JSON documents were not mounted in the sandbox
   filesystem.** They were transcribed into reviewable seeds
   (`registries/seeds/api_registry.psv`, `registries/seeds/feature_registry.tsv`,
   `registries/seeds/feature_registry_meta.json`) and expanded by
   `tools/build_registries.py` into the canonical
   `registries/api_registry_v2_4_smali.json` and
   `registries/feature_registry_F01_F55_v3_2.json`.
   The builder asserts the contract counts (464 APIs, 55 features, 162
   techniques, 22 indicator sets, 5 primitives) and that no technique
   references an unknown API id, so structural drift is caught immediately.
   Seed transcription is compact by design (tier letters + id ranges); a future
   hand-off should diff the generated JSON against the original attachment.

2. **API000344** is declared as method `Builder` on
   `Landroid/accessibilityservice/GestureDescription;`. It is normalized at
   load time to
   `Landroid/accessibilityservice/GestureDescription$Builder;-><init>` with
   `match_type: constructor_invocation`, and reported as
   `api000344_normalized`. The raw registry file is left untouched.

3. **`F10_T01` references `API000201` in `any_of` but not in its `apis` tiers.**
   A clause that names `ids` is resolved registry-wide; a clause without ids
   uses the technique's tier lists. This is logged as
   `api_id_outside_technique` with `allowed: true`.

4. **`apis_corroboration` is not part of `rule_grammar`** (F15_T01, F20_T02,
   F20_T03, F21_T01, F33_T02, F34_T03). It is evaluated as an optional clause:
   it sets `corroborated: true`, adds `+0.1` confidence (capped at 1.0), and is
   never required for `detected`.

5. **`F45` lists `["F20_T01","F06_T01"]` in one `techniques` list.** A list in
   one composite clause means ALL of them; `any_of_techniques` means at least
   one. Logged as `composite_techniques_all_of`.

6. **`F09_T04` declares `apis_inactive`.** Those IDs are not added to the
   API→technique index and are ignored for API matching; the technique is
   evaluated from indicators/manifest only. Logged as `apis_inactive_ignored`.

7. **`F29` has no `composite_rule` in v3.2.** Only `F28`, `F44` and `F45` do;
   `F29` therefore takes the highest technique status like a normal feature.

## Evidence and origin

8. **Origin classification.** `library` if the calling class descriptor starts
   with a denylist prefix (exact prefix, no substring matching, so
   `Lcom/google/android/gmsevil/` is *not* library). `app` if it is under the
   manifest package. Otherwise `unknown`. With no manifest (DEX-only mode),
   non-framework, non-denylisted classes are treated as `app`.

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
    `--full` lists all 162 techniques. `evaluation.json` always contains all of
    them.

24. **HTML viewer.** Hit links point at `viewer/<smali path>.html#L<line>`
    rather than raw `.smali` files, so links work offline in a browser. The
    raw smali remains under `disasm/`.

## Not implemented by design

25. No dynamic analysis, no APK installation, no emulation, no decryption of
    packed payloads, no inter-procedural dataflow, no resource-table decoding
    for obfuscated attribute values.
