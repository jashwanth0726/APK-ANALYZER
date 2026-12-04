# apkscan

`apkscan` is a **static** Android APK malware-capability analyzer written in
Python. It disassembles DEX bytecode, matches the API signatures declared in
`registries/api_registry_v2_4_smali.json`, evaluates the rules declared in
`registries/feature_registry_F01_F55_v3_2.json`, and writes a JSON + HTML
report for all **55 features / 162 techniques**.

The sample is never executed, installed or emulated: the only inputs are the
ZIP bytes, Androguard's parser and the two registry files. Detection behaviour
lives entirely in the registries — there is no feature-specific code in the
package.

---

## Install

Requires Python 3.11+.

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e apkscan
```

`androguard` is pinned to `4.1.3`; all accessor differences live in
`apkscan/androguard_compat.py`.

The optional `crypto` extra installs `cryptography`, which is only needed for
the experimental `--try-static-decrypt` mode:

```bash
pip install -e "apkscan[crypto]"
```

The registry JSON files are looked up in this order:

1. `--registry-dir`
2. `$APKSCAN_REGISTRY_DIR`
3. `registries/` next to the package or its parent
4. `registries/` under the current directory

---

## Usage

```bash
apkscan analyze sample.apk -o out/
apkscan analyze sample.apk -o out/ --no-manifest --max-class-errors 10
apkscan analyze sample.apk -o out/ --json-only --full
apkscan analyze sample.apk -o out/ --index-mode full
apkscan analyze sample.apk -o out/ --extra-dex unpacked/classes.dex
apkscan analyze-dex classes.dex -o out/ --json-only
```

Per-sample output is written to `<outdir>/<sha256>/`.

| Option | Meaning |
| --- | --- |
| `-o, --outdir` | Output root (required). |
| `--no-manifest` | Skip manifest analysis; manifest-dependent techniques become `not_evaluated`. |
| `--max-class-errors N` | Stop processing further classes after N class failures (default 50). |
| `--json-only` | Skip `report.html` and the smali viewer. |
| `--full` | Report every technique; the default scope is `matched_technique_only`. |
| `--index-mode {hits-only,full}` | `hits-only` (default) indexes method headers plus only the instructions that produced an API or string hit; `full` indexes every instruction. |
| `--extra-dex PATH` | Add an analyst-supplied unpacked DEX (repeatable). It must be a valid DEX (magic and header checksum); its sha256 is reported and it participates in the consistency verdict. |
| `--try-static-decrypt` | Experimental and off by default: decrypt a literal-key payload located by the dropper locator and analyze the validated result as a child sample. See below. |
| `--registry-dir` | Directory holding the registry JSON files (`api_registry_*.json`, `feature_registry_*.json`, optional `manifest_signals.json`). |
| `--verbose` | Debug logging. |

`api_matches.jsonl` records each hit's `origin` (`app`/`library`/`unknown`) and
`origin_confidence` (`high` when the calling class is under the manifest package
or a declared component's package, `low` otherwise). `report.json` reports the
low-confidence share under `limitations` as `low_confidence_app_share` and
counts it in `stats.low_confidence_app_hits`.

`analyze-dex` accepts a single `classes.dex`; there is no manifest, so every
manifest-dependent technique is reported `not_evaluated`.

### Packed samples, completeness and provenance

Phase 1 inspects files under `assets/`, `res/raw/` and `lib/` recursively to a
bounded depth (`nested_max_depth`, default 3) when their magic is ZIP/JAR/APK,
DEX or a zlib stream. Limits for unpacked bytes, entry count and compression
ratio live in `config.py` and stop zip bombs cleanly. Nothing is decrypted and
nothing is executed. Every DEX carries a `source`:

* `dex` for an archive `classes*.dex`;
* `nested:<outer path>!<inner path>` for a DEX found inside a payload;
* `analyst-supplied:<file name>` for `--extra-dex`.

The source appears on each hit (`location.source`), in `strings.jsonl`, in the
disassembly index and in the smali header, so the report can show where code
came from.

Unpacking encrypted or protected payloads happens **outside** the tool (for
example in an isolated sandbox). `apkscan` never executes, decrypts or
installs anything; `--extra-dex` only adds a DEX the analyst already recovered.

`report.json` gains three top-level keys:

* `analysis_completeness` (`complete` / `partial` / `incomplete`) with
  `analysis_completeness_reasons`. Declared components are compared with every
  analyzed DEX (including nested and analyst-supplied ones): `>= 90 %` present
  is complete, `>= 30 %` partial, below that incomplete; an `encrypted_payload`
  finding also makes it incomplete unless the analyst supplied the unpacked DEX.
* `consistency` with `declared`, `present`, `missing` and `present_ratio`.
* `declared_unverified`: techniques whose required manifest evidence is
  satisfied but whose code was not found (grouped by feature in the HTML).

The HTML report opens with a banner when completeness is not `complete`, then
shows `declared_unverified` and the manifest-signal overlay before the normal
feature sections.

### Indicator matching rules

Strings are compared case-insensitively, but the match is boundary-aware so a
substring inside an unrelated word does not create evidence:

* `package_name` needs token boundaries (`com.foo.bar` ≠ `com.foo.barley`).
* `intent_action` is an exact match of the whole string.
* `uri_scheme`, `host_or_path` and `mime_type` keep substring matching: their
  values carry punctuation (`tel:**21*`, `/v1/messages`, `application/vnd...`)
  and are meant to be found inside larger strings.
* `content_uri` is anchored: `content://sms` matches `content://sms/inbox` but
  not `content://smsfoo`, and the value must start at a token boundary.
* `command` matches shell command strings as whole tokens or phrases: `su`
  matches `su -c id` but not `result`, and `am force-stop` matches as a phrase.
* `string_contains` (the default) is type-aware:
  * values of four or fewer alphanumeric characters (`otp`, `pin`, `cvv`) match
    whole tokens only, where tokens are split on non-alphanumerics and camelCase
    boundaries: `enter otp`, `OTP_CODE` and `getOtp` match, while `hotpink` and
    `NotProvisionedException` do not;
  * values starting with a dot are file extensions and match only at the end of
    the string or before a quote, slash, backslash or whitespace: `.so` does
    not match `.software` and `.enc` does not match `.ENCODINGS`;
  * a longer pure alphabetic value (`xposed`, `frida`) must be a whole token:
    `de.robv.android.xposed` matches, `exposeDummy` does not;
  * every other value keeps plain substring matching.

The registry values themselves are never rewritten. Indicator origin is the
class that holds the string, classified by the same `OriginClassifier` used for
API hits, so a string in a renamed-library root is `library` evidence and
`weak` whatever the registry strength says. Strings read from native files or
asset names keep their `native`/`asset_name` origin and are weak as well.

### Origin classification and app-code evidence

Origin is decided from evidence, never from a class name alone:

* the manifest package and every declared component (including the Application
  and launcher class) are **app**, `origin_confidence=high`;
* the class hierarchy against `structural_ancestors` in
  `registries/library_fingerprints.json` (a superclass/interface such as
  `Landroidx/appcompat/app/AppCompatActivity;`) is **library** even under an
  obfuscated name;
* a renamed-library root found by the repackage-layout detector is **library**;
* the signatures of methods the class *itself declares*, matched against the
  `method_signatures` section of `library_fingerprints.json` (at least two
  distinct matches, e.g. okhttp3 `execute(Request)Response` + `newCall`), are
  **library**; descriptors are compared without whitespace because Androguard
  renders them space-separated;
* the `characteristic_strings` section covers renamed copies whose methods were
  renamed too: two distinct distinctive literals of one family (provider
  meta-data errors, `androidx.work.impl...SystemJobService`, class-name
  strings) make the class **library**.

The fingerprint registry covers androidx (core, appcompat, fragment,
recyclerview, lifecycle, work, room), com.google (gms, firebase, material),
io.grpc, lottie, keeplive, okhttp/okio/retrofit/gson/glide. An explicit
fingerprint outranks the *package* of a declared component, so a declared
WorkManager service stays library code; the manifest package itself still
outranks structural hints, so the app's own `MainActivity extends
AppCompatActivity` stays app. A class the manifest declares exactly is app
(high confidence) even in a short obfuscated root.

`library_policy.denylist_prefixes` is only a **hint**. A class that matches a
prefix without structural or signature evidence is `unknown` with
`origin_reason=library_name_hint:<prefix>`; it is never labelled `library` on
the strength of its package, and never silently trusted as app either. R8
output in short roots (`La/a/`, `Lt7/`, `Lk6/`) is `unknown`; any other
unattributed class falls back to `app` with `origin_confidence=low` and the
`low_confidence_app_share` limitation.

Only app-origin hits can support a technique above the generic tier. Library,
unknown and native evidence is mapped to `generic`, can never produce
`detected` on its own, and is reported per technique in `library_evidence` with
its origin and reason. A technique whose only app-origin API hits are
contextual is capped at `context_required` (`cap_reason: contextual_only`).

Gates added in round 6:

* Accessibility techniques need a manifest service with
  `BIND_ACCESSIBILITY_SERVICE` whose class is app-origin and extends
  `AccessibilityService`; otherwise they are `not_detected`, so
  `AccessibilityNodeInfo` calls inside androidx never count.
* Notification-listener and device-admin techniques need the corresponding
  declared component (registry-driven required component evidence).
* F25 needs `SYSTEM_ALERT_WINDOW` and app-origin overlay window creation; F26
  needs accessibility `typeViewTextChanged` handling or a custom IME; F29 needs
  an overlay/WebView form plus a target-package list.
* `setComponentEnabledSetting` (F36/F39) is argument-gated: state
  `COMPONENT_ENABLED_STATE_DISABLED` (2) with `DONT_KILL_APP` (1) and the app's
  own launcher as target. An unresolved argument is `context_required`; a
  violated one is `not_detected`. Audio capture likewise requires a resolved
  `setAudioSource` constant.
* A missing runtime permission no longer keeps a feature partial when
  app-origin API and indicator evidence exist: the technique is `detected` with
  `permission_missing: true`.
* When an encrypted/packed payload is unresolved, payload-dependent techniques
  become `not_evaluated` with `cap_reason: payload_unresolved`; only the
  dropper-visible families (F35 install/launch, F36 hide-icon, F37 persistence)
  are still evaluated.

### Reachability, entry points and dead code

Every hit is annotated with `reachable_from_entry`, `reach_entry`, the shortest
`reach_path` (up to 8 hops, phase 3.5) and a `reach_class`:
`app_reachable` (a path from an APP entry point exists), `library_driven`
(reachable only from a library manifest component), `unreachable` (dead code)
or `unknown` (the entry point's ownership itself cannot be decided). The call
graph is built in
the same disassembly pass as the hits: every `invoke-*` instruction is an edge,
and `const-string` values that name analysed classes are reflection targets.
Entry points are the manifest components, lifecycle/callback methods
(`onCreate`, `onStartCommand`, `onReceive`, `onAccessibilityEvent`,
`onNotificationPosted`, …), static initializers, `Thread`/`Runnable`/
`AsyncTask`/`Handler` targets, listener callbacks and reflected classes.

Behaviour gating:

* `detected` needs app-origin evidence in a method an entry point can reach;
* an app-origin hit in a method no entry point reaches goes to the `dead_code`
bucket, is listed in `technique.dead_code_evidence` and the
`dead_code_evidence` limitation, and never raises a status;
* when reachability cannot be decided (no entry point resolved) the technique
  is capped at `partial_evidence` with `cap_reason: reachability_unknown`;
* library-origin hits stay `library_evidence` whatever their reachability, and
  an app-origin hit reached only from a library entry (`library_driven`) is
  library evidence too: no app entry point can drive it;
* a path through a library wrapper still counts when it starts at an APP entry
  point; `reach_intent_frame` records the first app-origin frame whose callee
  is library/unknown code (the place where app code hands control to a bundled
  library on the way to the hit).

The JSON report gains `reachability` (entry-point kinds and origins,
graph/reached counts, `reach_classes`, intent-frame count) and
`stats.entry_points`, `reachable_hits`, `library_driven_hits`,
`unreachable_hits` and `unknown_reach_hits` (app-origin only, except
`library_driven_hits`). Every evidence, library-evidence and dead-code row
carries `reachable`, `reach_class`, `reach_entry`, `reach_path` and
`reach_intent_frame`. `--no-reachability` disables the phase and restores the
pure static-evidence behaviour; `reachability.json` is always written and
records `enabled`.

### Behaviour findings and the dropper verdict

`report.json` gains `behavior_findings`, a report-only locator that never
changes a technique status:

* `payload_decryption` — a class that reads an asset/file, initialises a cipher
  (or XORs bytes) and writes the result. It records the class, method,
  algorithm, the input asset when it resolves, and `key_source`
  (`constant_string`, `derived`, `unknown`) with the key *length*. The key
  value is never written to any report.
* `installer_session` — `PackageInstaller.createSession` → `openSession` →
  `openWrite` → `commit` in one class, plus whether
  `REQUEST_INSTALL_PACKAGES` is declared.
* `component_toggle` — `setComponentEnabledSetting` with the resolved state and
  whether the target is the declared launcher activity.

`dropper_verdict` is `likely_dropper` only when an installer session or a
decryption chain coexists with `analysis_completeness != complete` or an
`encrypted_payload` finding; otherwise it is `none`. A section of the HTML
report renders the chains, and a banner names the verdict.

Library-origin techniques are still listed in `report.json`, but features whose
strongest technique is `context_required` and `library_only` are collapsed into
"Library-only evidence (not attributed to app code)" in the HTML. Every
technique carries `evidence_origin_summary` (`app`, `library_only`, `mixed`)
and the summary counts the grouped features.

### Opt-in static decryption (experimental)

`--try-static-decrypt` is for analysts working in an isolated environment. Only
when the dropper locator found a decryption chain with `key_source:
constant_string` and the algorithm is one of `AES/ECB`, `AES/CBC` with a
constant 16-byte IV, or `XOR` with a constant key does it apply that algorithm
to the resolved asset using `cryptography`. **No code from the sample is ever
executed.**

The result is accepted only if it is a valid DEX, ZIP/APK or ELF. A validated
payload is written to `<sample out>/unpacked/`; DEX and ZIP payloads are then
analyzed as child samples under `<sample out>/child/<sha256>/` with their own
report, and the two reports are linked (`parent_sha256` on the child,
`children` on the parent). Invalid output is recorded as
`static_decrypt_failed` with a reason. Limits: recursion depth 2 and 64 MB per
payload, with the same zip-bomb guards as extraction. The key is never printed
in a report; only its provenance and length are.

### Manifest-signal overlay format

`registries/manifest_signals.json` is independent of the technique registry and
never changes a status. Each signal is:

```json
{
  "signal_id": "SIG_USAGE_STATS",
  "name": "Usage-access permission",
  "severity": "medium",
  "mitre": ["T1430"],
  "description": "...",
  "match": {"permissions_any_of": ["android.permission.PACKAGE_USAGE_STATS"]}
}
```

`match` keys (all in one object are ANDed; `any_of` is an OR list of match
objects):

| Key | Meaning |
| --- | --- |
| `permissions_any_of` | At least one listed permission is held. |
| `component_action` | `component_types` (`activity`/`service`/`receiver`/`provider`), `actions_any_of`, `exported` (bool), and `foreign_action_prefix` (an action from a package that is not the app's, `android.*` or `com.google.*`). |
| `service_attr` | `foreground_service_type_any_of` on a service (for example `mediaProjection`). |
| `meta` | A component `meta-data` `name`/`value` pair. |
| `application_attr` | An application attribute such as `usesCleartextTraffic`. |
| `accessibility_config` | `any_of` config flags (`can_take_screenshot`, `can_perform_gestures`, ...). |
| `launcher_absent` / `launcher_present` | Launcher activity condition. |

Unknown keys are reported as `unknown_manifest_signal_match_key` errors in
`registry_issues.json`; the signal is never silently ignored.

---

## Output reference

```
<outdir>/<sha256>/
├── report.json               # validated pydantic Report (self-contained summary)
├── report.html               # single-file report, no CDN, offline smali links
├── evaluation.json           # all 55 features + all 162 techniques
├── api_matches.jsonl         # one JSON object per API hit (streamed)
├── api_matches.json          # same as an array, unless it would exceed the size cap
├── disassembly_index.jsonl   # method headers + hit instructions (or every instruction with --index-mode full)
├── strings.jsonl             # const-string operands with locations
├── manifest_evidence.json    # permissions, components, configs, per-technique evidence
├── preliminary_features.json # tiered API hits per technique (distinct-id counts)
├── indicators.json           # indicator-set and technique-indicator hits
├── arg_results.json          # constant-argument resolutions and constraint verdicts
├── primitives.json           # the five shared primitives
├── registry_issues.json      # validator findings incl. the known registry problems
├── extraction_report.json    # hashes, DEX order, assets, extraction findings
├── disasm_errors.json        # per class/method failures with context
├── manifest.xml              # decoded manifest, when available
├── dex/                      # extracted classes*.dex in numeric order
├── disasm/                   # smali-style text, one file per class
└── viewer/                   # HTML copies of hit-bearing smali files (line anchors)
```

`report.html` links each hit to `viewer/<class>.smali.html#L<line>`. Line
numbers are produced by the single `emit()` writer used while disassembling, so
they always match the files on disk.

---

## Architecture

```
             apk/dex bytes
                  │
       ┌──────────▼──────────┐
       │ p1_extract          │  zip limits, hashes, fake-encryption bypass,
       │                     │  multidex order, packed-payload hints
       └──────────┬──────────┘
                  │ dex bytes + manifest.xml
       ┌──────────▼──────────┐      ┌──────────────────────────────┐
       │ p2_disasm           │─────▶│ api_matches.jsonl / index /  │
       │  smali writer       │      │ strings.jsonl (streamed)     │
       │  p3_apimatch        │      └──────────────────────────────┘
       │  hierarchy + origin │
       └──────────┬──────────┘
                  │
   ┌──────────────┼───────────────┬───────────────┬──────────────┐
   ▼              ▼               ▼               ▼              ▼
 p5_manifest    p4_mapping      p6_indicators   p7_args       p8_primitives
 (XML evidence) (tiers, distinct (22 sets +      (register     (5 primitives)
                 API counts)      indicators)     tracking)
   └──────────────┴───────────────┴───────────────┴──────────────┘
                  │
       ┌──────────▼──────────┐
       │ p9_engine           │  generic rule grammar, two passes +
       │                     │  topological order, composites, arg gate
       └──────────┬──────────┘
                  │
       ┌──────────▼──────────┐
       │ p10_report          │  report.json (pydantic) + report.html + viewer
       └─────────────────────┘
```

Phase 2 and 3 are deliberately combined: matching happens on Androguard
instruction objects inside the disassembly loop, and the hit line is the
writer's counter at the moment the instruction is emitted.

### Phase table

| Phase | Module | Input | Output |
| --- | --- | --- | --- |
| 0 | `registry/` | two JSON registries | indexes, `registry_issues.json` |
| 1 | `p1_extract/` | APK/DEX | `dex/`, `manifest.xml`, `extraction_report.json` |
| 2 | `p2_disasm/` | DEX bytes | `disasm/`, `disassembly_index.jsonl`, `strings.jsonl` |
| 3 | `p3_apimatch/` | instructions | `api_matches.jsonl` |
| 3.5 | `p11_reach/` | call graph + manifest | `reachability.json`, reach fields in `api_matches.jsonl` |
| 4 | `p4_mapping/` | hits | `preliminary_features.json` |
| 5 | `p5_manifest/` | manifest + res/xml | `manifest_evidence.json` |
| 6 | `p6_indicators/` | strings | `indicators.json` |
| 7 | `p7_args/` | call sites | `arg_results.json` |
| 8 | `p8_primitives/` | hits + manifest | `primitives.json` |
| 9 | `p9_engine/` | all evidence | `evaluation.json` |
| 10 | `p10_report/` | everything | `report.json`, `report.html`, `viewer/` |

---

## How registry rules become evaluation

Every technique has an `evidence_rule` that is interpreted generically:

```json
"evidence_rule": {
  "scope": "app_code_only",
  "all_of": [
    {"src": "apis.primary", "min": 1},
    {"src": "manifest.permissions", "min": 1}
  ],
  "any_of": [
    {"src": "indicator_set", "id": "IND_CREDENTIAL_TERMS", "min": 1}
  ],
  "apis_corroboration": [{"src": "apis.generic", "min": 1}]
}
```

* `all_of` — every clause must hold.
* `any_of` — at least one clause must hold.
* `min_distinct_total` — distinct non-generic API ids across the whole rule.
* `src` — `apis.<tier>`, `indicators`, `indicator_set`, `primitive`,
  `manifest.permissions`, `manifest.components`,
  `manifest.accessibility_config`, `technique`.
* A clause with explicit `ids` is resolved registry-wide (this is how
  `F10_T01` legitimately references `API000201`); a clause without `ids` uses
  the technique's own tier list.
* `apis_corroboration` is optional: it sets `corroborated: true` and raises
  confidence, and can never be required for `detected`.

Statuses follow `status_definitions` exactly:

| Status | Rule |
| --- | --- |
| `detected` | rule true, required manifest evidence present, non-generic evidence, layer not `supporting_only`. |
| `partial_evidence` | at least one non-generic evidence item but the rule is false, or rule true and capped. |
| `context_required` | only generic evidence (library-origin, weak indicators), or `max_status` cap. |
| `not_detected` | no evidence. |
| `not_evaluated` | required layer missing (`manifest_only`, DEX-only input, `--no-manifest`). |

Techniques are evaluated in two passes: pass 1 without technique clauses, pass
2 in topological order over one global dependency graph (cycles are reported,
not looped). Feature composites (`F28`, `F44`, `F45`) are evaluated in pass 3;
a `techniques` list inside one clause means **all** of them.

---

## Tests

```bash
cd apkscan && pytest
```

The suite builds its own network-free fixtures: a minimal DEX writer
(`tests/fixtures/dexgen.py`) emits synthetic, benign `classes.dex` files with
const strings, SMS calls, callbacks and `/range` invokes, then packs them into
APKs. No malware is downloaded or executed.

Result at the time of writing: **159 passed** (see the table below for what they
cover).

| Area | Tests |
| --- | --- |
| Registry validator | counts, API000344 normalization, F10_T01 dangling id, composite all-of, topological order, cycle detection |
| Matching | exact vs all_overloads, method/constructor/field/class-reference/callback, hierarchy resolver, denylist lookalike |
| Extraction | fake encryption flag bypass, multidex order, packed payload hints |
| Disassembly | smali ↔ `api_matches.jsonl` line consistency, index consistency |
| Arguments | `const`, `move` chains, `move-result`, `/range` registers |
| Engine | every status value, arg-gate downgrade, F28/F44/F45 composites |
| End to end | `F20_T01` and `F05_T02` detected; benign fixture yields no `detected` and is `complete`; DEX-only marks manifest techniques `not_evaluated` |
| Manifest resources | numeric `@7F...` ID via ARSC, root-tag fallback, ambiguity, full accessibility config decoding |
| Nested payloads | nested DEX extraction and provenance, encrypted `classes.dex`, stored-block zlib, truncation, zip bomb, depth/entry limits |
| Consistency and signals | packed sample is `incomplete` with 34/34 missing components, all ten overlay signals fire, payload-dependent techniques are `payload_unresolved` |
| Loader context | loader-only primary evidence is capped; corroborating permissions do not lift the cap |
| Round 6: origin | short roots are `unknown`; declared component package and structural library fingerprints drive origin; demoted APIs alone stay `context_required`; library evidence is separate |
| Round 6: samples | file manager (no F01/F03/F10/F19/F20/F25/F26/F28/F29, ≤5 detected), cleaner (no accessibility findings, F35/F37 detected), SMS/contact/call-log grabber (F05/F06/F07 from URIs with `permission_missing`, F36 context), packed dropper (`not_evaluated`) |
| Round 6: report | evidence rows carry origin/API/class/method/line, cap reason, and a "Why not detected" table |
| Round 5: indicators | short-value/extensions/word boundaries, sample false strings, renamed-library indicator origin |
| Round 5: engine | generic-tier hits are `context_required`, strong indicator still detects, loader cap ignores corroborating permissions |
| Round 5: dropper | sample-shaped fixture (F08 capped, generic techniques `context_required`, F35_T01 detected, `likely_dropper`), key never in reports, plain `Cipher` class is not a dropper |
| Round 5: static decrypt | literal AES/ECB key decrypts and analyzes a child; wrong key gives `static_decrypt_failed` |
| Round 5: grouping | library-only feature is collapsed in the HTML |
| `--extra-dex` | supplied payload completes the analysis, its sha256/source are reported, invalid input exits 2 |
| Overlay validation | all ten signals validate; an unknown `match` key is an error in `registry_issues.json` |

---

## Intentionally partial / known limits

* Static only. No execution, no emulation, no instrumentation, no dynamic
  unpacking; encrypted or packed payloads are reported, not decrypted.
* Argument tracking is intra-procedural and register-local: values flowing
  through fields, method returns or helper methods stay `partial`/`unresolved`
  and produce the registry's manual-review downgrade.
* Heavily obfuscated code, reflection, dynamic `DexClassLoader` loading and
  string encryption hide evidence; absence of a feature is not proof of
  absence of the capability.
* Manifest `@xml/...` references resolve by file name; numeric `@7F...` IDs use
  Androguard's `resources.arsc` parser and otherwise fall back to scanning
  `res/xml` for the expected root tag. Obfuscated attribute values outside the
  resource table are still not decoded.
* Cross-DEX behaviour is handled through one global hierarchy, but a call whose
  static receiver type is only an interface (`invoke-interface`) is matched
  against that interface and its app subclasses, not against all implementors.

See `docs/ASSUMPTIONS.md` for every interpretation decision.
