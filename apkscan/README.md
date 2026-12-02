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
| `--registry-dir` | Directory holding the two registry JSON files. |
| `--verbose` | Debug logging. |

`api_matches.jsonl` records each hit's `origin` (`app`/`library`/`unknown`) and
`origin_confidence` (`high` when the calling class is under the manifest package
or a declared component's package, `low` otherwise). `report.json` reports the
low-confidence share under `limitations` as `low_confidence_app_share` and
counts it in `stats.low_confidence_app_hits`.

`analyze-dex` accepts a single `classes.dex`; there is no manifest, so every
manifest-dependent technique is reported `not_evaluated`.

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

Result at the time of writing: **36 passed** (see the table below for what they
cover).

| Area | Tests |
| --- | --- |
| Registry validator | counts, API000344 normalization, F10_T01 dangling id, composite all-of, topological order, cycle detection |
| Matching | exact vs all_overloads, method/constructor/field/class-reference/callback, hierarchy resolver, denylist lookalike |
| Extraction | fake encryption flag bypass, multidex order, packed payload hints |
| Disassembly | smali ↔ `api_matches.jsonl` line consistency, index consistency |
| Arguments | `const`, `move` chains, `move-result`, `/range` registers |
| Engine | every status value, arg-gate downgrade, F28/F44/F45 composites |
| End to end | `F20_T01` and `F05_T02` detected; benign fixture yields no `detected`; DEX-only marks manifest techniques `not_evaluated` |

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
* Manifest `@xml/...` config resolution matches by resource file name; a
  compiled-resource ID table is not decoded.
* Cross-DEX behaviour is handled through one global hierarchy, but a call whose
  static receiver type is only an interface (`invoke-interface`) is matched
  against that interface and its app subclasses, not against all implementors.

See `docs/ASSUMPTIONS.md` for every interpretation decision.
