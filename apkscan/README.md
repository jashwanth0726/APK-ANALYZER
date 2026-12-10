# apkscan

`apkscan` is a **static** Android APK malware-capability analyzer written in
Python. It disassembles DEX bytecode, matches the API signatures declared in
the API registry, evaluates the rules declared in the feature registry, and
writes a JSON + HTML report.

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
apkscan analyze sample.apk -o out/ --call-graph
apkscan analyze sample.apk -o out/ --call-graph --debug
apkscan analyze-dex classes.dex -o out/ --json-only
```

Per-sample output is written to `<outdir>/<sha256>/`.

| Option | Meaning |
| --- | --- |
| `-o, --outdir` | Output root (required). |
| `--no-manifest` | Skip manifest analysis; manifest-dependent techniques become `not_evaluated`. |
| `--max-class-errors N` | Stop processing further classes after N class failures (default 50). |
| `--call-graph` | Opt in to the call graph and entry-point reachability (phase 3.5). Off by default: without it every DEX is scanned and matched exactly as before, and no reachability is computed or reported. |
| `--debug` | Write debug artefacts. `reachability.json` is written only with `--debug` **and** `--call-graph`. |
| `--no-reachability` | Deprecated alias. Reachability is opt-in via `--call-graph`; in normal mode there is nothing to disable. |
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

* `base` for an archive `classes*.dex`;
* the layer path, for example `assets/a.zip!classes.dex`, for a DEX found
  inside a payload (each `!` adds one nested layer);
* `analyst-supplied:<file name>` for `--extra-dex`.

The source appears on each hit (`location.source` and `dex_source`), in
`strings.jsonl`, in the disassembly index and in the smali header, so the
report can show where code came from. `extraction.dex_sources` is keyed by
the unique DEX file written under `dex/` (for example `classes_1ce72a7a.dex`),
so a base and a payload that are both named `classes.dex` both appear.

### Provider access and Uri evidence

A `ContentResolver` call is matched as a provider sink. The sink method selects
the operation (`query` is read, `insert`/`delete` is write, `open*` is open and
`registerContentObserver` is observe). The `uri_arg.index` in the registry is
the explicit-argument index: receiver dropped, wide pairs collapsed. The Uri is
resolved backwards over the method registers, then over fields, parameters and
callers to depth 3 and within a time budget. Results are `resolved`, `partial`
or `unresolved`; only the first two can satisfy a provider rule.

Evidence keeps two locations. `sink_location` is the `ContentResolver` call.
`feature_location` is the instruction that supplies the decisive authority or
path literal; it can be in another method or class. `line` still points at the
sink for compatibility. The HTML links the feature line first and shows the
sink call as a smaller second link. `feature_origin` is `literal`, `field` or
`unresolved`; `feature_parts` lists the other literals of a builder, concat or
appended path.

### Payload analysis and recognised containers

Every non-media archive entry is inspected by content and magic, not by name.
The recognised containers are ZIP/JAR/APK, gzip, bzip2, xz/lzma, tar, zlib,
raw DEX, ELF, and 7z/odex/vdex as record-only entries. Nested inspection is
recursive within the configured depth, entry and byte limits. A valid DEX is
added to the analysis set with its layer path as source. A container that is
not unpacked (7z) or is encrypted (high entropy, no recognised magic) is
listed in the **Payload analysis** section directly after Behaviour findings
and Dynamic code loading. The table shows Path, Layers and Outcome. Encrypted
rows say `encrypted - not analysed (use --try-static-decrypt for literal-key
cases)`.

A payload whose magic is a valid PNG, JPEG, WebP, GIF, ICO, OGG, MP3, MP4,
TTF/OTF, WOFF or PDF header is media, whatever its name or entropy. An
icon with no extension is still an image; random bytes named `logo.png` are
still an encrypted or unknown blob.

**Payload inventory** and **Payload analysis** show the first 10 rows, ordered
by relevance (encrypted/unknown blobs, DEX, ELF, nested containers, then the
rest; by size inside a group). The buttons `Show all N payloads` open
`viewer/payload-inventory.html` and `viewer/payload-analysis.html`, which hold
the full list; a `<details>` block repeats it inside `report.html` while it is
under 200 rows. The inventory starts with the count line
`Payload inventory: N entries (X DEX, Y native, Z encrypted/unknown, R
resources)`. Resource entries inside a nested archive (`res/**`,
`resources.arsc`, `AndroidManifest.xml`, `META-INF/**` and media/XML magic)
collapse into one `N resource files (not listed)` row per container.
`report.json` keeps every row.

Every encrypted or suspicious payload also gets a short hashed page,
`viewer/payload/<hash10>.html`: full path, size, entropy, first 16 magic bytes,
SHA-256, container layers, outcome, and a numbered hex and ASCII dump of the
first 512 bytes. The path cells in the extraction findings and in both payload
tables link to it. The raw blob is kept as `payloads/<hash10>.bin` only inside
the saving budget (`--payload-save-max-bytes` 20 MB per blob,
`--payload-save-total-bytes` 200 MB); outside it the page says `raw bytes not
saved` and has no `.bin` link. Nothing is decrypted or executed.

Each class lookup is namespaced by `(dex_source, descriptor)`. Base-APK
multidex keeps Android's first-wins rule for a duplicate descriptor. Payload
DEXes are separate class loaders, so a payload class with the same descriptor
as a base class is written and analysed in its own namespace. Both copies stay
in the report; `duplicate_class_across_dex` is an informational finding, never
a drop.

### Nonstandard compression methods

Android accepts stored and deflate ZIP entries. When an entry declares another
method, or `zipfile` cannot decompress it, phase 1 tries a lenient recovery:
the bytes as stored, then a raw deflate stream. A recovered entry must pass the
entry-type check (DEX magic and header, AXML magic, or the declared size). The
result is a `nonstandard_compression_method` finding; if recovery fails, the
entry also gets `extraction_failed` and is not used as evidence.

### Smali paths and the Windows path budget

Smali files use short, collision-free paths:
`<2 hex>/<sanitized class name, at most 40 chars>.<10 hex>.smali`, where the
hash is over the DEX source and the full descriptor. Viewer files add
`.html`. The full descriptor is in the file header and `disasm/index.json`.
At the start of a run the tool checks
`len(str(outdir.resolve())) + 150 < 255` on Windows. If the output root is
too deep, it prints a warning and uses `out/<sha256[:12]>/` instead. Writes
use the `\\?\` extended-length prefix as a second defence. A file that still
cannot be written is rendered as plain text with a muted `(file not written)`
label and counted in Limitations; the report never emits a dead link.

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

### Reachability, entry points and dead code (opt-in)

Reachability is **optional**: it only runs with `--call-graph`. In the default
normal mode every class, method and `invoke-*` instruction is still scanned and
matched, origin is classified, and the engine applies manifest/indicator/arg/
primitive rules. What does *not* happen is the call graph: no edges, no entry
points, no `reach_*` fields, no `reachability` object and no reachability
section. The HTML carries no reachability banner or "not analysed" row in normal
mode; `report.json` still records `mode: "normal"` and the coverage status.

With `--call-graph` the graph is built in the same disassembly pass as the hits
(so a 700k-instruction APK costs one pass, not two): every `invoke-*` is an
edge, resolved through the class hierarchy; `new-instance` adds a constructor
edge; listener registration (`setOnClickListener`, …), `Handler.post`,
`Thread.start`, `Executor.execute`/`submit`/`executeOnExecutor` and `AsyncTask`
add callback edges (`run`, `onClick`, `handleMessage`, …); and a `const-string`
naming an analysed class adds a reflection edge. Entry points are the manifest
components (classified by the origin of the component class itself, so an
app Activity extending an androidx base class is an APP entry while a declared
WorkManager/FileProvider service is a LIBRARY entry), the Application class,
static initializers, lifecycle/callback methods, thread/listener targets and
reflected classes.

Every hit gets `reachable_from_entry`, `reach_entry`, the shortest `reach_path`
(up to 8 hops) and a `reach_class`: `app_reachable`, `library_driven`,
`unreachable` or `unknown`.

Behaviour gating:

* `detected` needs app-origin evidence in a method an entry point can reach;
* an app-origin hit in a method no entry point reaches goes to the `dead_code`
  bucket, is listed in `technique.dead_code_evidence` and the report's
  `dead_code` section, and never raises a status;
* when reachability cannot be decided the technique is capped at
  `partial_evidence` with `cap_reason: reachability_unknown`;
* library-origin hits stay `library_evidence` whatever their reachability, and
  an app-origin hit reached only from a library entry (`library_driven`) is
  library evidence too;
* a path through a library wrapper still counts when it starts at an APP entry
  point; `reach_intent_frame` records the first app-origin frame whose callee
  is library/unknown code.

**Incomplete reachability.** Dead code is only claimed when the analysis can
actually prove absence. If dynamic code loading is present (app-origin loader
or native load, or unresolved reflection), an encrypted/unknown payload was not
unpacked, a native loader with JNI exports is present, or a manifest-declared
component is missing from the analysed DEX, then `unreachable` becomes
`unknown` (never `dead_code`) and the report states
`reachability incomplete: <reason>`. `report.reachability.incomplete_reason`
carries the same text.

The JSON report gains `mode` (`normal` or `call_graph`), `reachability`
(entry-point kinds and origins, graph/reached counts, `reach_classes`,
intent-frame count, `incomplete`, `incomplete_reason`) and, in call-graph mode,
`stats.entry_points`, `reachable_hits`, `library_driven_hits`,
`unreachable_hits` and `unknown_reach_hits`. Every evidence, library-evidence
and dead-code row carries `reachable`, `reach_class`, `reach_entry`,
`reach_path` and `reach_intent_frame`. Normal-mode `report.json` and
`api_matches.json` omit every `reach_*` key. `reachability.json` is written
only with `--debug` **and** `--call-graph`.

### Dynamic code loading (always on)

Dynamic-code-loading detection does **not** need the call graph, so it runs in
both modes. The disassembly pass records app-origin use of
`DexClassLoader`, `InMemoryDexClassLoader`, `PathClassLoader`,
`BaseDexClassLoader`, `DexFile.loadDex`, `ClassLoader.loadClass` /
`Class.forName`, `Class.getMethod`/`getDeclaredMethod` / `Method.invoke` /
`setAccessible`, `System.load`/`loadLibrary` and `Runtime.load`/`loadLibrary`,
`Context.createPackageContext`, and `PackageInstaller` sessions, together with
the constant path/class name the same method loaded into the argument register
(or `unresolved` when it is computed at runtime).

`report.json` gains a top-level `dynamic_code_loading` object:
`present`, a one-line `summary` such as
"Dynamic code loading present: DEX/class loader (Ldalvik/system/DexClassLoader;-><init>) at Lx/y;->z (line N), loaded target '/…/payload.dex'",
every `call_sites` row (class, method, line, smali file, api, kind, origin,
constant/state) and `library_dynamic_loading` for loader calls in library code.
`report.html` shows a prominent "Dynamic code loading is present in this app"
banner only when `present` is true, and the console summary prints the one-line
summary. Library loader calls are listed separately and never raise the banner,
unless `--call-graph` proves app code drives them (`app_reachable`) or their
origin is unknown. When a loader site exists the caller origin is also part of
the console output.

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
  "signal_id": "SIG_NOTIFICATION_LISTENER",
  "name": "Notification listener service",
  "severity": "high",
  "mitre": ["T1422"],
  "description": "...",
  "match": {
    "component_action": {
      "component_types": ["service"],
      "actions_any_of": ["android.service.notification.NotificationListenerService"]
    }
  }
}
```

The shipped file keeps only signals tied to the 15 registry features
(`SIG_SMS_PERMISSIONS`, `SIG_NOTIFICATION_LISTENER`, `SIG_BOOT_RECEIVER`,
`SIG_FOREGROUND_SERVICE`, `SIG_ACCESSIBILITY_SCREENSHOT`). The HTML shows each
signal's name, status and at most three matched items; exclusions and verbose
evidence lists appear only in `report.json`.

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
├── evaluation.json           # all features + techniques
├── api_matches.jsonl         # one JSON object per API hit (streamed)
├── api_matches.json          # same as an array, unless it would exceed the size cap
├── disassembly_index.jsonl   # method headers + hit instructions (or every instruction with --index-mode full)
├── strings.jsonl             # const-string operands with locations
├── manifest_evidence.json    # permissions, components, configs, per-technique evidence
├── preliminary_features.json # tiered API hits per technique (distinct-id counts)
├── indicators.json           # indicator-set and technique-indicator hits
├── arg_results.json          # constant-argument resolutions and constraint verdicts
├── provider_access.json      # provider sink calls with resolved Uri (--debug layout always written)
├── intent_findings.json      # intent sink calls with resolved destination, type, built and call locations (same summary at the top of report.json)
├── primitives.json           # the five shared primitives
├── registry_issues.json      # validator findings incl. the known registry problems
├── extraction_report.json    # hashes, DEX order, assets, extraction findings
├── disasm_errors.json        # per class/method failures with context
├── manifest.xml              # decoded manifest, when available
├── dex/                      # extracted classes*.dex in numeric order
├── disasm/                   # smali-style text, one file per class
├── viewer/                   # HTML copies of the classes the report links to (line anchors)
│   ├── payload/              # one page per encrypted or unknown payload (<hash10>.html)
│   ├── payload-inventory.html # the full payload inventory (the "Show all" target)
│   └── payload-analysis.html  # the full payload analysis (the "Show all" target)
├── payloads/                 # raw encrypted/unknown blobs (<hash10>.bin, within the saving budget)
└── reachability.json         # only with --call-graph AND --debug
```

`report.html` has two layouts: the normal layout lists
features → techniques → evidence with origin/API/class/method/line and no
reachability columns or paths; the call-graph layout adds the reachability
summary, per-evidence reach class/entry/shortest path/intent frame, separate
`library_evidence` and `dead_code` sections and the "why not detected" table.

The F10 section starts with an `Intent type | count | destinations` table, then
lists the detail rows grouped by intent type. Types come from the fixed list in
`registries/intent_destinations.json`. A `tel:` intent that starts with a
call-forwarding USSD code (`tel:*21*` …) is labelled `Dialer: call forwarding
code` and counts as F11_T03 evidence. Intents to the app itself are kept in a
collapsed `<details>` block and never count as findings.

The component section lists only exported components that declare a permission
guard, with the count `(N of M exported, T total)`. `report.json` keeps every
component with its effective `exported`, `exported_implicit`,
`exported_attr` and `permission_guard` fields. Tables use a fixed layout and
wrap long class names, so the page does not scroll sideways. The Payload
analysis section sits directly after Behaviour findings and Dynamic code
loading and shows its first 10 rows with a `Show all N payloads` link.
Extraction findings are grouped by kind, sorted by severity and then entropy,
show the first 10 rows per kind, and keep the rest in a collapsed `<details>`
block; a payload path links to its viewer page.

Every location in `report.html` is a hyperlink: evidence rows, API hits,
indicator hits, call-graph path frames, dynamic-loading call sites, library and
dead-code rows all open `viewer/<class>.smali.html#L<line>`, and manifest
components and every manifest evidence row (permission, intent-filter action,
component, binding permission, meta-data) open `viewer/manifest.xml.html#L<line>`
-- the exact line that carries the item, highlighted and centred on load, with
`manifest.xml - line N` in the heading. When the manifest is binary AXML no
viewer page exists, so that evidence is plain text, never a link to unreadable
bytes. Viewer pages are generated **only** for classes the
report actually references, so the default output stays small. The URLs are
relative, use forward slashes and percent-encode special characters (`$` in
`Foo$1` becomes `%24`, spaces `%20`), so the folder opens directly from disk on
Windows and Linux without a web server. Every link target is verified when the
report is written: a location whose page cannot be written is rendered as plain
text, never as a dead link. Line numbers are produced by the single `emit()`
writer used while disassembling, so they always match the files on disk.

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
| 3.4 | `p12_dynamic/` | loader/reflection call sites | `dynamic_code_loading` in `report.json` |
| 3.5 | `p11_reach/` (opt-in) | call graph + manifest | `reachability.json` (with `--debug`), reach fields in `api_matches.jsonl` |
| 4 | `p4_mapping/` | hits | `preliminary_features.json` |
| 5 | `p5_manifest/` | manifest + res/xml | `manifest_evidence.json` |
| 6 | `p6_indicators/` | strings | `indicators.json` |
| 7 | `p7_args/` | call sites | `arg_results.json` |
| 7b | `p7_uri/` | provider sink hits | `provider_access.json` |
| 7c | `p7_intent/` | intent sink hits + type summary | `intent_findings.json` |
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
  `provider_access`, `intent_destination`, `manifest.permissions`,
  `manifest.components`, `manifest.accessibility_config`, `technique`.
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

Result at the time of writing: **225 passed, 4 skipped** (see the table below
for what they cover).

| Area | Tests |
| --- | --- |
| Registry validator | counts, API000344 normalization, F10_T01 dangling id, provider/intent sinks, composite all-of, topological order, cycle detection |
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
| origin | short roots are `unknown`; declared component package and structural library fingerprints drive origin; demoted APIs alone stay `context_required`; library evidence is separate |
| samples | file manager (no F01/F03/F10/F19/F20/F25/F26/F28/F29, ≤5 detected), cleaner (no accessibility findings, F35/F37 detected), SMS/contact/call-log grabber (F05/F06/F07 from URIs with `permission_missing`, F36 context), packed dropper (`not_evaluated`) |
| report | evidence rows carry origin/API/class/method/line, cap reason, and a "Why not detected" table |
| indicators | short-value/extensions/word boundaries, sample false strings, renamed-library indicator origin |
| engine | generic-tier hits are `context_required`, strong indicator still detects, loader cap ignores corroborating permissions |
| dropper | sample-shaped fixture (F08 capped, generic techniques `context_required`, F35_T01 detected, `likely_dropper`), key never in reports, plain `Cipher` class is not a dropper |
| static decrypt | literal AES/ECB key decrypts and analyzes a child; wrong key gives `static_decrypt_failed` |
| grouping | library-only feature is collapsed in the HTML |
| `--extra-dex` | supplied payload completes the analysis, its sha256/source are reported, invalid input exits 2 |
| Overlay validation | all ten signals validate; an unknown `match` key is an error in `registry_issues.json` |
| call-graph opt-in | a spy proves `p11_reach` never runs without `--call-graph`; normal `report.json` has no `reach_*` key and no reachability section |
| four cases | detected (app-reachable), `dead_code` (unreachable app method), `library_evidence` (`library_driven` service), detected via `Thread.start` → `run`; declared app component stays an APP entry |
| incomplete | missing declared component + `DexClassLoader` turns `unreachable` into `unknown` (`cap_reason=reachability_unknown`); encrypted payload → `payload_unresolved`; banner present |
| dynamic loading | loader detected in both modes with constant path; unresolved `Class.forName` listed unresolved; library-only loader does not raise the banner |
| report links | every href resolves to an existing file and anchor, inner classes (`Foo$1` → `%24`) and spaced paths pass, missing targets render as plain text |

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

## Evidence contract, uncertainty-aware reachability and small output

* **One evidence policy** (`apkscan/evidence.py`). Every API hit carries a
  `contract` with `api_id`, `registry_tier`, `code_origin {type, confidence,
  reasons}`, `reachability {state, from_app_entry, from_library_entry,
  resolution_confidence}`, `invocation_present`, `runtime_execution`
  (always `not_evaluated`), `coverage` and `location {dex, class, method,
  descriptor, instruction_offset, smali_line}`. Origin never changes the
  registry tier; API presence, origin, graph reachability, runtime execution
  and coverage stay separate concepts in JSON and HTML.
* **Reachability states** are `reachable`, `possibly_reachable`,
  `not_reached`, `unknown` and `not_evaluated`. Entry points are split into
  confirmed roots (manifest components, the Application class) and heuristic
  possible roots (other lifecycle methods, static initializers, thread and
  listener targets). Reachability is computed once per root category
  (`app`, `manifest_library`, `heuristic`) and classification is derived from
  the full set, so a method an app entry reaches is `app_reachable` even when a
  library component reaches it in fewer hops. Only `app_reachable` evidence can
  raise a technique to `detected`.
* **Dynamic code loading** raises the banner only for app-origin real loaders
  (`DexClassLoader`, `PathClassLoader`/`BaseDexClassLoader`, `InMemoryDexClassLoader`,
  `DexFile.loadDex`, `System.load`/`Runtime.load`) or non-constant reflection in
  app code. Constant-name reflection and reflection/class loading in library or
  unknown-origin code are listed under `reflection_sites`; `System.loadLibrary`
  is `ordinary_native_loading` (a native coverage note). Only a real loader, an
  encrypted payload, a native loader or a missing declared component can make
  reachability `incomplete`; reflection never does.
* **Default output is small**: `report.json`, `report.html`, `manifest.xml`,
  `disasm/` and `viewer/` pages for referenced classes only. Every other
  artefact is written with `--debug`; `api_matches.json` is gone (only
  `api_matches.jsonl` remains, debug-only), and `registry_issues.json` /
  `disasm_errors.json` are written only when non-empty (summarised in
  `report.json` as `registry_issue_summary` / `disasm_error_summary`).
* **HTML is autoescaped** (`Environment(autoescape=True)`; the `.html.j2`
  suffix never matched `select_autoescape(["html"])`).
* **Registry/packaging**: `API000344` is the nested
  `Landroid/accessibilityservice/GestureDescription$Builder;-><init>()V`
  constructor; the wheel ships `p10_report/templates/*.html.j2` and the
  registry JSON files as package data, so a clean install resolves them with no
  `APKSCAN_REGISTRY_DIR`.

## Source navigation, bounded dynamic view and registry validation

* **Class and method names are clickable.** Every evidence table that shows a
  class or method (feature/technique evidence, confirming and other matched
  APIs, dynamic loading, library evidence, dead code, behaviour findings) links
  the class, the method and the location to the *same* recorded
  `smali_file#L<line>` in the offline viewer. The `loc()`/`ReportLinks.link()`
  helper is reused; nothing is reconstructed from class descriptors, so
  multidex, inner classes (`Foo$1` -> `Foo%241`), overloaded methods, obfuscated
  names and paths with spaces/nested directories all resolve. Missing files,
  out-of-range line numbers and failed writes render as plain text, never as a
  dead link.
* **Viewer pages are written on demand.** `ReportLinks.prepare()` still
  pre-generates at most 300 pages; a page a *displayed* finding still needs is
  written lazily (hard ceiling 1500) so evidence past the pre-generation budget
  keeps its link. Pages for findings omitted from the HTML are not generated.
* **The HTML shows at most 20 dynamic-loading findings across all five
  collections combined**, ordered by analyst usefulness (app DEX/executable
  loaders, other app-reachable dynamic loading, app class loading/reflection,
  library dynamic loading, routine reflection and native loads), deduplicated by
  call site. A summary states "Showing N of M ... the remaining K findings are
  available in report.json". Detection, the warning banner, completeness and
  `report.json` are untouched; the limit is a separate presentation view
  (`dynamic_presentation()`).
* **Registry validation is clean.** The HTML registry section separates
  errors/warnings from informational messages.
