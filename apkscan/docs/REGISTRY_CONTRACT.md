# Registry contract

Hard-coded identifiers the engine, indicators and argument analysis look up
directly in the loaded registry. A replacement registry may omit any of them;
the code skips them silently when they are absent.

## Technique ids

None of the ids below exist in the v3 registry (techniques are `F01_T01` …
`F15_T03`), so every gate that names one is inert: it never fires. The code
looks the ids up and skips them silently, exactly as the original contract
allowed.

- `F25_T02` — overlay window gate (`SYSTEM_ALERT_WINDOW` + app-origin overlay API).
- `F29_T01` — WebView fake-form / target-package gate.
- `F26_*` — any technique whose id starts with `F26_` is gated on a custom
  IME or accessibility text events.
- `F35_*`, `F36_*`, `F37_*` — dropper-visible techniques; only these may be
  judged from the loader when a payload is unresolved.

## Indicator sets

- `IND_FINANCIAL_APP_PACKAGES`
- `IND_SECURITY_APP_PACKAGES`
- `IND_C2_TOKENS`
- `IND_C2_DISPATCH` (synthesised from `IND_C2_TOKENS`)
- `IND_PACKER_LIBS`
- `IND_WEBVIEW_FAKE_FORM`

## Primitives

- `PRIM_OVERLAY_WINDOW` (referenced by `F25_T02` and `F29_T01` gates).

## Notes

- Missing registry files make `apkscan analyze` stop immediately with a
  one-line error naming the expected file paths.
- The loader and report accept any number of features, techniques and APIs.
- Counts are read from the registry's own `expected_counts` when present.
EOF
---

# v3 registry (provider access)

## Files and generator

- `registries/api_registry_v3.json` — API signatures, provider sinks and the
  authority/Uri-field tables.
- `registries/feature_registry_v3.json` — features, techniques, indicator sets.
- `apkscan/apkscan/registries/*_v3.json` — packaged mirror, byte-identical.
- `tools/build_registries_v3.py` is the only writer. `--check` re-renders the
  four files in memory and fails when a checked-in copy differs, so a
  hand-edited JSON is a test failure. The script asserts that every API id,
  provider sink and indicator set referenced by a technique exists, that no
  API/sink is unreferenced, and that ids are unique.

Current counts (`expected_counts`): 55 API signatures, 29 provider sinks,
3 URI resources (contacts, call_log, sms) via 33 static Uri fields, 15 features,
26 techniques, 4 indicator sets, 0 primitives.

### The `api_pair_same_method` clause

`{"src": "api_pair_same_method", "obtain": "primary", "read":
"supporting", "min": 1}` is the only clause that needs two tiers at once. It
passes only when at least `min` **methods** contain an app-origin hit from the
`obtain` tier (e.g. `SmsMessage.createFromPdu`) *and* an app-origin hit from the
`read` tier (a content getter such as `getMessageBody`) in the same method. A
content getter with no obtaining call in that method is generic evidence, so it
caps at `context_required`; an obtaining call with no getter leaves the clause
unsatisfied (that call is F01_T01's evidence).

## `provider_sinks`

```json
{"sink_id": "SINK0022", "class_descriptor": "Landroid/content/ContentResolver;",
 "method_name": "query", "match_mode": "all_overloads", "operation": "read",
 "uri_arg": {"index": 0, "kind": "uri"}}
```

- `uri_arg.index` is the **explicit-argument index** used everywhere else in the
  engine: the receiver of a virtual call is dropped, so
  `ContentResolver.query(uri, ...)` is 0, `CursorLoader(Context, Uri, ...)` is 1
  and `AsyncQueryHandler.startQuery(token, cookie, uri, ...)` is 2.
- `kind: "uri"` — the argument is a `Uri`; `kind: "authority"` — it is the
  authority `String` (`applyBatch(String, ArrayList)`,
  `acquireContentProviderClient(String)`). Both end up in the same
  `ProviderAccessHit.authorities` set.
- `operation` is `read`, `write`, `delete`, `open` or `observe` and is what the
  technique's clause selects. `open` exists because
  `openFileDescriptor`/`openAssetFileDescriptor`/`acquireContentProviderClient`
  do not say whether the caller reads or writes; see the limitation below.
- Sinks are loaded as ordinary `ApiEntry` rows (`Registries.sink_entries`) and
  matched with the normal `ApiIndex`/`Matcher`, so origin classification,
  reachability, contract checks and library handling are shared with APIs. They
  are kept out of `api_entries` so `expected_counts["apis"]` stays the API-only
  count.

## `uri_resources`

`authorities` maps an authority to a resource id (`contacts`, `call_log`,
`sms`, or `other` for the known non-target providers), `fields` maps a static
`Uri` field to an authority, and `schemes` lists the content scheme. The
`other` mapping is deliberate: a MediaStore/Settings/Calendar/Browser/CallLog
non-target query resolves to `other` and produces nothing, instead of looking
unresolved and raising `context_required` on every provider technique.

## `provider_access` clause

```json
{"src": "provider_access", "resource": "sms", "operations": ["read"],
 "min": 1, "resolution": ["resolved", "partial"]}
```

Satisfied when at least `min` hits exist for `resource` with one of the listed
operations and an accepted resolution. Status policy:

- `detected` needs an app-origin, not-provably-dead hit (`reachable != False`,
  `reach_class` in `""`/`app_reachable`) whose resolution is accepted.
  `partial` (some candidates map, others unknown) is accepted and flagged on
  the hit; the sink still provably touches the resource.
- A library or unknown origin hit is generic evidence only.
- A `Uri` constant or field with no sink call is never evidence.
- An app-origin sink call whose Uri is unresolved does **not** detect anything
  and, for `not_detected` techniques only, becomes `context_required` with
  `cap_reason: provider_uri_unresolved` and a reason containing
  `ContentResolver call with unresolved URI`. The gate is per operation, so it
  applies to every provider technique whose clause lists that operation
  (contact/call-log/SMS read all share `read`).
- Permissions are corroborating: a missing one sets `permission_missing=true`
  and never changes a status (E1).

## Uri resolver limits

Implemented in `apkscan/p7_uri/uri.py` over Androguard's smali text.

Handles: `const-string` + `Uri.parse`, `sget-object` of a table field,
`Uri.withAppendedPath`, `ContentUris.withAppendedId`, `Uri.Builder`
(scheme/authority/appendPath/appendEncodedPath/build), `Uri.fromFile` (never a
content Uri), `StringBuilder` append chains and `String.concat`, `move-object`,
`check-cast`, `move-result-object`, `iget`/`sget` of app fields, method
parameters (inter-procedural, depth 3) and branch merges (all reaching
definitions, computed with a basic-block dataflow).

Cannot resolve: values written by native code, reflection, string resources or
`getString()`, arrays, a `Uri` returned from a method body compiled into another
APK, and registers written by `packed-switch`/`sparse-switch` (only the
fall-through successor is followed — a candidate can be missed, never
invented). Bounded resources: 3 inter-procedural hops, a whole-APK call-site
index capped at 200,000 entries, at most 8 call sites per parameter and 20
field writes per field, a 400-instruction window for builder/string scans and a
1.5 s wall-clock budget per sink call. Exhausting a bound yields `unresolved`
(or `partial`), never a detection.

## Evidence line links

- `apkscan/common/lines.py` is the single definition of a physical line:
  `split_lines` splits on `"\n"` only, and `escape_control_characters` /
  `escape_smali_string` escape every character Python's `splitlines` would
  treat as a break (`\n`, `\r`, `\t`, other C0 controls, 0x7f-0x9f, U+2028,
  U+2029) to `\n`/`\r`/`\t` or `\uXXXX` before the disassembly writer emits a
  line.
- The writer counts the lines it emits (`LineBuffer.emit`) and evidence stores
  that counter as `location.line`; `p10_report` numbers the written file with
  the same helper, so a link can never drift. A `const-string` is re-rendered
  from its literal through `_smali_escape`, so a hostile string constant cannot
  split one instruction over two lines.
- `EvidenceItem` carries `class_name`, `method`, `caller_method` and `line`. The
  HTML evidence tables show class and method next to the link and label the
  target as `line N`. A `callback_override` match points at the `.method`
  declaration; every other match points at the instruction.
- `provider_access` evidence has two locations. `sink_location` is the provider
  invoke (and `line`/`location` still point there, for compatibility).
  `feature_location` is the instruction that supplies the decisive
  authority/path literal -- the `const-string` or the `sget` of a Uri field --
  which may live in another method or class (a parameter from a caller, a field
  written in `<clinit>`, an inter-procedural read). `origin_state` is
  `literal`, `field` or `unresolved`; when unresolved, `feature_location` is a
  copy of `sink_location` and nothing is guessed. Composed Uris
  (`withAppendedPath`, `Uri.Builder`, `StringBuilder`, `concat`) use the part
  that carries the authority as the feature line and list the other literals as
  `origin_parts`. The HTML links the feature line first
  (`line N · "content://sms"`) and adds a smaller `call: line N` link, and both
  lines are anchored in the viewer.

## Manifest signals (hand-maintained)

`registries/manifest_signals.json` and its packaged mirror are **not** generated
by `tools/build_registries_v3.py`; keep the two files byte-identical.

- Kept (catalog `manifest_signals_2_0`), because each maps to one of the 15
  features: `SIG_SMS_PERMISSIONS` (F01/F02/F15), `SIG_NOTIFICATION_LISTENER`
  (F09), `SIG_BOOT_RECEIVER` (F12_T01), `SIG_FOREGROUND_SERVICE` (F12_T02) and
  `SIG_ACCESSIBILITY_SCREENSHOT` (pre-existing).
- Removed as low value: default SMS role, keyguard/full-screen intent, battery
  optimisation exemption, call-state monitor, usage stats, media projection,
  foreign-package action, cleartext traffic, no-launcher, installer role,
  microphone without FGS, native ELF in assets, random component names.
- The HTML shows name, severity (status) and at most three matched items plus
  `+N more`. `exclusions` is never rendered (it stays in `report.json`).
- Signals annotate only: they never change a technique status or
  `evaluation.json`.

## Exported components in the HTML

`manifest.components[].exported` is the effective bool: `android:exported`
when present, otherwise an intent filter on targetSdk < 31 (`exported_implicit`
marks that case; `exported_attr`/`exported_bool` keep the raw value).
`permission_guard` is true when the component declares a non-empty
`android:permission`.

`report.json` lists every declared component. `report.html` shows only the
**exported components that also have a permission guard**, under
`Exported components with a permission guard (X of Y exported, Z total)`; an
exported component without a guard is counted in the heading but not listed,
and an empty set renders "No exported component with a permission guard." The
TYPE column is the bare type (`service`/`receiver`/`activity`/`provider`) with
`implicit export` as a small muted second line.
