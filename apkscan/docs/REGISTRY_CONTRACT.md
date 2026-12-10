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

## `intent_sinks`

```json
{"sink_id": "ISINK0016", "class_descriptor": "Landroid/content/Context;",
 "method_name": "startActivity", "match_mode": "all_overloads",
 "intent_arg": {"index": 0}, "kind": "activity"}
```

- `intent_arg.index` is the same explicit-argument index the provider sinks use
  (the receiver is dropped): `startActivity(Intent)` is 0,
  `PendingIntent.getActivity(Context, int, Intent, int)` is 2.
- `kind` is `activity`, `service` or `broadcast` and is copied into every
  finding, so a start, bind and send can be told apart in the report.
- The section covers `Context`/`Activity` `startActivity`,
  `startActivityForResult`, `startActivityIfNeeded`, `startActivities`,
  `startService`, `startForegroundService`, `bindService`, `sendBroadcast`,
  `sendOrderedBroadcast`, `sendStickyBroadcast`, `Fragment.startActivity*` and
  the four `PendingIntent` factories. Every entry is generated by
  `tools/build_registries_v3.py`.
- Like provider sinks, intent sinks are matched as ordinary `ApiEntry` rows
  (`Registries.intent_sink_entries`): origin classification, reachability and
  the evidence contract are shared with APIs.

## `intent_destinations.json`

A generated companion file (root `registries/` and the packaged mirror).

- `intent_types`: the fixed type vocabulary, in report order. Every finding
  carries exactly one of these names in `intent_type`:
  `launch_other_app`, `camera`, `dialer_call`, `messaging`, `browser_url`,
  `maps_geo`, `contacts_picker`, `media_picker`, `share`, `market_install`,
  `system_settings`, `device_admin`, `overlay_permission`,
  `accessibility_settings`, `notification_listener_settings`,
  `battery_optimization`, `other_implicit`, `internal`, `unresolved`.
  `internal` (the app's own component) and `unresolved` are shown as such and
  never count as findings; `launch_other_app` and `other_implicit` have no
  table row because the resolved destination decides them.
- `actions`: action -> `{label, scope, type}`. Scope is `system_capability`
  (camera, dialer, messaging, browser, share sheet, picker), `system_settings`
  (settings and installer screens) or `external_app`.
- `action_prefixes`: `android.settings.*` -> "System settings" when the table
  does not name the exact action.
- `data_rules`: Uri prefix -> `{label, scope, type}`. `android.intent.action.VIEW`
  is resolved by data, so a `VIEW` with an `https://` Uri is a browser while a
  `VIEW` with no data stays unknown.
- The type is chosen from the resolved action first, then the data rule, then
  the explicit package (`launch_other_app`), else `other_implicit`. A `tel:`
  Uri that starts with a code in `IND_USSD_FORWARDING` (`tel:*21*`, `tel:*61*`,
  `tel:*62*`, `tel:*67*`, `tel:*002*`) is `dialer_call`, labelled
  `Dialer: call forwarding code`, and its finding has `ussd_forwarding: true`.
  The prefixes are read from the indicator set itself, never copied.
- `packages`: package -> display name. A package outside the table is still
  reported with its raw name (scope `external_app`).
- `constants`: framework field -> action string, used when the app reads a
  constant with `sget-object` (`MediaStore.ACTION_IMAGE_CAPTURE`,
  `Intent.ACTION_VIEW`, `Settings.ACTION_*`).

## `intent_destination` clause

```json
{"src": "intent_destination", "scope": "external_app",
 "explicitness": "explicit", "min": 1}
{"src": "intent_destination", "indicator_set": "IND_SENSITIVE_SETTINGS_ACTIONS"}
{"src": "intent_destination", "scope": "system_capability",
 "intent_type": "dialer_call", "ussd_forwarding": true}
```

Satisfied when at least `min` resolved intent findings match:

- `scope` (one value or all non-own-app scopes when omitted),
- `indicator_set` (the finding's resolved `action` must be one of the set's
  values),
- `explicitness` (`explicit` when a package or component names the destination,
  including a package-specific launch-intent factory),
- `intent_type` (one name or a list, from `intent_types`),
- `ussd_forwarding` (`true` for a call-forwarding code, `false` to exclude it).

An `own_app` destination, an `unknown` scope and an unresolved Intent never
satisfy the clause. Only app-origin findings that are not provably dead count.
`intent_summary` on a technique is `{intent_type: {count, destinations[]}}`
over its rows. `intent_findings.json` carries the same summary over every
finding, and `report.json` carries it again at the top level (both are equal).
The HTML F10 section is built from that one deduplicated list, keyed by
`(sink_id, line, dex_source)`, so an Intent that is evidence for two
techniques is counted and listed once. `TechniqueResult.intent_unresolved`
counts the Intents that could not be followed; the report prints it as one
line, `N intents could not be resolved`. Internal intents travel in `intent_internal` and appear in a
collapsed block, never as a finding.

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

## Intent resolver limits

Implemented in `apkscan/p7_intent/intent.py` on top of the URI resolver's
machinery (`p7_uri.uri`), with the same source/descriptor namespacing.

Handles: `new Intent()` and the `Intent(String)`, `Intent(String, Uri)`,
`Intent(Context, Class)`, `Intent(Intent)` and `Intent(String, Uri, Context,
Class)` constructors; `setAction`, `setClassName`, `setClass`, `setComponent`
(with `new ComponentName(pkg, cls)`), `setPackage`, `setData`,
`setDataAndType`, `setType`, `addCategory`, `putExtra` (key names only) and
`addFlags`; the `PackageManager.getLaunchIntentForPackage` /
`getLeanbackLaunchIntentForPackage` factories; `Intent.createChooser(inner)`,
`Intent.parseUri`; `const-string` and `sget-object` framework constants;
`const-class` for the component class; setters applied to copies of the
register; an Intent returned by a helper; an Intent passed as a parameter; and
a field that holds an Intent.

Cannot resolve: an Intent built by native code or reflection, an Intent that
arrives from another process, and a register written by a switch (only the
fall-through successor is followed). Bounded: 3 inter-procedural hops, at most
8 call sites per parameter, 8 return sites per helper, 20 field writes, a
400-instruction setter window and a 1.5 s budget per sink call. A bound never
produces a destination, only `unresolved` or `partial`.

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
- `intent_findings` rows carry `intent_type` and `ussd_forwarding`. Each has
  three locations, each with its own smali file and line:
  `destination_location` (the `const-string`/`sget`/`const-class` that names
  the package, component or action), `construction_location` (the `new Intent`
  or factory call) and `sink_location` (the start/bind/send call). The F10
  table prints three links per finding: `destination: line N`,
  `built: line N` and `call: line N`.
- `ManifestEvidence.manifest_line` is the physical line of the decoded
  `manifest.xml`: the `uses-permission` element for a permission, the owning
  `<action>` for an intent-filter action, and the opening tag for a component
  or its binding permission. `0` means the line could not be located and the
  report shows plain text. Every manifest link is
  `viewer/manifest.xml.html#L<n>`; the viewer highlights the target band,
  centres it on load and writes `manifest.xml - line N` in the heading. A
  binary AXML manifest has no viewer page, so the evidence is plain text, never
  a link to unreadable bytes.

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
