# Registry contract

Hard-coded identifiers the engine, indicators and argument analysis look up
directly in the loaded registry. A replacement registry may omit any of them;
the code skips them silently when they are absent.

## Technique ids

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