# Phase 10A: frontend testing and accessibility plan

Test layers are reported separately. A layer is never reported as passing for another:
- unit / component (Vitest, happy-dom);
- contract (generated types against the live OpenAPI);
- integration with MSW (synthetic, labelled fixtures);
- end-to-end against the local API (Playwright);
- end-to-end with real Supabase Auth identities (Playwright, **blocked until the five test accounts exist**).

## 1. Unit and component tests

| Area | Tests |
|---|---|
| Semantics | A null `latest_risk` renders "Not assessed", never "Low". `insufficient_history` and `failed` render as unavailable. `ok` with strength 0 is counted, not drawn. Real zero is distinct from "No data". |
| Bubble layout | The same input gives identical coordinates (determinism). There are no overlaps and nothing goes out of bounds, for 1, 3, 45, 500 and 2,000 nodes. Area is proportional to strength (radius ratio = √ of the strength ratio). The simulation stops: no timers remain after layout. Under reduced motion no transition is applied. |
| Filters | The domain, band, date and employee filters change both the bubbles and the trend. Filters are URL-encoded and round-trip. Reset clears everything. "Showing N of M" appears whenever `matching > shown`. |
| Forms | The Zod schemas mirror the server: rationale 20–4000 characters, reason code valid for the outcome, outcome × target matrix (routine / two-person), at least 2 distinct evidence references with one detection-time core reference for consequential decisions. Duplicate references are not counted twice. |
| Error mapping | Every `code` in `phase10_api_integration_matrix.md` §2 maps to its UI state. A 412 keeps the draft. A 403 is not shown as empty. |
| Formatting | Employee codes, dates and versions are rendered in mono. Disclaimers are present wherever scores appear. |

## 2. Contract tests

- `openapi-typescript` generation from `reports/phase9b_openapi.json` must be reproducible. CI fails if the regenerated types differ, which means the backend changed without the frontend being updated.
- **Field allow-list snapshot:** the UI must not depend on fields the API does not declare.

## 3. Integration tests (MSW, synthetic fixtures labelled `SYNTHETIC`)

- **Dashboard:** first load makes at most 8 requests. G1–G5 missing returns 404, which shows "not available from the API yet" and no fake data.
- **Review flow:**
  - routine decision, followed by an alert status update;
  - a two-person decision shows **Pending confirmation**, never completed;
  - the proposer cannot see the confirm control;
  - a 412 during confirmation shows the stale-evidence path.
- **Cache isolation:** sign in as user A, sign out, sign in as user B. No request or render shows A's data. The query cache is empty after sign-out.
- **Concurrency:** a double-click on Submit sends one request with a single `Idempotency-Key`. A retry after a network error reuses the key.

## 4. End-to-end against the local API (Playwright)

**Setup:** uvicorn on port 8000 plus `vite preview`. Tokens come from the existing local ES256 test signer (`JwksStub`) through a test-only auth adapter. The adapter is **excluded from production builds by a build flag**, and a test checks for its absence in `dist/`.

Covered:
- navigation by role (analyst, senior_analyst, auditor, admin);
- hidden routes return the forbidden state;
- the dashboard renders the 16-employee demonstration subset from real API responses.

**Screenshot capture for the paper** uses this layer with real data only. No values are edited.

## 5. Real-user end-to-end (Supabase Auth): **BLOCKED**

The same flows run with the five real accounts: analyst, senior ×2 (or senior + admin), auditor and an unauthorised user. These complete the deferred Phase 9 and 9b identity tests from the browser side. They stay marked BLOCKED until the accounts exist.

## 6. Accessibility

- **Automated:** `@axe-core/playwright` on every route, with zero serious or critical violations. Contrast follows the Midnight Navy rules in `phase10_ui_ux_design_system.md` §2: `#64748B` only for non-text, `#7C8CA3` for small muted text, `--primary-strong` for filled buttons, and text-safe variants for Device and Critical. A unit test recomputes every token pair from `tokens.css` and fails below the documented ratios. Domain identity is never colour-only: Device and Communication fail CVD separation (ΔE 0.9, deuteranopia), so tests assert that labels and icons are present on chips, legends and clusters.
- **Keyboard:**
  - every control is reachable;
  - the bubbles are focusable, and arrow keys move within a domain;
  - the full-screen dialog traps focus and closes on Escape;
  - focus moves to the first field with an error on form errors.
- **Screen reader:**
  - the SVG summary label lists the per-domain counts;
  - the table view is the complete equivalent of the bubbles;
  - charts have a data-table alternative.
- **Reduced motion:** with `prefers-reduced-motion`, there is no settle animation and no transitions.
- **Zoom:** usable at 200% browser zoom at 1366 × 768.

## 7. Performance (on this laptop)

| Measure | Budget |
|---|---|
| Initial JavaScript (shell plus dashboard route), gzip | < 250 KB |
| Charts and React Flow | Lazy-loaded chunks |
| Bubble layout, 45 nodes | < 10 ms |
| Bubble layout, 2,000 nodes (worst case) | < 150 ms; otherwise it moves to a Web Worker |
| Dashboard interactive against the local API (warm) | < 2 s |
| Filter change to repaint | < 200 ms, excluding the network |
| Tab memory after 10 minutes of navigation | < 400 MB, no growth across route changes (heap snapshot check) |

## 8. Security tests

- **Production build scan:** the build has no `SUPABASE_SECRET` or service-role key, no `VITE_*` variable beyond the three allowed, and no `localhost` credential.
- **Direct-database guard:** no Supabase `.from(` or `.rpc(` calls exist in `src/`. This is a lint rule: the SDK is limited to `auth`.
- **Navigation guards:** hiding a route never replaces a backend 403. This is tested by forcing URLs.
- **Content Security Policy:** recommended for production (`connect-src` limited to the API and Supabase Auth origins). It is documented for deployment, not enforced by the dev server.

## 9. Backend contract tests added in Phase 10A+ (executed)

`scripts/test_phase10a_plus_api.py` gave 36 pass, 0 fail and 1 deferred; results are in `reports/phase10a_plus_test_results.json`.
- **Synthetic (in-memory RLS simulation):**
  - G1: status semantics, de-duplication, isolation, filters, validation, pagination, field allow-list, empty scope, cache scoping;
  - G2: ISO weeks, denominators, gaps, filters, window caps;
  - G3: counts, post-assessment flag, filters, sort, cursor-sort mismatch, route coexistence;
  - G4: visible queues, independence rules, count = list length, schema-not-ready, failure reported as unavailable;
  - G5: counting precedence, isolation;
  - G6: exact permissions, no new privileges;
  - G7: access parity with candidate detail, path withholding, no activation, 404 and 503;
  - OpenAPI typing and route order; a performance check with 6,000 agent rows.
- **Live, read-only, service key (not real-user RLS):** G1 totals against independent COUNTs, G2 sums, G5 against 12 / 33 / 187 rows, queue reachability, 0 live candidates, latency.
- **Deferred to Phase 11:** real-user RLS for G1–G5 and G7.

The frontend's MSW handlers in Phase 10B are generated from these same response models (`phase10a_plus_openapi.json`).
