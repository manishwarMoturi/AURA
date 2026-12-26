# Phase 10A (revised): frontend dependency plan

**Status: planned, not installed.** The design revision adds no package: the theme is CSS variables plus Tailwind tokens, and the icons remain `lucide-react`. Fonts are self-hosted through `@fontsource/inter` and `@fontsource/jetbrains-mono`, which will be verified, with versions, engines and advisories, in the Phase 10B dry run. Nothing is installed now. Versions were read from the public npm registry (`npm view`) on 2026-12-17.

**Local toolchain:** Node **22.12.0**, npm 10.9.0, Windows 11, 16 GB RAM, about 121 GB free on C:.

**Location:** a new `frontend/` folder with its own `package.json` and `package-lock.json`. The root `package.json` (`@supabase/server`, not installed) is left alone. Python venvs are unaffected.

## 1. Node compatibility findings (these drive the pins)

| Package | Latest | Its Node requirement | Local 22.12 | Decision |
|---|---|---|---|---|
| react-router | 8.5.5 | ≥ 22.22.0 | ✗ | **Pin 7.18.x** (Node ≥ 20) |
| eslint | 10.17.0 | ^22.13.0 | ✗ | **Pin 9.39.x** |
| jsdom | 31.3.0 | ^22.22.2 | ✗ | **Use happy-dom 21** (≥ 20) for Vitest, or pin jsdom 26.1 |
| vite | 8.4.4 | ^20.19 \|\| ≥ 22.12.0 | ✓ (exactly at the floor) | Use |
| vitest | 5.1.2 | ^22.12.0 | ✓ (exactly at the floor) | Use |
| @supabase/supabase-js | 2.120.1 | ≥ 22.0.0 | ✓ | Use |
| @axe-core/playwright, msw | 4.14.1, 3.0.11 | ≥ 22.12.0 | ✓ | Use (dev only) |

**Alternative:** upgrading Node to the current 22 LTS (≥ 22.22) would allow the latest react-router, eslint and jsdom. That is a machine change, so it is your choice. The plan works on 22.12 as is.

## 2. Runtime dependencies

| Package | Planned version | Purpose | Peer check |
|---|---|---|---|
| react, react-dom | 19.3.x | UI | – |
| react-router | 7.18.x | Routing, lazy routes | react ≥ 18 ✓ |
| @tanstack/react-query | 5.108.x | Server state, cache isolation | react ^18 \|\| ^19 ✓ |
| @tanstack/react-table | 9.3.x | Tables (headless) | react ≥ 18 ✓ |
| @tanstack/react-virtual | 3.15.x | Virtualised timelines and tables | react ^19 ✓ |
| recharts (+ react-is 19.3.x) | 3.11.x | Trend, risk history, SHAP bars | react ^19 ✓; react-is is a required peer |
| @xyflow/react | 13.1.x | Multi-agent workflow graph | react ≥ 18 ✓ |
| d3-force, d3-scale, d3-zoom | 3.0.1, 4.0.3, 3.0.1 | Bubble layout, radius scale, full-screen zoom | – (modular, no `d3` bundle) |
| @supabase/supabase-js | 2.120.x | Auth only (publishable key) | optional peer `@opentelemetry/api`, **not installed** (no telemetry) |
| react-hook-form, @hookform/resolvers, zod | 7.93.x, 7.0.x, 4.6.x | Decision, review and action forms | resolvers support zod ^4 ✓ |
| lucide-react | 1.94.x | Icons | react ^19 ✓ |
| tailwindcss, @tailwindcss/vite | 4.3.x | Styling | vite ^8 ✓ |
| shadcn components | (copied source, via the `shadcn` 4.24 CLI, dev-only) | Radix-based primitives | The CLI adds only the Radix packages the chosen components need |

## 3. Development dependencies

typescript, vite 8.4, @vitejs/plugin-react 6.3, vitest 5.1, happy-dom 21, @testing-library/react 16.3 and user-event, msw 3, @playwright/test 1.66, @axe-core/playwright 4.14, openapi-typescript 7.13, eslint 9.39, @types/d3-force, @types/d3-scale and @types/d3-zoom.

**TypeScript:** the registry's latest is 7.0.2, a major release. Use 7.0 only after confirming that `@vitejs/plugin-react`, `openapi-typescript` and the eslint TypeScript parser support it. Otherwise pin TypeScript 5.9.x. This is decided in 10B by a dry-run type check, not assumed here.

## 4. Deliberately not installed

- the full `d3` bundle, and any second chart or graph library (no Chart.js, Nivo or Cytoscape);
- Redux, Zustand or any other state library (TanStack Query plus URL state is enough);
- axios (fetch is enough);
- any LLM SDK;
- any telemetry or analytics SDK (`@opentelemetry/api` included);
- Supabase server or admin SDKs in the frontend;
- CSS-in-JS libraries;
- moment or dayjs (`Intl` and small helpers are enough).

## 5. Installation procedure (in 10B, after approval)

1. Record the environment: `node -v`, `npm -v`, and a snapshot of the empty `frontend/`.
2. Run `npm install --dry-run` with the exact pins and review the resolved tree for unexpected packages and install scripts.
3. Install with `--ignore-scripts` first, then allow scripts only for packages that need them (none are expected besides Playwright's browser download, which is a separate explicit step).
4. Run `npm audit --omit=dev`, `npm ls` (no peer warnings) and `npm run typecheck`.
5. Commit `package-lock.json` (only when you ask for commits). Builds use `npm ci`.

**Bundle budget:**
- initial route JavaScript under 250 KB gzip;
- Recharts, React Flow and d3 in lazily loaded chunks, never in the shell.
