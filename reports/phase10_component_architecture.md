# Phase 10A (revised): component architecture

React 19 with TypeScript in strict mode. Routes are lazy-loaded features. Data comes through TanStack Query hooks generated from typed API functions.

## 1. Layers

```
app/        App, router, providers (QueryClient, AuthProvider, ThemeProvider, TooltipProvider)
shell/      AppShell ─ Sidebar (NavGroup, NavItem, CollapseToggle; 232/68 px; permission-aware) ─ TopBar (PageTitle,
            DatasetSelect, DateRange, EmployeeSearch, FiltersSheet[<1100px], ReviewQueueButton[G4], UserMenu, SignOut)
            ─ ReadinessBanner ─ <Outlet/>
lib/        apiClient (fetch, bearer, problem+json → ApiError), queryKeys(user, dataset, ...), auth (supabase-js),
            idempotency (key per form open), etag helpers, format (mono dates/ids), disclaimers
api/        types.gen.ts (from reports/phase10a_plus_openapi.json via openapi-typescript), hooks per resource
components/ ui/ (shadcn: button, select, dialog, tabs, tooltip, popover, table, badge, skeleton, sheet)
            data/ RiskBandBadge, DomainBadge, StatusPill, DecisionStateBadge, Mono, MetricTile,
                  EmptyState{kind: no_data | zero | unavailable | forbidden | not_yet_available}, DataTable (TanStack)
            charts/ RiskBandBar, TrendComposed (Recharts), ShapBars, RiskHistory
            viz/ BubbleClusters (d3-force), BubbleTooltip, BubbleTable (accessible alternative)
features/   one folder per route group (below)
```

## 2. Dashboard composition (12-column grid, full-width rows)

```
DashboardPage  <Grid cols=12 gap=20>
├─ Row 1  KpiRow (5 × KpiCard)               ← useDashboardSummary()
├─ Row 2  BehavioralRiskPanel   span 8        ← useAgentFindings(filters)            (G1)
│         │ PanelToolbar (DomainChips, BandSelect, Reset, TableToggle, Fullscreen)
│         │ BubbleClusters | BubbleTable · CountLine (shown / matching / unavailable) · SelectionStrip
│         RiskOverviewCard      span 4        ← useDashboardSummary()  (bands, coverage, not assessed)
├─ Row 3  ActivityTrendsPanel   span 8        ← useAgentTrends(filters)              (G2)
│         │ AssessedLineChart (own axis) / FindingsStackedBars (own axis), shared x, GapHatch
│         AgentOverviewCard     span 4        ← useAgentFindings().scope_totals      (G1, same query)
├─ Row 4  RecentAlertsTable     span 8        ← useAlerts({limit: 6})
│         HumanCenteredCard     span 4        ← useReviewQueueSummary()              (G4)
└─ Row 5  RecentInvestigations  span 4        ← useInvestigations({limit: 4})        (G3)
          AttackCandidatesCard  span 4        ← useFrameworkSummary().attack         (G5)
          NistAdvisoryCard      span 4        ← useFrameworkSummary().nist           (G5, same query)
```

Breakpoints follow the app container width, not the window: at ≤ 1200 px every span-8/4 pair stacks to 12, and at ≤ 820 px row 5 stacks.

**Shared filter state:** dataset, date range, domain, risk band and employee live in the URL search parameters, which become the single source of truth through a `useDashboardFilters()` hook. Dashboard views can therefore be shared and reproduced for research screenshots.

## 3. BubbleClusters (the key custom component)

- **Props:** `items`, `width`, `height`, `filters`, `selectedId`, `onSelect`, `reducedMotion`.
- **Layout:** `useMemo` → `computeLayout(items, size)`:
  - sorts items deterministically;
  - seeds positions on a spiral;
  - runs `d3-force` (`forceX`, `forceY`, `forceCollide`) for a fixed `tick(n)` with clamping, then stops;
  - returns `{id, x, y, r}`.
- **Rendering:** React renders the SVG. D3 does no DOM work; it only computes positions, so React stays the single owner of the DOM.
- **Bounds:** maximum 2,000 nodes. Above 300 nodes the collide iterations are reduced. The layout runs in a `useDeferredValue` transition so input stays responsive. If a performance test (testing plan) shows more than 50 ms, it moves to a Web Worker.

## 4. Review workspace composition

```
AlertReviewPage (route /alerts/:id/review)
├─ EvidencePanel (left, scroll)  ← useAlert, useRiskAssessment, useDetection, useAgents, useInvestigation*, useSimilarReviewed
└─ DecisionPanel (right, sticky)
   ├─ DecisionForm (React Hook Form + Zod schema mirroring server rules; Idempotency-Key per open; If-Match = alert etag)
   ├─ TwoPersonNotice (derived from outcome × target, the same table as aura_decision_kind)
   └─ DecisionHistory ← useAlertDecisions, useAlertHistory
ConfirmationPage (/review/confirm/:decisionId) · DisagreementPage (/review/disagreements/:id)
```

**Mutation rules:**
- `onSuccess` invalidates the alert, its decisions, the queues summary and the dashboard summary.
- On 412 there is no optimistic update; the page refetches and keeps the draft.

## 5. State and cache rules

| Data | `staleTime` | Notes |
|---|---|---|
| `/me` | Permission TTL from the response | Refetched on window focus |
| Dashboard aggregates | 60 s | Matches the server cache |
| Lists | 30 s | |
| Details | 15 s | |
| Review queues | 10 s | Refetch interval only while the queue page is visible |

- **Keys:** `[userId, dataset, resource, params]`. `queryClient.clear()` runs on sign-out or user change.
- **Persistence:** none. Nothing is written to `localStorage` except the Supabase session the SDK manages, and UI preferences such as sidebar state and density.
