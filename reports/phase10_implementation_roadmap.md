# Phase 10: implementation roadmap (proposed)

Each step ends at a review gate. Nothing starts before the previous gate is approved. Backend, models, thresholds, risk_v1.0 and demonstration records stay unchanged throughout. External LLM calls stay disabled.

| Step | Scope | Exit criteria |
|---|---|---|
| **10A** (revised) | Midnight Navy design system, 12-column wireframes, interactive mockup, data contracts, route and permission matrix, dependency and test plans | **Your approval** of the revised design |
| **10A+** backend gaps (**done**) | G1–G7 implemented: read-only, user JWT, no migration | 36 pass / 0 fail / 1 deferred; 26 regression suites green; OpenAPI regenerated (55 paths); live data and model invariance verified. **Your approval** of the results. |
| **10B** foundation | `frontend/` scaffold, pinned dependencies (dependency plan §5), tokens and Tailwind/shadcn theme, app shell (sidebar, top bar, readiness banner), auth (Supabase publishable key) with cache isolation, API client and error mapping, generated types | Typecheck, lint and unit tests green. No secret in `dist/`. Role-aware navigation works against the local API. |
| **10C** dashboard | All dashboard panels, including BubbleClusters (d3-force), activity trend, table alternative and full-screen mode | Performance and accessibility budgets met. Renders the real 16-employee subset. Screenshot 1. |
| **10D** analysis pages | Employees and profile (baselines, SHAP, memory), risk assessment detail, multi-agent graph (React Flow), behavioral intelligence page | Screenshots 2–5 |
| **10E** human-centered security | Review workspace, queues, independent confirmation, disagreement resolution, decision history, advisory actions | Integration tests for every 9b state. Pending is never shown as completed. Screenshots 6–7. |
| **10F** investigations and frameworks | Investigation workspace (virtualised timeline, modes, post-assessment labelling), ATT&CK and NIST panels | Screenshots 8–9 |
| **10G** feedback learning, audit, admin | Analytics (operational, with "no data" states), simulated-experiment views (separate and labelled), candidates (no activation), audit logs, user access admin | Screenshot 10. Admin safety tests (no self-escalation, last admin). |
| **10H** validation | The full test plan, including real-user end-to-end runs once the five Supabase Auth accounts exist; research screenshots from real data | Report with passed, failed, blocked and deferred tests listed honestly |

**Risks and mitigations:**

| Risk | Mitigation |
|---|---|
| Node 22.12 sits at the floor of vite and vitest | Pins in the dependency plan; optional Node LTS upgrade |
| Sparse real findings (45) make the clusters small | The design is built for sparsity; nothing is inflated |
| G1/G2 scan cost at larger scale (1.9 s median live, service key) | Server cache (60 s); proposed read-only aggregate view or RPC, which needs approval |
| Device and Communication colours indistinguishable under deuteranopia | Position, labels and icons carry identity; no adjacent stack segments; pattern fill in print and forced-colours mode |
| Real-user tests blocked | Kept separate and labelled; Phase 9b security validation stays incomplete until they pass |
