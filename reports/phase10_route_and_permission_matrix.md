# Phase 10A (revised): route and permission matrix

**Roles** come from `aura_user_access` via `GET /me`: analyst, senior_analyst, auditor and admin.

**Permissions today** (`backend/api/routers/core.py` `PERMISSIONS`):

| Permission | Roles |
|---|---|
| `read_data` | analyst, senior_analyst, admin |
| `review_alerts` | analyst, senior_analyst, admin |
| `submit_feedback` | analyst, senior_analyst, admin |
| `run_investigations` | analyst, senior_analyst, admin |
| `persist_investigations` | analyst, senior_analyst, admin |
| `reopen_alerts` | senior_analyst, admin |
| `resolve_evidence` | senior_analyst, admin |
| `read_audit_logs` | auditor, admin |
| `manage_user_access` | admin |

**G6 additions (implemented in Phase 10A+).** They mirror rules the backend already enforces and grant nothing new:

| Permission | Roles | Backend rule it mirrors |
|---|---|---|
| `confirm_decisions` | senior_analyst, admin | `POST /decisions/{id}/reviews` (`senior_writer`) |
| `resolve_disagreements` | senior_analyst, admin | `POST /disagreements/{id}/resolution` (`senior_writer`) |
| `approve_actions` | senior_analyst, admin | approve / reject in `POST /actions/{id}/decision` |
| `review_candidates` | admin | `POST /candidates/{v}/reviews` (`admin_writer`) |
| `read_candidates` | all four roles | `GET /candidates*` (`DATA_ROLES` + auditor; 009 RLS `aura_current_role() is not null`) |

Navigation hides what a role cannot use. **The backend enforces everything**, and a direct URL to a hidden route shows the forbidden state, not an error page.

Legend: ✓ allowed · R read-only · – hidden (403 if forced) · own = own records only.

| Route | Page | analyst | senior_analyst | auditor | admin | Gate |
|---|---|---|---|---|---|---|
| `/` | Dashboard | ✓ | ✓ | – | ✓ | `read_data` |
| `/employees`, `/employees/:id` | Employees, profile | ✓ | ✓ | – | ✓ | `read_data` |
| `/risk`, `/risk/assessments/:id` | Risk analytics, assessment | ✓ | ✓ | – | ✓ | `read_data` |
| `/behavioral` | Behavioral intelligence (full-page bubbles and table) | ✓ | ✓ | – | ✓ | `read_data` |
| `/alerts`, `/alerts/:id` | Alerts | ✓ | ✓ | – | ✓ | `read_data` |
| `/alerts/:id/review` | Review workspace | ✓ | ✓ | – | ✓ | `review_alerts` |
| status open ↔ under_review | (control) | ✓ | ✓ | – | ✓ | `review_alerts` |
| reopen / de-escalate | (control) | – | ✓ | – | ✓ | `reopen_alerts` |
| `/agents`, `/agents/:assessmentId` | Multi-agent intelligence | ✓ | ✓ | – | ✓ | `read_data` |
| `/investigations`, `/investigations/:id` | Investigations | ✓ | ✓ | – | ✓ | `read_data` |
| run / save investigation | (control) | ✓ | ✓ | – | ✓ | `run_` / `persist_investigations` |
| resolve raw evidence | (control) | – | ✓ | – | ✓ | `resolve_evidence` |
| `/review` | Queues: open_alerts, my_decisions, decided, actions_proposed | ✓ | ✓ | – | ✓ | `review_alerts` |
| `/review/confirm/:id` | Independent confirmation | – | ✓ (not own) | – | ✓ (not own) | G6 `confirm_decisions` |
| `/review/disagreements/:id` | Resolution | – | ✓ (independent) | – | ✓ (independent) | G6 `resolve_disagreements` |
| `/review/actions` | Propose: all data roles; approve / reject: seniors (not own) | ✓ propose | ✓ | – | ✓ | G6 `approve_actions` |
| `/learning` | Feedback analytics | ✓ | ✓ | – | ✓ | `read_data` |
| `/learning/candidates`, `/learning/candidates/:v` | Candidate list, detail and G7 evaluation | R | R | R | R + review | `read_candidates`; review: `review_candidates` |
| `/frameworks` | ATT&CK / NIST lookup | ✓ | ✓ | ✓ | ✓ | signed in (`current_principal`) |
| `/audit` | Audit logs | – | – | ✓ | ✓ | `read_audit_logs` |
| `/admin` | User access | – | – | – | ✓ | `manage_user_access` |
| `/settings` | Personal UI preferences | ✓ | ✓ | ✓ | ✓ | signed in |

**Notes:**
- **Auditor** has no datasets by design (`auditor_has_no_datasets`). Its landing page is `/audit`, and the dashboard is hidden.
- **Two-person rules** (not own, independence) are shown in the UI from the decision's `proposed_by` and the review ids. The server is the authority: `self_review_forbidden` and `resolver_not_independent`.
- **Dataset scope:** the dataset selector lists only `me.datasets`. Every request carries the selected dataset where the endpoint accepts it, and the server still scopes results to the caller's grants.
- **Dashboard queue badge:** the badge counts `open_alerts` for all data roles. Seniors also see the `pending_confirmation` and `disagreements` counts through G4.

**Corrections in this revision:**
- **Candidates.** The earlier matrix hid candidates from auditors while showing analysts "R". The actual rule, in the 009 RLS policy and the existing `GET /candidates/{version}`, lets all four roles read candidates, and only admin may review them. G7 `/candidates/{version}/evaluation` uses exactly that rule, so evaluation details are visible wherever the candidate itself is. If analysts should not see evaluation details, that requires restricting both endpoints and the RLS policy together; it is not done here, because no migration is approved.
- **Framework lookup** endpoints accept any signed-in AURA role, including auditor.
- **Queue visibility:** G4 lists only the queues a role may open. Analysts get open_alerts, my_decisions, decided and actions_proposed. Seniors and admins also get pending_confirmation, disagreements and actions_pending_approval.
