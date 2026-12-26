# Human-centred review workflow (Phase 9b)

AURA prioritises alerts for people to review. It never decides about a person and never acts on one. This document describes how a review becomes a recorded, accountable decision. It is enforced in the database (proposed migration 009, Revision 4), and the API (`backend/api/routers/review.py`) mirrors it.

## 1. Principles

1. **People decide; the system records.** Scores, agents, ATT&CK mappings and NIST recommendations are inputs to a human review. None of them closes, escalates or resolves anything.
2. **Consequential conclusions need two independent people.** Escalation and confirmed policy violations take a proposer and a different senior reviewer. A disagreement takes a third independent person.
3. **Nothing is overwritten.** Corrections, withdrawals, reopenings and resolutions add records. Every earlier opinion stays in the history.
4. **Bound to evidence.** A decision stores digests of the evidence it reviewed. If that evidence changes before confirmation, the decision cannot be confirmed and needs a fresh review.
5. **Learning is offline and gated.** Feedback feeds analytics and offline experiments only. Configurations never change automatically, and publication is frozen in 009.
6. **No enforcement.** AURA cannot suspend, block, disable, discipline or terminate anyone. Advisory actions are organisational measures recorded as reported, never executed.

## 2. Decision kinds

| Outcome | Target status | Kind | Takes effect |
|---|---|---|---|
| false_positive / benign_explained | none, `closed_benign`, `dismissed` | routine | immediately (one analyst) |
| needs_more_information | none | routine | immediately |
| needs_more_information | `escalated` | two-person | after independent confirmation |
| true_positive | `escalated`, `closed_policy_violation` | two-person | after independent confirmation |

**Every decision needs:**
- an outcome;
- a reason code valid for that outcome;
- a written rationale of 20–4,000 characters;
- the current alert ETag (`If-Match`) or an idempotency key.

**Two-person decisions also need sufficient evidence:**
- at least 2 distinct references;
- at least one from detection time;
- at least one core record (risk assessment, detection or daily features).

## 3. State machine

```text
                      routine ──────────────► effective ──(correction)──► superseded
                                                  │ (alert reopened)
                                                  ▼
                                              suspended
 propose (two-person) ─► pending_confirmation ─┬─ confirm (other senior) ─► confirmed
                                               ├─ reject ────────────────► rejected
                                               ├─ disagree ──► disputed ─┬─ resolve (3rd person) ─► resolved
                                               │                         └─ void (evidence changed) ─► stale
                                               ├─ withdraw (proposer) ──► withdrawn
                                               ├─ edit (new version) ───► superseded
                                               └─ void (evidence changed) ► stale
```

**States in force:** `effective`, `confirmed`, `resolved`. These are the only states that count as a reviewed outcome and the only ones eligible for learning.

**Guarantees.** Each is enforced and tested against the real SQL.
- **Self-confirmation** is refused at both the API (403) and the database (42501).
- **Confirmation is bound to the exact content hash.** An edited proposal has a new hash, and the old hash gets 412.
- **Concurrent confirmations:** exactly one succeeds; the others get 409 or 412.
- **Locking:** lock order is alert → decisions (ascending id) → disagreement → action, the same in every RPC.
- **Evidence changed after proposal:** confirmation and resolution get 412. The proposer or a senior may void the decision as `stale`, but only when the evidence really changed (otherwise 409).
- **Disputed decisions** cannot be withdrawn. Only a third person resolves them (not the proposer, not the disagreeing reviewer). With no such person, the disagreement stays open; there is no automatic or AI resolution.
- **Reopening** a closed or escalated alert needs a senior and a rationale. The decision in force becomes `suspended` and stops counting as a label.
- **Decision in force, evidence later re-ingested:** the decision stays in force. It records what was reviewed at the time, and its digest shows the difference. A correction supersedes it and binds the new digests.

## 4. Alert status

- **Via PATCH `/alerts/{id}/status`** (the `aura_change_alert_status` RPC): only `open` and `under_review`.
- **Via decisions:** closing, escalating and dismissing happen only when a decision takes effect, in the same transaction.
- **Direct table updates** by users are revoked (42501).
- **Service-role maintenance path** (Revision 4 guard): it may move an alert between `open` and `under_review` only, and only while no decision is in force or outstanding. It cannot set closing or escalation statuses, delete decided alerts, write decisions or insert feedback.
- **Audit:** every status change is recorded in `alert_status_events` (with `via` = decision, manual or maintenance) and in `audit_logs`.

## 5. Advisory action register

- **Templates:** actions come from 10 allow-listed organisational templates (policy review, logging improvement, DLP coverage review, evidence preservation, incident triage, awareness, correlation review, feature-mapping validation). Each links to NIST recommendations.
- **Linking:** an action may link only to a recommendation from the same alert's investigation.
- **Approval:** an independent senior must approve it.
- **Completion:** reported by the proposer or a senior, and always marked `reported_not_verified`.
- **Never executed:** AURA executes nothing.
- **Free-text notes:** notes describing enforcement against a person are refused. This is defence in depth; the template allow-list is the primary control.

## 6. From decisions to learning (feedback_eligibility_v1)

There is one sample per employee-day, computed identically in SQL (`aura_employee_day_label_at`) and Python (`eligibility.employee_day_labels`). Tests show 511 evaluations equal at the migration level, plus a boundary sweep through the API. A day is `eligible` only if:
- every alert of the day has a decision in force at the cutoff;
- no two-person decision is outstanding;
- no decision is NMI;
- the outcomes agree.

Labels use the final resolved outcome, reason and rationale. Historical cutoffs are strict (`effective_from < T`), so a later supersession cannot change what was known at an earlier time.

## 7. Verification status

| Layer | Status |
|---|---|
| Database rules (local PostgreSQL 17, exact 009 file) | 545/545 migration checks (`validate_migrations_local.py`) |
| API over real 009 SQL (local stand-in identities) | 35/35 HTTP-over-SQL tests (`test_phase9b_api_sql.py`) |
| Real Supabase Auth users | **Deferred:** 009 not deployed, test accounts not created (`test_phase9b_live.py` prepared, 12 tests) |
