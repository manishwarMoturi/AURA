import { words } from './ui'

/** Mirrors backend/services/feedback/policy.py so errors are caught early; the server stays the authority. */
export const REASONS: Record<string, string[]> = {
  true_positive: ['policy_violation_confirmed', 'data_handling_breach', 'unauthorized_device_use', 'corroborated_multi_source', 'other'],
  false_positive: ['expected_job_duty', 'scheduled_maintenance', 'known_business_process', 'data_quality_issue', 'model_feature_artifact', 'duplicate_alert', 'other'],
  benign_explained: ['approved_exception', 'travel_or_shift_change', 'legitimate_project_work', 'onboarding_or_role_change', 'other'],
  needs_more_information: ['insufficient_evidence', 'missing_data_stream', 'awaiting_context', 'requires_senior_review', 'other'],
}
export const TARGETS: Record<string, (string | null)[]> = {
  true_positive: ['escalated', 'closed_policy_violation'],
  false_positive: ['closed_benign', 'dismissed', null],
  benign_explained: ['closed_benign', 'dismissed', null],
  needs_more_information: [null, 'escalated'],
}
export const needsSecondReviewer = (outcome: string, target: string | null) => target === 'escalated' || target === 'closed_policy_violation' || (outcome === 'true_positive' && !!target)

export interface Position { outcome: string; target: string | null; reason: string }
export const emptyPosition: Position = { outcome: 'needs_more_information', target: null, reason: 'insufficient_evidence' }

export function PositionFields({ value, onChange }: { value: Position; onChange: (p: Position) => void }) {
  return (
    <>
      <fieldset className="m-0 flex flex-col gap-1.5 border-0 p-0">
        <legend className="mb-1.5 text-xs text-dim">Outcome</legend>
        {Object.keys(REASONS).map((o) => (
          <label key={o} className={`flex items-center gap-2.5 rounded-md border px-2.5 py-2 ${value.outcome === o ? 'border-primary bg-selected' : 'border-line'}`}>
            <input type="radio" name="outcome" checked={value.outcome === o} onChange={() => onChange({ outcome: o, target: TARGETS[o][0], reason: REASONS[o][0] })} />
            {words(o)}
          </label>
        ))}
      </fieldset>
      <label className="flex flex-col gap-1 text-xs text-dim">Resulting status
        <select value={value.target ?? ''} onChange={(e) => onChange({ ...value, target: e.target.value || null })}>
          {TARGETS[value.outcome].map((t) => <option key={t ?? ''} value={t ?? ''}>{t ? words(t) : 'Keep current status'}</option>)}
        </select>
      </label>
      <label className="flex flex-col gap-1 text-xs text-dim">Reason
        <select value={value.reason} onChange={(e) => onChange({ ...value, reason: e.target.value })}>
          {REASONS[value.outcome].map((r) => <option key={r} value={r}>{words(r)}</option>)}
        </select>
      </label>
    </>
  )
}

export function Rationale({ value, onChange, label = 'Rationale (20 to 4000 characters)' }: { value: string; onChange: (v: string) => void; label?: string }) {
  return (
    <label className="flex flex-col gap-1 text-xs text-dim">{label}
      <textarea rows={5} maxLength={4000} value={value} onChange={(e) => onChange(e.target.value)} />
      <span className="text-right">{value.trim().length}/4000</span>
    </label>
  )
}
