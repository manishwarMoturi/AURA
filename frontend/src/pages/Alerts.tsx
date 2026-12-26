import { useState } from 'react'
import { Link, useParams } from 'react-router'
import { AlertTable, SOURCES, useEmployeeCodes } from '../components/AlertTable'
import { PositionFields, Rationale, emptyPosition, needsSecondReviewer } from '../components/DecisionFields'
import { Contributions, Deviations, Shap } from '../components/Detection'
import { AgentCards } from '../components/Evidence'
import { useMe } from '../components/Shell'
import { Band, Button, Card, ErrorBox, Load, Note, Pill, Table, day, num, short, words } from '../components/ui'
import { api, useApi, useWrite } from '../lib/api'

const STATUSES = ['open', 'under_review', 'escalated', 'closed_benign', 'closed_policy_violation', 'dismissed']

export function Alerts() {
  const [status, setStatus] = useState('')
  const [cursor, setCursor] = useState<string | null>(null)
  const q = useApi('/alerts', { status, limit: 50, cursor })
  const codes = useEmployeeCodes()
  return (
    <Card title="Alerts" action={
      <select aria-label="Status" value={status} onChange={(e) => { setStatus(e.target.value); setCursor(null) }}>
        <option value="">All statuses</option>
        {STATUSES.map((s) => <option key={s} value={s}>{words(s)}</option>)}
      </select>}>
      <Load q={q}>{(p) => <>
        <AlertTable alerts={p.items} codes={codes} />
        {p.next_cursor && <Button className="mt-3" onClick={() => setCursor(p.next_cursor)}>Next page</Button>}
      </>}</Load>
    </Card>
  )
}

function DecisionForm({ alert, evidence }: { alert: any; evidence: { type: string; id: string; label: string }[] }) {
  const [position, setPosition] = useState(emptyPosition)
  const [rationale, setRationale] = useState('')
  const [picked, setPicked] = useState<string[]>([])
  // one key per form, so a retried submit returns the same decision instead of creating a second one
  const [key, setKey] = useState(() => crypto.randomUUID())
  const submit = useWrite(async () => {
    await api(`/alerts/${alert.id}/decisions`, {
      method: 'POST',
      headers: { 'If-Match': alert.etag, 'Idempotency-Key': key },
      body: { outcome: position.outcome, reason_code: position.reason, target_status: position.target, rationale: rationale.trim(), evidence_refs: evidence.filter((e) => picked.includes(e.id)).map(({ type, id }) => ({ type, id })) },
    })
    setRationale(''); setPicked([]); setKey(crypto.randomUUID())
  })

  return (
    <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); submit.mutate(undefined) }}>
      <PositionFields value={position} onChange={setPosition} />
      <Rationale value={rationale} onChange={setRationale} />
      <fieldset className="m-0 border-0 p-0 text-[13px]">
        <legend className="mb-1 text-xs text-dim">Evidence you relied on</legend>
        {evidence.map((e) => (
          <label key={e.id} className="flex items-center gap-2 py-0.5">
            <input type="checkbox" checked={picked.includes(e.id)} onChange={(x) => setPicked(x.target.checked ? [...picked, e.id] : picked.filter((i) => i !== e.id))} />
            {e.label}
          </label>
        ))}
      </fieldset>
      {needsSecondReviewer(position.outcome, position.target) && <p className="m-0 rounded-md bg-amber-500/15 p-2.5 text-xs text-amber-300">This needs an independent senior reviewer before it takes effect. Select at least two evidence items.</p>}
      {submit.isError && <ErrorBox error={submit.error} />}
      {submit.isSuccess && <p role="status" className="m-0 text-green-300">Decision recorded. Check its state in the history below.</p>}
      <Button primary type="submit" disabled={submit.isPending || rationale.trim().length < 20}>Submit decision</Button>
    </form>
  )
}

export function AlertDetail() {
  const { id } = useParams()
  const me = useMe()
  const alert = useApi(`/alerts/${id}`)
  const a = alert.data
  const employee = useApi(a ? `/employees/${a.employee_id}` : null)
  const risk = useApi(a?.risk_assessment_id ? `/risk-assessments/${a.risk_assessment_id}` : null)
  const detection = useApi(a ? `/detections/${a.detection_id}` : null)
  const agents = useApi(a?.risk_assessment_id ? `/risk-assessments/${a.risk_assessment_id}/agents` : null)
  const history = useApi(`/alerts/${id}/history`)
  const move = useWrite((status: string) => api(`/alerts/${id}/status`, { method: 'PATCH', headers: { 'If-Match': a.etag }, body: { status } }))
  const reopen = a && !['open', 'under_review'].includes(a.status)

  const evidence = [
    ...(a?.risk_assessment_id ? [{ type: 'risk_assessment', id: a.risk_assessment_id, label: 'Risk assessment' }] : []),
    ...(a ? [{ type: 'detection', id: a.detection_id, label: 'Detection result' }] : []),
    ...(agents.data?.agents ?? []).map((x: any) => ({ type: 'agent_result', id: x.id, label: `Agent finding: ${words(x.agent_name)}` })),
  ]

  return (
    <Load q={alert}>
      {(al) => <>
        <Card title={<><span className="font-mono">{employee.data?.source_user_id ?? short(al.employee_id)}</span> · {day(detection.data?.activity_date ?? al.created_at)}</>}
          action={<Pill tone={al.status === 'open' ? 'warn' : 'plain'}>{words(al.status)}</Pill>}>
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-dim">{SOURCES[al.alert_source] ?? al.alert_source} · score {num(al.risk_score)}</span>
            {/* reopening needs a written rationale and is not offered here */}
            {me.permissions.includes('review_alerts') && !reopen && al.allowed_transitions.map((s: string) => <Button key={s} onClick={() => move.mutate(s)} disabled={move.isPending}>Mark {words(s).toLowerCase()}</Button>)}
            <Link className="ml-auto text-accent" to={`/investigations?employee=${employee.data?.source_user_id ?? ''}&date=${day(detection.data?.activity_date)}`}>Investigate this day</Link>
          </div>
          {move.isError && <div className="mt-2"><ErrorBox error={move.error} /></div>}
        </Card>

        <div className="grid items-start gap-4 xl:grid-cols-[1fr_360px]">
          <div className="flex min-w-0 flex-col gap-4">
            <Card title="Risk assessment">
              {al.risk_assessment_id ? <Load q={risk}>{(r) => <>
                <p className="mt-0">Daily {num(r.daily_score)} · accumulated {num(r.accumulated_score)} · <Band band={r.risk_band} /> · <span className="font-mono">{r.scoring_version}</span></p>
                <details><summary className="text-dim">Score contributions</summary><Contributions data={r.contributions} /></details>
                <Note>Scores prioritise review. They are not probabilities of intent.</Note>
              </>}</Load> : <span className="text-dim">Not assessed</span>}
            </Card>
            <Card title="Detection: what the model used and how the day differed">
              <Load q={detection}>{(d) => <>
                <p className="mt-0">XGBoost score {num(d.xgboost_score, 3)} (threshold {num(d.threshold_value, 3)}) · {words(d.classification)}</p>
                <h3 className="mb-1 text-sm">SHAP contributions</h3>
                <Shap data={d.shap_explanations} />
                <h3 className="mb-1 text-sm">Deviation from own baseline</h3>
                <Deviations data={d.behavioral_deviations} />
                <Note>SHAP explains the model, not the person's intent.</Note>
              </>}</Load>
            </Card>
            <Card title="Agent findings">
              {al.risk_assessment_id ? <Load q={agents}>{(b) => <AgentCards bundle={b} />}</Load> : <span className="text-dim">No agent results</span>}
            </Card>
            <Card title="History">
              <Load q={history}>{(h) => <>
                <Table head={['When', 'Outcome', 'Reason', 'State', '']} empty="No decisions yet."
                  rows={h.decisions.map((d: any) => [day(d.created_at), words(d.outcome), words(d.reason_code), <Pill tone={d.state === 'pending_confirmation' ? 'warn' : 'plain'}>{words(d.state)}</Pill>, <Link className="text-accent" to={`/review/decisions/${d.id}`}>Open</Link>])} />
                {h.status_events.length > 0 && <Table head={['When', 'From', 'To', 'By role']} rows={h.status_events.map((e: any) => [day(e.created_at), words(e.from_status), words(e.to_status), words(e.actor_role)])} />}
              </>}</Load>
            </Card>
          </div>
          {me.permissions.includes('submit_feedback') && (
            <Card title="Your decision" className="xl:sticky xl:top-4"><DecisionForm alert={al} evidence={evidence} /></Card>
          )}
        </div>
      </>}
    </Load>
  )
}
