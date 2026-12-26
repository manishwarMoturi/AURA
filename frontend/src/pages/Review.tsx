import { useState } from 'react'
import { Link, useParams } from 'react-router'
import { PositionFields, Rationale, emptyPosition } from '../components/DecisionFields'
import { useMe } from '../components/Shell'
import { Button, Card, ErrorBox, Facts, Load, Note, Pill, Table, day, short, words } from '../components/ui'
import { api, useApi, useWrite } from '../lib/api'

export function Review() {
  const summary = useApi('/review-queues/summary')
  const [queue, setQueue] = useState('open_alerts')
  const items = useApi(`/review-queues/${queue}`, { limit: 50 })

  return (
    <>
      <Load q={summary}>{(s) => (
        <div className="flex flex-wrap gap-2">
          {s.queues.map((q: any) => (
            <Button key={q.queue} aria-pressed={queue === q.queue} className={queue === q.queue ? '!bg-selected' : ''} onClick={() => setQueue(q.queue)}>
              {words(q.queue)} · {q.status === 'ok' ? q.count : 'unavailable'}
            </Button>
          ))}
        </div>
      )}</Load>
      <Card title={words(queue)}>
        <Load q={items}>{(p) => <>
          <p className="mt-0 text-dim">{p.definition}</p>
          <Table head={['Item', 'Raised', 'Details', 'State', '']} empty="This queue is empty."
            rows={p.items.map((x: any) => {
              const href = queue === 'open_alerts' ? `/alerts/${x.id}` : queue === 'disagreements' ? `/review/disagreements/${x.id}` : queue.startsWith('actions') ? `/alerts/${x.alert_id}` : `/review/decisions/${x.id}`
              return [<span className="font-mono">{short(x.id)}</span>, day(x.created_at), words(x.outcome ?? x.alert_source ?? x.template_id ?? x.reason), <Pill>{words(x.state ?? x.status)}</Pill>, <Link className="text-accent" to={href}>Open</Link>]
            })} />
        </>}</Load>
      </Card>
    </>
  )
}

export function ReviewDecision() {
  const { id } = useParams()
  const me = useMe()
  const q = useApi(`/decisions/${id}`)
  const [verdict, setVerdict] = useState<'confirm' | 'reject' | 'disagree'>('confirm')
  const [reason, setReason] = useState('evidence_supports_decision')
  const [alternative, setAlternative] = useState(emptyPosition)
  const [rationale, setRationale] = useState('')
  const review = useWrite(() => api(`/decisions/${id}/reviews`, {
    method: 'POST',
    headers: { 'If-Match': q.data.etag },
    body: verdict === 'disagree'
      ? { verdict, rationale: rationale.trim(), reason_code: alternative.reason, alternative_outcome: alternative.outcome, alternative_target: alternative.target }
      : { verdict, rationale: rationale.trim(), reason_code: reason },
  }))
  const reasons = verdict === 'confirm' ? ['evidence_supports_decision', 'other'] : ['evidence_insufficient', 'rationale_incomplete', 'procedural_issue', 'other']

  return (
    <Load q={q}>{(d) => <>
      <Card title={`Decision ${short(d.id)}: ${words(d.outcome)}`} action={<Pill tone={d.state === 'pending_confirmation' ? 'warn' : 'plain'}>{words(d.state)}</Pill>}>
        <Facts data={{ target_status: d.target_status, reason: d.reason_code, proposed_by_role: d.proposer_role, submitted: day(d.created_at), rationale: d.rationale }} />
        <p><Link className="text-accent" to={`/alerts/${d.alert_id}`}>Open the alert and its evidence</Link></p>
        {!!d.reviews?.length && <Table head={['Verdict', 'Reason', 'Rationale']} rows={d.reviews.map((r: any) => [words(r.verdict), words(r.reason_code), r.rationale])} />}
      </Card>
      {d.state === 'pending_confirmation' && (
        d.proposed_by === me.user_id ? <Note>You cannot confirm your own decision.</Note>
          : me.permissions.includes('confirm_decisions') && (
            <Card title="Independent review" className="max-w-2xl">
              <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); review.mutate(undefined) }}>
                <label className="flex flex-col gap-1 text-xs text-dim">Verdict
                  <select value={verdict} onChange={(e) => { const v = e.target.value as typeof verdict; setVerdict(v); setReason(v === 'confirm' ? 'evidence_supports_decision' : 'evidence_insufficient') }}>
                    <option value="confirm">Confirm</option><option value="reject">Reject</option><option value="disagree">Disagree</option>
                  </select>
                </label>
                {verdict === 'disagree'
                  ? <PositionFields value={alternative} onChange={setAlternative} />
                  : <label className="flex flex-col gap-1 text-xs text-dim">Reason<select value={reason} onChange={(e) => setReason(e.target.value)}>{reasons.map((r) => <option key={r} value={r}>{words(r)}</option>)}</select></label>}
                <Rationale value={rationale} onChange={setRationale} />
                {review.isError && <ErrorBox error={review.error} />}
                <Button primary type="submit" disabled={review.isPending || rationale.trim().length < 20}>Submit review</Button>
              </form>
            </Card>
          )
      )}
    </>}</Load>
  )
}

export function ReviewDisagreement() {
  const { id } = useParams()
  const me = useMe()
  const q = useApi(`/disagreements/${id}`)
  const [position, setPosition] = useState(emptyPosition)
  const [rationale, setRationale] = useState('')
  const resolve = useWrite(() => api(`/disagreements/${id}/resolution`, { method: 'POST', body: { final_outcome: position.outcome, final_target: position.target, reason_code: position.reason, rationale: rationale.trim() } }))

  return (
    <Load q={q}>{(d) => {
      const independent = d.proposer_id !== me.user_id && d.reviewer_id !== me.user_id
      return <>
        <div className="grid gap-4 md:grid-cols-2">
          <Card title="Proposer's position"><Facts data={{ outcome: d.proposed_outcome, status: d.proposed_target }} /></Card>
          <Card title="Reviewer's position"><Facts data={{ outcome: d.reviewer_outcome, status: d.reviewer_target, reason: d.reviewer_reason, explanation: d.reason }} /></Card>
        </div>
        <Link className="text-accent" to={`/alerts/${d.alert_id}`}>Open the alert and its evidence</Link>
        {d.status === 'open' && me.permissions.includes('resolve_disagreements') && (independent
          ? <Card title="Resolution" className="max-w-2xl">
              <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); resolve.mutate(undefined) }}>
                <PositionFields value={position} onChange={setPosition} />
                <Rationale value={rationale} onChange={setRationale} />
                {resolve.isError && <ErrorBox error={resolve.error} />}
                <Button primary type="submit" disabled={resolve.isPending || rationale.trim().length < 20}>Resolve</Button>
              </form>
            </Card>
          : <Note>A third reviewer, independent of both, must resolve this.</Note>)}
      </>
    }}</Load>
  )
}
