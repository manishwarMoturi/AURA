import { useState, type FormEvent } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import { useMe } from '../components/Shell'
import { Button, Card, Empty, ErrorBox, Facts, Load, Note, Pill, Table, day, words } from '../components/ui'
import { api, useApi, useWrite } from '../lib/api'

const RELATIONS: Record<string, string> = { observed: 'Observed', paired_by_rule: 'Paired by rule', inferred_temporal_association: 'Inferred' }

// routine web and email rows outnumber everything else; a visit to a leak site is never treated as routine
const routine = (it: any) => it.kind === 'email' || (it.kind === 'web_block' && !it.summary?.leak_site_visits)

const summarise = (summary: any) =>
  Object.entries(summary ?? {})
    .filter(([, v]) => (typeof v === 'number' && v > 0) || v === true || (typeof v === 'string' && v))
    .map(([k, v]) => (v === true ? words(k) : `${words(k)}: ${v}`))
    .join(' · ')

/** Item fields vary by event source; the full stored record stays one click away. */
function Timeline({ items }: { items: any[] }) {
  const [all, setAll] = useState(false)
  if (!items.length) return <Empty>No events in this window.</Empty>
  const shown = all ? items : items.filter((it) => !routine(it))
  return (
    <>
      <label className="mb-2 flex items-center gap-2 text-xs text-dim">
        <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />
        Show routine web and email events ({shown.length} of {items.length} shown)
      </label>
      <ol className="m-0 flex max-h-[560px] list-none flex-col gap-1.5 overflow-auto p-0">
        {shown.map((it, i) => (
          <li key={it.item_id ?? i} className={`rounded-md bg-raised px-3 py-2 ${it.post_assessment_context ? 'border border-dashed border-amber-400/60' : ''}`}>
            <div className="flex flex-wrap items-center gap-2 text-[13px]">
              <span className="font-mono text-dim">{String(it.start ?? it.timestamp ?? '').replace('T', ' ').slice(0, 19)}</span>
              <strong>{words(it.kind ?? it.event_type ?? 'event')}</strong>
              {it.computer_id && <span className="font-mono text-xs text-dim">{it.computer_id}</span>}
              {it.after_hours && <Pill tone="warn">After hours</Pill>}
              {it.relation && <Pill>{RELATIONS[it.relation] ?? words(it.relation)}</Pill>}
              {it.post_assessment_context && <Pill tone="warn">After assessment</Pill>}
            </div>
            <div className="mt-0.5 text-xs">{summarise(it.summary)}</div>
            <details className="text-xs"><summary className="text-dim">Details</summary><Facts data={it} /></details>
          </li>
        ))}
      </ol>
    </>
  )
}

function Frameworks({ mappings, recommendations }: { mappings: any[]; recommendations: any[] }) {
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card title="ATT&CK mappings">
        <Table head={['Technique', 'Status', 'Limits']} empty="No mappings." rows={mappings.map((m) => [
          <a className="text-accent" href={m.reference_url} target="_blank" rel="noreferrer">{m.technique_id} {m.technique_name}</a>,
          <Pill>{words(m.status)}</Pill>, (m.limitations ?? []).join('; ')])} />
        <Note>A candidate mapping is behavioural context, not a finding that the technique was used.</Note>
      </Card>
      <Card title="NIST recommendations (advisory)">
        <Table head={['Control', 'Action']} empty="No recommendations." rows={recommendations.map((r) => [<span className="font-mono">{r.control_id}</span>, r.organizational_action])} />
      </Card>
    </div>
  )
}

export function Investigations() {
  const me = useMe()
  const [params] = useSearchParams()
  const list = useApi('/investigations', { limit: 25 })
  const [form, setForm] = useState<any>(null)
  const run = useWrite(async (body: object) => setForm({ body, result: await api('/investigations', { method: 'POST', body }) }))
  const save = useWrite(() => api('/investigations/persist', { method: 'POST', body: form.body }))

  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const f = Object.fromEntries(new FormData(e.currentTarget))
    save.reset()
    run.mutate({ employee_code: f.employee_code, activity_date: f.activity_date, mode: f.mode, days_before: Number(f.window), days_after: Number(f.window) })
  }
  const r = form?.result

  return (
    <>
      {me.permissions.includes('run_investigations') && (
        <Card title="Run an investigation">
          <form onSubmit={submit} className="flex flex-wrap items-end gap-3 text-xs text-dim">
            <label className="flex flex-col gap-1">Employee code<input name="employee_code" required defaultValue={params.get('employee') ?? ''} /></label>
            <label className="flex flex-col gap-1">Day<input name="activity_date" type="date" required defaultValue={(params.get('date') ?? '').replace('—', '')} /></label>
            <label className="flex flex-col gap-1">View<select name="mode"><option value="detection_time">Detection time</option><option value="retrospective">Retrospective</option></select></label>
            <label className="flex flex-col gap-1">Days either side<input name="window" type="number" min={0} max={14} defaultValue={3} className="w-24" /></label>
            <Button primary type="submit" disabled={run.isPending}>{run.isPending ? 'Running…' : 'Run'}</Button>
            {r && me.permissions.includes('persist_investigations') && <Button onClick={() => save.mutate(undefined)} disabled={save.isPending || save.isSuccess}>{save.isSuccess ? 'Saved' : 'Save'}</Button>}
          </form>
          {(run.isError || save.isError) && <div className="mt-3"><ErrorBox error={run.error ?? save.error} /></div>}
        </Card>
      )}
      {r && <>
        <Card title={<>Timeline: <span className="font-mono">{r.employee_code}</span> · {day(r.activity_date)}</>} action={<Pill>{r.n_items} events{r.items_truncated ? ' (truncated)' : ''}</Pill>}>
          <Timeline items={r.items} />
          <Note>{r.disclaimer}</Note>
        </Card>
        <Frameworks mappings={r.attack_mappings} recommendations={r.recommendations} />
      </>}
      <Card title="Saved investigations">
        <Load q={list}>{(p) => <Table head={['Employee', 'Day', 'View', 'Events', 'Patterns', '']} empty="None saved yet."
          rows={p.items.map((i: any) => [<span className="font-mono">{i.employee_code}</span>, day(i.activity_date), words(i.mode), i.n_items, i.pattern_count, <Link className="text-accent" to={`/investigations/${i.id}`}>Open</Link>])} />}</Load>
      </Card>
    </>
  )
}

export function StoredInvestigation() {
  const { id } = useParams()
  const timeline = useApi(`/investigations/${id}`)
  const mappings = useApi(`/investigations/${id}/attack-mappings`)
  const recs = useApi(`/investigations/${id}/recommendations`)
  return (
    <Load q={timeline}>{(t) => <>
      <Card title={`${day(t.activity_date)} · ${words(t.mode)}`}><Timeline items={t.items} /><Note>{t.disclaimer}</Note></Card>
      <Load q={mappings}>{(m) => <Load q={recs}>{(r) => <Frameworks mappings={m as any[]} recommendations={r as any[]} />}</Load>}</Load>
    </>}</Load>
  )
}
