import { useState } from 'react'
import { Link, useParams } from 'react-router'
import { AlertTable } from '../components/AlertTable'
import { ScoreChart } from '../components/Charts'
import { Band, Button, Card, Facts, Load, Note, Pill, Table, day, num, words } from '../components/ui'
import { useApi } from '../lib/api'

export function Employees() {
  const [cursor, setCursor] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const q = useApi('/employees', { limit: 50, cursor })
  return (
    <Card title="Employees" action={<input aria-label="Filter this page" placeholder="Filter this page…" value={search} onChange={(e) => setSearch(e.target.value)} />}>
      <Load q={q}>
        {(p) => <>
          <Table head={['Employee', 'Dataset', 'Department', 'Role', 'Latest day', 'Daily', 'Accumulated', 'Band']} empty="No employees match."
            rows={p.items.filter((e: any) => `${e.source_user_id} ${e.department ?? ''} ${e.role ?? ''}`.toLowerCase().includes(search.toLowerCase())).map((e: any) => [
              <Link to={`/employees/${e.id}`} className="font-mono text-accent">{e.source_user_id}</Link>,
              e.source_dataset === 'aura_live_demo' ? <Pill tone="ok">Live demo</Pill> : <span className="font-mono text-dim">{e.source_dataset}</span>, e.department ?? '—', e.role ?? '—',
              day(e.latest_risk?.activity_date), num(e.latest_risk?.daily_score), num(e.latest_risk?.accumulated_score), <Band band={e.latest_risk?.risk_band} />,
            ])} />
          <div className="mt-3 flex gap-2">
            {cursor && <Button onClick={() => setCursor(null)}>First page</Button>}
            {p.next_cursor && <Button onClick={() => setCursor(p.next_cursor)}>Next page</Button>}
          </div>
        </>}
      </Load>
    </Card>
  )
}

export function EmployeeProfile() {
  const { id } = useParams()
  const employee = useApi(`/employees/${id}`)
  const history = useApi(`/employees/${id}/risk-history`, { limit: 100 })
  const alerts = useApi('/alerts', { employee_id: id, limit: 20 })
  const latest = employee.data?.latest_risk
  const baselines = useApi(latest ? `/employees/${id}/baselines` : null, { baseline_date: day(latest?.activity_date) })

  return (
    <Load q={employee}>
      {(e) => <>
        <Card title={<span className="font-mono">{e.source_user_id}</span>} action={<Link to={`/investigations?employee=${e.source_user_id}&date=${day(latest?.activity_date)}`} className="text-accent">Investigate</Link>}>
          <p className="m-0 text-dim">{[e.role, e.department, e.team].filter(Boolean).join(' · ') || 'No directory details'}</p>
          {latest ? <p className="mb-0">Latest {day(latest.activity_date)} · daily {num(latest.daily_score)} · accumulated {num(latest.accumulated_score)} · <Band band={latest.risk_band} /> · <Link className="text-accent" to={`/agents/${latest.risk_assessment_id}`}>Agent findings</Link></p> : <p className="mb-0">Not assessed</p>}
        </Card>
        <Card title="Risk history">
          <Load q={history}>
            {(h) => <>
              <ScoreChart points={[...h.items].reverse()} />
              <div className="max-h-72 overflow-auto">
                <Table head={['Day', 'Daily', 'Accumulated', 'Band', 'Status', '']} rows={h.items.map((r: any) => [day(r.activity_date), num(r.daily_score), num(r.accumulated_score), <Band band={r.risk_band} />, words(r.assessment_status), <Link className="text-accent" to={`/agents/${r.id}`}>Open</Link>])} />
              </div>
              <Note>Scores prioritise human review. They are not probabilities of malicious intent.</Note>
            </>}
          </Load>
        </Card>
        <Card title="Baselines (compared with this person's own history)">
          {latest ? <Load q={baselines}>{(b) => <Table head={['Window', 'Days observed', 'Status', 'Medians']} empty="No stored baseline for this day." rows={(b as any[]).map((x) => [`${x.window_days} days`, x.n_observations, words(x.status), <details><summary>Show</summary><Facts data={x.feature_medians ?? x.feature_means} /></details>])} />}</Load> : <span className="text-dim">Not assessed</span>}
        </Card>
        <Card title="Alerts"><Load q={alerts}>{(a) => <AlertTable alerts={a.items} codes={{ [e.id]: e.source_user_id }} />}</Load></Card>
      </>}
    </Load>
  )
}
