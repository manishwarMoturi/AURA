import { Link } from 'react-router'
import { Bubbles } from '../components/Bubbles'
import { AgentTrendCharts } from '../components/Charts'
import { AlertTable, useEmployeeCodes } from '../components/AlertTable'
import { useMe } from '../components/Shell'
import { BANDS, Card, DOMAINS, Load, Note, Table, day, words, type Domain } from '../components/ui'
import { useApi } from '../lib/api'

function Kpi({ to, label, value, color }: { to: string; label: string; value: number; color?: string }) {
  return (
    <Link to={to} className="rounded-lg border border-line bg-card px-5 py-3.5 no-underline hover:bg-hover">
      <div className="text-xs text-dim">{label}</div>
      <div className="text-3xl font-bold tabular-nums" style={{ color }}>{value}</div>
    </Link>
  )
}

export function Dashboard() {
  const me = useMe()
  const summary = useApi('/dashboard/summary')
  const findings = useApi('/dashboard/agent-findings', { limit: 200 })
  const trends = useApi('/dashboard/agent-trends', { bucket: 'week' })
  const alerts = useApi('/alerts', { limit: 6 })
  const queues = useApi('/review-queues/summary')
  const investigations = useApi('/investigations', { limit: 4 })
  const frameworks = useApi('/dashboard/framework-summary')
  const codes = useEmployeeCodes()

  return (
    <>
      <Load q={summary}>
        {(s) => (
          <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-5">
            <Kpi to="/employees" label="Total employees" value={s.employees} />
            <Kpi to="/risk" label="Employee-days with activity" value={s.employee_days_with_features} />
            <Kpi to="/risk" label="Risk assessments" value={s.assessed_employee_days} />
            <Kpi to="/alerts" label="Open alerts" value={s.alerts_by_status.open} color="#facc15" />
            <Kpi to="/risk" label="High and critical" value={s.risk_bands.high + s.risk_bands.critical} color="#f87171" />
          </div>
        )}
      </Load>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="Behavioral risk intelligence" className="xl:col-span-2">
          <Load q={findings}>{(f) => <Bubbles items={f.items} total={f.matching_findings} />}</Load>
        </Card>
        <Card title="Risk assessment overview">
          <Load q={summary}>
            {(s) => {
              const total = Math.max(1, Object.values<number>(s.risk_bands).reduce((a, b) => a + b, 0))
              return (
                <div className="flex flex-col gap-4">
                  {Object.entries(BANDS).map(([k, b]) => (
                    <div key={k} className="flex items-center gap-3">
                      <span className="w-24 text-[13px] text-dim">{b.label}</span>
                      <div className="h-2 flex-1 rounded bg-raised"><div className="h-2 rounded" style={{ width: `${(100 * s.risk_bands[k]) / total}%`, background: b.color }} /></div>
                      <span className="w-10 text-right tabular-nums">{s.risk_bands[k]}</span>
                    </div>
                  ))}
                  <Note>"Not assessed" is never counted as low risk. Scores prioritise review; they are not probabilities of intent.</Note>
                </div>
              )
            }}
          </Load>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="Behavioral activity trends" className="xl:col-span-2">
          <Load q={trends}>{(t) => <AgentTrendCharts points={t.points} gaps={t.periods_without_data} />}</Load>
        </Card>
        <Card title="Multi-agent intelligence">
          <Load q={findings}>
            {(f) => (
              <Table head={['Agent', 'Findings', 'Nothing notable', 'Unavailable']}
                rows={(Object.keys(DOMAINS) as Domain[]).map((d) => {
                  const t = f.scope_totals[d] ?? {}
                  return [<span style={{ color: DOMAINS[d].color }}>● <span className="text-fg">{DOMAINS[d].label}</span></span>, t.finding, t.no_finding, (t.insufficient_history ?? 0) + (t.not_available ?? 0) + (t.failed ?? 0)]
                })} />
            )}
          </Load>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="Recent alerts" className="xl:col-span-2" action={<Link to="/alerts" className="text-xs text-accent">All alerts</Link>}>
          <Load q={alerts}>{(a) => <AlertTable alerts={a.items} codes={codes} />}</Load>
        </Card>
        <Card title="Human-centered security" action={me.permissions.includes('review_alerts') && <Link to="/review" className="text-xs text-accent">Queues</Link>}>
          <Load q={queues}>
            {(q) => <Table head={['Queue', 'Count']} rows={q.queues.map((x: any) => [words(x.queue), x.status === 'ok' ? x.count : <span className="text-dim">Unavailable</span>])} />}
          </Load>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Recent investigations">
          <Load q={investigations}>
            {(p) => <Table head={['Employee', 'Date', 'View']} empty="No stored investigations."
              rows={p.items.map((i: any) => [<Link to={`/investigations/${i.id}`} className="font-mono text-accent">{i.employee_code}</Link>, day(i.activity_date), words(i.mode)])} />}
          </Load>
        </Card>
        <Card title="ATT&CK candidate mappings">
          <Load q={frameworks}>
            {(f) => <>
              <Table head={['Technique', 'At detection', 'Retrospective']} empty="No candidate mappings."
                rows={(f.attack.techniques ?? []).map((t: any) => [<span className="font-mono">{t.technique_id}</span>, t.detection_time_candidate_units, t.retrospective_only_candidate_units])} />
              <Note>A candidate is not a confirmed attack.</Note>
            </>}
          </Load>
        </Card>
        <Card title="NIST advisory recommendations">
          <Load q={frameworks}>
            {(f) => <>
              <Table head={['Control', 'Framework', 'Employee-days']} empty="No stored recommendations."
                rows={(f.nist.top_controls ?? []).slice(0, 5).map((c: any) => [<span className="font-mono">{c.control_id}</span>, c.framework, c.employee_day_units])} />
              <Note>Advisory only. AURA executes nothing.</Note>
            </>}
          </Load>
        </Card>
      </div>
    </>
  )
}
