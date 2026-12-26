import { useState, type FormEvent } from 'react'
import { Link, useParams } from 'react-router'
import { Bubbles } from '../components/Bubbles'
import { AgentTrendCharts, BandTrendChart } from '../components/Charts'
import { AgentCards } from '../components/Evidence'
import { useMe } from '../components/Shell'
import { Button, Card, Empty, ErrorBox, Facts, Load, Note, Table, day, num, short, words } from '../components/ui'
import { api, useApi, useWrite } from '../lib/api'

export function Risk() {
  // the stored data set is historical, so the range is chosen by the analyst rather than relative to today
  const [from, setFrom] = useState('2010-10-01')
  const [to, setTo] = useState('2010-12-31')
  const trends = useApi('/dashboard/trends', { date_from: from, date_to: to })
  return (
    <Card title="Risk bands per day (up to 92 days)" action={<div className="flex gap-2"><input aria-label="From" type="date" value={from} onChange={(e) => setFrom(e.target.value)} /><input aria-label="To" type="date" value={to} onChange={(e) => setTo(e.target.value)} /></div>}>
      <Load q={trends}>{(t) => <BandTrendChart points={t.points} />}</Load>
    </Card>
  )
}

export function Behavioral() {
  const findings = useApi('/dashboard/agent-findings', { limit: 200 })
  const trends = useApi('/dashboard/agent-trends', { bucket: 'week' })
  return (
    <>
      <Card title="Agent findings"><Load q={findings}>{(f) => <><Bubbles items={f.items} total={f.matching_findings} /><Note>One bubble per stored finding. Size is signal strength; colour is the agent domain, not severity.</Note></>}</Load></Card>
      <Card title="Activity trends"><Load q={trends}>{(t) => <AgentTrendCharts points={t.points} gaps={t.periods_without_data} />}</Load></Card>
    </>
  )
}

export function Agents() {
  const { assessmentId } = useParams()
  const bundle = useApi(assessmentId ? `/risk-assessments/${assessmentId}/agents` : null)
  const findings = useApi(assessmentId ? null : '/dashboard/agent-findings', { limit: 50 })
  if (assessmentId) return <Card title="Agent assessment and consensus"><Load q={bundle}>{(b) => <><AgentCards bundle={b} />{(b as any).note && <Note>{(b as any).note}</Note>}</>}</Load></Card>
  return (
    <Card title="Strongest findings">
      <Load q={findings}>{(f) => <Table head={['Employee', 'Day', 'Agent', 'Strength', '']} empty="No findings."
        rows={f.items.map((x: any) => [<span className="font-mono">{x.employee_code}</span>, day(x.activity_date), words(x.domain), num(x.signal_strength, 2), <Link className="text-accent" to={`/agents/${x.risk_assessment_id}`}>All agents</Link>])} />}</Load>
    </Card>
  )
}

export function Learning() {
  const me = useMe()
  const analytics = useApi(me.permissions.includes('read_data') ? '/feedback/analytics' : null)
  const candidates = useApi('/candidates')
  return (
    <>
      {me.permissions.includes('read_data') && (
        <Card title="Operational review analytics">
          <Load q={analytics}>{(a: any) => <><Facts data={Object.fromEntries(Object.entries(a).filter(([k]) => k !== 'caveats'))} />{a.caveats.map((c: string) => <Note key={c}>{c}</Note>)}</>}</Load>
        </Card>
      )}
      <Card title="Candidate configurations">
        <Load q={candidates}>{(c) => <Table head={['Version', 'Source', 'Recommendation', 'Passed', 'Details']} empty="No candidates stored."
          rows={c.items.map((x: any) => [<span className="font-mono">{x.candidate_version}</span>, words(x.feedback_source), words(x.recommendation), x.evaluation_passed ? 'Yes' : 'No', <details><summary>Show</summary><Facts data={{ changes: x.changes, justification: x.justification, limitations: x.limitations }} /></details>])} />}</Load>
        <Note>Candidates cannot be activated from this console.</Note>
      </Card>
    </>
  )
}

export function Frameworks() {
  const [path, setPath] = useState<string | null>(null)
  const entry = useApi(path)
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const f = new FormData(e.currentTarget)
    setPath(`/frameworks/${f.get('kind')}/${encodeURIComponent(String(f.get('id')).trim())}`)
  }
  return (
    <Card title="Look up a technique or control">
      <form onSubmit={submit} className="mb-3 flex flex-wrap gap-2">
        <select name="kind" aria-label="Framework"><option value="attack">ATT&CK technique</option><option value="nist">NIST entry</option></select>
        <input name="id" aria-label="Identifier" required placeholder="T1052.001" />
        <Button primary type="submit">Look up</Button>
      </form>
      {path ? <Load q={entry}>{(x) => <Facts data={x} />}</Load> : <Empty>Enter an identifier.</Empty>}
    </Card>
  )
}

export function Audit() {
  const [cursor, setCursor] = useState<string | null>(null)
  const q = useApi('/audit-logs', { limit: 50, cursor })
  return (
    <Card title="Audit log">
      <Load q={q}>{(p) => <>
        <Table head={['When', 'Actor', 'Action', 'Resource']} empty="No entries."
          rows={p.items.map((a: any) => [String(a.created_at).replace('T', ' ').slice(0, 19), <span className="font-mono">{a.actor}</span>, words(a.action), `${a.resource_type} ${short(a.resource_id)}`])} />
        {p.next_cursor && <Button className="mt-3" onClick={() => setCursor(p.next_cursor)}>Older entries</Button>}
      </>}</Load>
    </Card>
  )
}

export function Admin() {
  const users = useApi('/admin/users')
  const me = useMe()
  const save = useWrite((v: { id: string; role: string; datasets: string[]; cross: boolean }) =>
    api(`/admin/users/${v.id}/access`, { method: 'PUT', body: { role: v.role, datasets: v.datasets, can_view_reviewed_incidents: v.cross } }))
  return (
    <Card title="User access">
      {save.isError && <ErrorBox error={save.error} />}
      <Load q={users}>{(list) => <Table head={['User', 'Role', 'Datasets', 'Reviewed incidents']}
        rows={(list as any[]).map((u) => [
          <span className="font-mono">{u.user_id}</span>,
          <select aria-label="Role" value={u.role} disabled={u.user_id === me.user_id || save.isPending}
            onChange={(e) => window.confirm(`Change this user's role to ${words(e.target.value)}?`) && save.mutate({ id: u.user_id, role: e.target.value, datasets: u.datasets, cross: u.can_view_reviewed_incidents })}>
            {['analyst', 'senior_analyst', 'auditor', 'admin'].map((r) => <option key={r} value={r}>{words(r)}</option>)}
          </select>,
          u.datasets.join(', ') || '—', u.can_view_reviewed_incidents ? 'Yes' : 'No',
        ])} />}</Load>
    </Card>
  )
}

export function SettingsPage() {
  const me = useMe()
  return <Card title="Your access"><Facts data={me} /><Note>Access is managed by an administrator.</Note></Card>
}
