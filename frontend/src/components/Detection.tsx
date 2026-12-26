import { Facts, Note, Pill, Table, num, words } from './ui'

const value = (v: number | null | undefined) => (v == null ? '—' : +Number(v).toFixed(2))

export function Shap({ data }: { data: any }) {
  const list: any[] | undefined = data?.top_contributing_features
  if (!list) return <Facts data={data} />
  const max = Math.max(...list.map((f) => Math.abs(f.shap_value)), 1e-9)
  return (
    <>
      <Table head={['Feature', 'Value that day', 'SHAP', 'Effect on model score']} rows={list.map((f) => [
        words(f.feature), value(f.value), num(f.shap_value, 2),
        <div className="flex items-center gap-2">
          <div className="h-2 w-32 rounded bg-raised"><div className={`h-2 rounded ${f.shap_value >= 0 ? 'bg-orange-500' : 'bg-accent'}`} style={{ width: `${(100 * Math.abs(f.shap_value)) / max}%` }} /></div>
          <span className="text-xs text-dim">{f.shap_value >= 0 ? 'raises' : 'lowers'}</span>
        </div>,
      ])} />
      <Note>{data.method}. {data.disclaimer}</Note>
    </>
  )
}

export function Deviations({ data }: { data: any }) {
  const list: any[] | undefined = data?.metrics
  if (!list) return <Facts data={data} />
  const rows = [...list].sort((a, b) => Math.abs(b.z_score ?? 0) - Math.abs(a.z_score ?? 0))
  return (
    <Table head={['Metric', 'Value that day', 'z-score', 'Status', 'Notable']} rows={rows.map((m) => [
      words(m.metric), value(m.current_value), num(m.z_score, 2), words(m.status),
      m.notable ? <Pill tone="warn">Notable</Pill> : <span className="text-dim">No</span>,
    ])} />
  )
}

export function Contributions({ data }: { data: any }) {
  if (!Array.isArray(data)) return <Facts data={data} />
  return (
    <Table head={['Source', 'Status', 'Finding', 'Contribution']} rows={data.map((c) => [
      <span className="whitespace-nowrap">{words(c.source)}</span>, words(c.status), c.finding,
      num(c.contribution, 3),
    ])} />
  )
}
