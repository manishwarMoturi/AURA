import { useState } from 'react'
import { Link } from 'react-router'
import { DOMAINS, Pill, Table, day, num, words, type Domain } from './ui'

export interface Finding {
  id: string; risk_assessment_id: string; employee_id: string; employee_code: string | null; activity_date: string
  domain: Domain; signal_strength: number; risk_band: string | null
}

/** One circle per stored finding, grouped by agent domain. Area follows signal strength; colour is domain, never severity. */
export function Bubbles({ items, total }: { items: Finding[]; total: number }) {
  const [picked, setPicked] = useState<Finding | null>(null)
  const [table, setTable] = useState(false)

  return (
    <div>
      <div className="mb-2 flex items-center justify-between text-xs text-dim">
        <span>Showing {items.length} of {total} findings</span>
        <button type="button" onClick={() => setTable(!table)} className="rounded border border-line-strong bg-transparent px-2 py-1 text-fg">{table ? 'Cluster view' : 'Table view'}</button>
      </div>
      {table ? (
        <div className="max-h-72 overflow-auto">
          <Table head={['Employee', 'Date', 'Domain', 'Strength']}
            rows={items.map((f) => [<Link to={`/agents/${f.risk_assessment_id}`} className="font-mono">{f.employee_code ?? 'unknown'}</Link>, day(f.activity_date), DOMAINS[f.domain].label, num(f.signal_strength, 2)])} />
        </div>
      ) : (
        <div className="grid grid-cols-2 gap-2.5 xl:grid-cols-4">
          {(Object.keys(DOMAINS) as Domain[]).map((d) => {
            const list = items.filter((f) => f.domain === d)
            // sunflower packing: deterministic, no animated simulation
            const step = Math.min(14, 66 / Math.sqrt(list.length || 1))
            return (
              <div key={d} className="min-w-0 text-center">
                <div className="rounded-md border-t-[3px] bg-raised p-2" style={{ borderColor: DOMAINS[d].color }}>
                  <div className="text-xs text-dim">{DOMAINS[d].label}</div>
                  <div className="text-xl font-bold">{list.length}</div>
                </div>
                <svg viewBox="-80 -80 160 160" className="h-40 w-full" role="group" aria-label={`${DOMAINS[d].label} findings`}>
                  {list.map((f, i) => {
                    const r = step * Math.sqrt(i + 0.3)
                    const select = () => setPicked(f)
                    return (
                      <circle key={f.id} cx={r * Math.cos(i * 2.39996)} cy={r * Math.sin(i * 2.39996)} r={Math.max(2.5, step * 0.68 * Math.sqrt(f.signal_strength))}
                        fill={DOMAINS[d].color} stroke={picked?.id === f.id ? '#fff' : 'none'} strokeWidth="2" className="cursor-pointer" tabIndex={0} role="button"
                        aria-label={`${f.employee_code} ${day(f.activity_date)} strength ${num(f.signal_strength, 2)}`}
                        onClick={select} onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), select())}>
                        <title>{`${f.employee_code} · ${day(f.activity_date)} · strength ${num(f.signal_strength, 2)}`}</title>
                      </circle>
                    )
                  })}
                </svg>
              </div>
            )
          })}
        </div>
      )}
      {picked && (
        <div className="mt-2 flex flex-wrap items-center gap-3 rounded-md bg-raised px-3 py-2 text-[13px]">
          <span className="font-mono">{picked.employee_code}</span>
          <span>{day(picked.activity_date)}</span>
          <Pill>{DOMAINS[picked.domain].label}</Pill>
          <span>strength {num(picked.signal_strength, 2)}</span>
          <span className="text-dim">band: {words(picked.risk_band ?? 'not assessed')}</span>
          <Link to={`/agents/${picked.risk_assessment_id}`} className="ml-auto text-accent">Open assessment</Link>
        </div>
      )}
    </div>
  )
}
