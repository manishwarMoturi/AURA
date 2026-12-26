import { DOMAINS, Facts, Pill, Table, words, type Domain } from './ui'

/** The measures an agent looked at, in three columns that fit a card. */
function Measures({ list }: { list?: any[] }) {
  if (!list?.length) return null
  return (
    <div className="my-2 max-h-64 overflow-auto">
      <Table head={['Measure', 'Value', 'Type']} rows={list.map((f) => [
        <span className="break-words">{words(f.metric ?? String(f.key).split('.').pop())}</span>,
        <>{typeof f.value === 'number' ? +f.value.toFixed(3) : String(f.value ?? '—')}{f.notable && <> <Pill tone="warn">Notable</Pill></>}</>,
        words(f.kind),
      ])} />
    </div>
  )
}

export function AgentCards({ bundle }: { bundle: any }) {
  return (
    <div className="grid items-start gap-3 md:grid-cols-2">
      {[...bundle.agents, ...(bundle.consensus ? [bundle.consensus] : [])].map((a: any) => {
        const d = DOMAINS[a.agent_name as Domain]
        const unavailable = a.status !== 'ok'
        return (
          <article key={a.id} className={`min-w-0 rounded-md border-t-[3px] bg-raised p-3 ${unavailable ? 'border-dashed' : ''}`} style={{ borderColor: d?.color ?? '#2dd4bf' }}>
            <div className="flex items-center justify-between gap-2">
              <strong>{d?.label ?? words(a.agent_name)}</strong>
              <Pill tone={unavailable ? 'warn' : 'plain'}>{unavailable ? words(a.status) : a.signal_strength == null ? 'Assessed' : `strength ${a.signal_strength.toFixed(2)}`}</Pill>
            </div>
            <p className="my-2 text-[13px]">{a.finding}</p>
            <details className="text-xs"><summary className="text-dim">Evidence and limits</summary>
              <Measures list={a.evidence?.facts} />
              <Facts data={{ notable_metrics: a.evidence?.notable_metrics, missing: a.missing_information, warnings: a.data_quality_warnings }} />
              {a.evidence && <details className="mt-2"><summary className="text-dim">Source event references</summary><Facts data={a.evidence.event_refs} /></details>}
              <p className="text-dim">{a.disclaimer}</p>
            </details>
          </article>
        )
      })}
    </div>
  )
}
