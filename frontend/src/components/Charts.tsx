import { Bar, BarChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { BANDS, DOMAINS, Empty, day, type Domain } from './ui'

const axis = { stroke: '#94a3b8', fontSize: 11 }
const tip = { contentStyle: { background: '#172842', border: '1px solid #26354d', borderRadius: 6 } }

export interface TrendPoint { period_start: string; assessed_employee_days: number; findings: Record<string, number> }

/** Two aligned charts (different scales), never one chart with two y-axes. */
export function AgentTrendCharts({ points, gaps }: { points: TrendPoint[]; gaps: string[] }) {
  if (!points.length) return <Empty>No stored assessments in this range.</Empty>
  // periods without data become empty rows so they appear as gaps, not zeros
  const data = [
    ...points.map((p) => ({ week: day(p.period_start), assessed: p.assessed_employee_days, ...p.findings })),
    ...gaps.map((g) => ({ week: day(g) })),
  ].sort((a, b) => a.week.localeCompare(b.week))
  return (
    <>
      <div className="text-xs text-dim">Assessed employee-days per week</div>
      <ResponsiveContainer width="100%" height={90}>
        <LineChart data={data} syncId="trend"><XAxis dataKey="week" hide /><YAxis width={32} {...axis} /><Tooltip {...tip} />
          <Line dataKey="assessed" name="Assessed" stroke="#38bdf8" strokeWidth={2} dot={false} isAnimationActive={false} /></LineChart>
      </ResponsiveContainer>
      <div className="mt-2 text-xs text-dim">Agent findings per week</div>
      <ResponsiveContainer width="100%" height={170}>
        <BarChart data={data} syncId="trend"><XAxis dataKey="week" {...axis} /><YAxis width={32} allowDecimals={false} {...axis} /><Tooltip {...tip} cursor={{ fill: '#1a2b44' }} /><Legend wrapperStyle={{ fontSize: 12 }} />
          {(['behavior', 'device', 'file_access', 'communication'] as Domain[]).map((d) => <Bar key={d} dataKey={d} name={DOMAINS[d].label} stackId="f" fill={DOMAINS[d].color} isAnimationActive={false} />)}
        </BarChart>
      </ResponsiveContainer>
    </>
  )
}

export function BandTrendChart({ points }: { points: Record<string, any>[] }) {
  if (!points.length) return <Empty>No stored assessments in this range.</Empty>
  return (
    <ResponsiveContainer width="100%" height={300}>
      <BarChart data={points}><CartesianGrid stroke="#26354d" vertical={false} /><XAxis dataKey="activity_date" {...axis} /><YAxis width={32} allowDecimals={false} {...axis} /><Tooltip {...tip} cursor={{ fill: '#1a2b44' }} /><Legend wrapperStyle={{ fontSize: 12 }} />
        {Object.entries(BANDS).map(([k, b]) => <Bar key={k} dataKey={k} name={b.label} stackId="b" fill={b.color} isAnimationActive={false} />)}
      </BarChart>
    </ResponsiveContainer>
  )
}

export function ScoreChart({ points }: { points: { activity_date: string; daily_score: number | null; accumulated_score: number | null }[] }) {
  if (!points.length) return <Empty>No stored assessments.</Empty>
  return (
    <ResponsiveContainer width="100%" height={240}>
      <LineChart data={points}><CartesianGrid stroke="#26354d" vertical={false} /><XAxis dataKey="activity_date" {...axis} /><YAxis width={32} domain={[0, 100]} {...axis} /><Tooltip {...tip} /><Legend wrapperStyle={{ fontSize: 12 }} />
        <Line dataKey="daily_score" name="Daily" stroke="#38bdf8" strokeWidth={2} connectNulls={false} isAnimationActive={false} />
        <Line dataKey="accumulated_score" name="Accumulated" stroke="#f97316" strokeWidth={2} connectNulls={false} isAnimationActive={false} />
      </LineChart>
    </ResponsiveContainer>
  )
}
