import { Link } from 'react-router'
import { useApi } from '../lib/api'
import { Pill, Table, day, num, short, words } from './ui'

export interface Alert { id: string; employee_id: string; status: string; alert_source: string; risk_score?: number | null; created_at: string }

export const SOURCES: Record<string, string> = { xgboost_threshold: 'XGBoost flag', risk_engine: 'Risk engine' }

export function useEmployeeCodes(): Record<string, string> {
  const q = useApi('/employees', { limit: 100 })
  return Object.fromEntries((q.data?.items ?? []).map((e: any) => [e.id, e.source_user_id]))
}

export function AlertTable({ alerts, codes }: { alerts: Alert[]; codes: Record<string, string> }) {
  return (
    <Table head={['Employee', 'Raised', 'Source', 'Score', 'Status', '']} empty="No alerts."
      rows={alerts.map((a) => [
        <Link to={`/employees/${a.employee_id}`} className="font-mono">{codes[a.employee_id] ?? short(a.employee_id)}</Link>,
        day(a.created_at), SOURCES[a.alert_source] ?? words(a.alert_source), num(a.risk_score),
        <Pill tone={a.status === 'open' ? 'warn' : 'plain'}>{words(a.status)}</Pill>,
        <Link to={`/alerts/${a.id}`} className="text-accent">Open</Link>,
      ])} />
  )
}
