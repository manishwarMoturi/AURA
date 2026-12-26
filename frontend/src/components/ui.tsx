import type { UseQueryResult } from '@tanstack/react-query'
import type { ButtonHTMLAttributes, ReactNode } from 'react'

export const DOMAINS = {
  behavior: { label: 'Behavior', color: '#22d3ee' },
  device: { label: 'Device', color: '#ec4899' },
  communication: { label: 'Communication', color: '#3b82f6' },
  file_access: { label: 'File access', color: '#f97316' },
} as const
export type Domain = keyof typeof DOMAINS

export const BANDS: Record<string, { label: string; color: string; text: string }> = {
  low: { label: 'Low', color: '#22c55e', text: '#4ade80' },
  medium: { label: 'Medium', color: '#eab308', text: '#facc15' },
  high: { label: 'High', color: '#f97316', text: '#fb923c' },
  critical: { label: 'Critical', color: '#ef4444', text: '#f87171' },
  no_band: { label: 'Not assessed', color: '#64748b', text: '#a3afc2' },
}

export const words = (s: unknown) => (s == null || s === '' ? '—' : String(s).replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase()))
export const num = (v: number | null | undefined, digits = 1) => (v == null ? '—' : Number(v).toFixed(digits))
export const day = (v: string | null | undefined) => (v ? v.slice(0, 10) : '—')
export const short = (id: string | null | undefined) => (id ? id.slice(0, 8) : '—')

export function Band({ band }: { band?: string | null }) {
  const b = BANDS[band ?? 'no_band'] ?? BANDS.no_band
  return <span className="font-semibold whitespace-nowrap" style={{ color: b.text }}>● {b.label}</span>
}

export function Pill({ children, tone = 'plain' }: { children: ReactNode; tone?: 'plain' | 'ok' | 'warn' }) {
  const c = { plain: 'bg-raised text-fg', ok: 'bg-green-500/15 text-green-300', warn: 'bg-amber-500/15 text-amber-300' }[tone]
  return <span className={`inline-block rounded-full px-2.5 py-0.5 text-xs whitespace-nowrap ${c}`}>{children}</span>
}

export function Card({ title, action, children, className = '' }: { title?: ReactNode; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`min-w-0 rounded-lg border border-line bg-card px-5 py-4 ${className}`}>
      {(title || action) && (
        <header className="mb-3 flex items-center justify-between gap-3">
          <h2 className="m-0 text-[15px] font-semibold">{title}</h2>
          {action}
        </header>
      )}
      {children}
    </section>
  )
}

export function Button({ primary, className = '', ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { primary?: boolean }) {
  return (
    <button
      type="button"
      {...props}
      className={`rounded-md border px-3.5 py-2 text-sm font-medium ${primary ? 'border-strong bg-strong text-white' : 'border-line-strong bg-raised hover:bg-hover'} ${className}`}
    />
  )
}

export const Note = ({ children }: { children: ReactNode }) => <p className="my-2 border-l-[3px] border-accent pl-2.5 text-xs text-dim">{children}</p>

export const Empty = ({ children }: { children: ReactNode }) => <p className="py-6 text-center text-dim">{children}</p>

export const ErrorBox = ({ error }: { error: unknown }) => (
  <div role="alert" className="rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-red-300">
    {error instanceof Error ? error.message : 'Something went wrong.'}
  </div>
)

/** Renders loading and error states so a failed request is never shown as an empty or zero result. */
export function Load<T>({ q, children }: { q: UseQueryResult<T>; children: (data: T) => ReactNode }) {
  if (q.isError) return <ErrorBox error={q.error} />
  if (q.data === undefined) return <Empty>Loading…</Empty>
  return <>{children(q.data)}</>
}

export function Table({ head, rows, empty = 'Nothing to show.' }: { head: string[]; rows: ReactNode[][]; empty?: string }) {
  if (!rows.length) return <Empty>{empty}</Empty>
  return (
    <div className="overflow-x-auto">
      <table>
        <thead><tr>{head.map((h) => <th key={h} scope="col">{h}</th>)}</tr></thead>
        <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j}>{c}</td>)}</tr>)}</tbody>
      </table>
    </div>
  )
}

const isNested = (v: unknown) => v !== null && typeof v === 'object'

/**
 * Generic readable view of a stored JSON object. Scalars sit beside their label; nested data goes underneath
 * at full width, and lists of records become scrollable tables, so depth never squeezes a column.
 */
export function Facts({ data }: { data: unknown }) {
  if (data == null || (isNested(data) && !Object.keys(data as object).length)) return <span className="text-dim">None recorded</span>
  if (!isNested(data)) return <span>{typeof data === 'number' ? +data.toFixed(4) : String(data)}</span>
  if (Array.isArray(data)) {
    if (!data.some(isNested)) return <span className="break-words">{data.join(', ')}</span>
    const keys = [...new Set(data.flatMap((row) => Object.keys(row ?? {})))]
    return (
      <div className="max-h-80 overflow-auto">
        <table>
          <thead><tr>{keys.map((k) => <th key={k} scope="col" className="whitespace-nowrap">{words(k)}</th>)}</tr></thead>
          <tbody>
            {data.map((row, i) => (
              <tr key={i}>{keys.map((k) => <td key={k} className={isNested(row?.[k]) ? 'min-w-64' : 'max-w-96 min-w-20'}>{row?.[k] == null ? '—' : <Facts data={row[k]} />}</td>)}</tr>
            ))}
          </tbody>
        </table>
      </div>
    )
  }
  return (
    <dl className="m-0 flex flex-col gap-1.5 text-[13px]">
      {Object.entries(data as object).map(([k, v]) => {
        const block = isNested(v) && !(Array.isArray(v) && !v.some(isNested))
        return (
          <div key={k} className={block ? 'min-w-0' : 'flex min-w-0 flex-wrap gap-x-3'}>
            <dt className="w-44 flex-none text-dim">{words(k)}</dt>
            <dd className={block ? 'm-0 mt-1 min-w-0 border-l border-line pl-3' : 'm-0 min-w-0 flex-1 basis-48 break-words'}><Facts data={v} /></dd>
          </div>
        )
      })}
    </dl>
  )
}
