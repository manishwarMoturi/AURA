import { useQueryClient } from '@tanstack/react-query'
import { Activity, BarChart3, BookOpen, Bot, FileSearch, GraduationCap, Inbox, LayoutDashboard, LogOut, ScrollText, Settings, ShieldAlert, UserCog, Users } from 'lucide-react'
import { useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation, useOutletContext } from 'react-router'
import { supabase, useApi } from '../lib/api'
import { words } from './ui'

export interface Me { user_id: string; role: string; datasets: string[]; permissions: string[] }
export const useMe = () => useOutletContext<Me>()

export const NAV = [
  ['Overview', [
    ['/', 'Dashboard', LayoutDashboard, 'read_data'],
    ['/employees', 'Employees', Users, 'read_data'],
    ['/risk', 'Risk analytics', BarChart3, 'read_data'],
    ['/behavioral', 'Behavioral intelligence', Activity, 'read_data'],
  ]],
  ['Security operations', [
    ['/alerts', 'Alerts', ShieldAlert, 'read_data'],
    ['/agents', 'Multi-agent', Bot, 'read_data'],
    ['/investigations', 'Investigations', FileSearch, 'read_data'],
    ['/review', 'Human-centered security', Inbox, 'review_alerts'],
  ]],
  ['Intelligence and governance', [
    ['/learning', 'Feedback learning', GraduationCap, 'read_candidates'],
    ['/frameworks', 'Threat frameworks', BookOpen, null],
    ['/audit', 'Audit logs', ScrollText, 'read_audit_logs'],
  ]],
  ['System', [
    ['/admin', 'Administration', UserCog, 'manage_user_access'],
    ['/settings', 'Settings', Settings, null],
  ]],
] as const

export function Shell({ me }: { me: Me }) {
  const { pathname } = useLocation()
  const health = useApi<{ checks?: Record<string, string> }>('/health/ready')
  const items = NAV.flatMap(([, list]) => [...list])
  const current = items.find(([to]) => (to === '/' ? pathname === '/' : pathname.startsWith(to)))
  const schema = health.data?.checks?.schema_009
  // Live mode refetches what is on screen; 10 s keeps a full dashboard inside the API's rate limit
  const [live, setLive] = useState(false)
  const client = useQueryClient()
  useEffect(() => {
    if (!live) return
    const timer = setInterval(() => client.invalidateQueries(), 10_000)
    return () => clearInterval(timer)
  }, [live, client])

  return (
    <div className="flex min-h-screen">
      <nav aria-label="Main" className="sticky top-0 flex h-screen w-[68px] flex-none flex-col gap-0.5 overflow-y-auto border-r border-line bg-side px-2.5 py-4 lg:w-[232px]">
        <div className="mb-3 flex items-center gap-2.5 px-2 text-xl font-bold">
          <svg width="26" height="26" viewBox="0 0 26 26" aria-hidden="true" fill="none"><circle cx="13" cy="13" r="11" stroke="#3b82f6" strokeWidth="2" /><circle cx="13" cy="13" r="6" stroke="#38bdf8" strokeWidth="2" /><circle cx="13" cy="13" r="2" fill="#38bdf8" /></svg>
          <span className="max-lg:hidden">AURA</span>
        </div>
        {NAV.map(([group, list]) => {
          const allowed = list.filter(([, , , perm]) => !perm || me.permissions.includes(perm))
          return allowed.length ? (
            <div key={group} className="mb-2">
              <div className="px-2.5 pb-1 text-[11px] tracking-wide text-dim uppercase max-lg:hidden">{group}</div>
              {allowed.map(([to, label, Icon]) => (
                <NavLink key={to} to={to} end={to === '/'} title={label} aria-label={label}
                  className={({ isActive }) => `flex items-center gap-3 rounded-md px-2.5 py-2 no-underline ${isActive ? 'bg-selected text-fg shadow-[inset_3px_0_0_var(--color-primary)]' : 'text-dim hover:bg-hover'}`}>
                  <Icon size={17} aria-hidden="true" />
                  <span className="max-lg:hidden">{label}</span>
                </NavLink>
              ))}
            </div>
          ) : null
        })}
      </nav>
      <div className="min-w-0 flex-1">
        <header className="flex min-h-[60px] flex-wrap items-center justify-between gap-3 border-b border-line px-6">
          <h1 className="m-0 text-lg font-semibold">{current?.[1] ?? 'AURA'}</h1>
          <div className="flex items-center gap-4 text-[13px] text-dim">
            <button type="button" aria-pressed={live} onClick={() => setLive(!live)} title="Refresh every 10 seconds"
              className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 ${live ? 'border-green-500 bg-green-500/15 text-green-300' : 'border-line-strong bg-transparent text-fg'}`}>
              <span className={`h-2 w-2 rounded-full ${live ? 'animate-pulse bg-green-400' : 'bg-dim'}`} /> Live
            </button>
            <span className="font-mono">{me.datasets.join(', ') || 'no dataset'}</span>
            <span>{words(me.role)}</span>
            <button type="button" onClick={() => supabase?.auth.signOut()} className="flex items-center gap-1.5 rounded-md border border-line-strong bg-transparent px-2.5 py-1.5 text-fg">
              <LogOut size={14} aria-hidden="true" /> Sign out
            </button>
          </div>
        </header>
        {schema && schema !== 'ok' && (
          <div role="status" className="bg-amber-500/15 px-6 py-2 text-amber-300">The review database schema is {schema}. Review features are unavailable.</div>
        )}
        <main className="flex flex-col gap-4 p-6"><Outlet context={me} /></main>
      </div>
    </div>
  )
}
