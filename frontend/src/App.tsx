import { useState, type FormEvent } from 'react'
import { Navigate, Route, Routes } from 'react-router'
import { Shell, type Me } from './components/Shell'
import { Button, Card, Empty, ErrorBox, Load } from './components/ui'
import { supabase, useApi } from './lib/api'
import { useAuth } from './lib/auth'
import { AlertDetail, Alerts } from './pages/Alerts'
import { Dashboard } from './pages/Dashboard'
import { EmployeeProfile, Employees } from './pages/Employees'
import { Admin, Agents, Audit, Behavioral, Frameworks, Learning, Risk, SettingsPage } from './pages/Insights'
import { Investigations, StoredInvestigation } from './pages/Investigations'
import { Review, ReviewDecision, ReviewDisagreement } from './pages/Review'

function SignIn() {
  const [error, setError] = useState<Error | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const form = new FormData(e.currentTarget)
    setBusy(true)
    const { error } = await supabase!.auth.signInWithPassword({ email: String(form.get('email')), password: String(form.get('password')) })
    setError(error)
    setBusy(false)
  }

  return (
    <div className="flex min-h-screen items-center justify-center p-4">
      <Card className="w-full max-w-sm">
        <h1 className="mt-0 mb-1 text-2xl font-bold">AURA</h1>
        <p className="mt-0 text-dim">Insider risk decision support</p>
        {!supabase ? (
          <ErrorBox error={new Error('Set VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY in frontend/.env, then restart.')} />
        ) : (
          <form onSubmit={submit} className="flex flex-col gap-3">
            <label className="flex flex-col gap-1">Email<input name="email" type="email" required autoComplete="username" /></label>
            <label className="flex flex-col gap-1">Password<input name="password" type="password" required autoComplete="current-password" /></label>
            {error && <ErrorBox error={error} />}
            <Button primary type="submit" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</Button>
          </form>
        )}
      </Card>
    </div>
  )
}

function SignedIn() {
  const me = useApi<Me>('/me')
  if (me.isError)
    return (
      <div className="mx-auto flex max-w-md flex-col gap-3 p-8">
        <ErrorBox error={me.error} />
        <Button onClick={() => me.refetch()}>Try again</Button>
        <Button onClick={() => supabase?.auth.signOut()}>Sign out</Button>
      </div>
    )
  return (
    <Load q={me}>
      {(user) => {
        const can = (p: string) => user.permissions.includes(p)
        const data = can('read_data')
        return (
          <Routes>
            <Route element={<Shell me={user} />}>
              <Route index element={data ? <Dashboard /> : <Navigate to={can('read_audit_logs') ? '/audit' : '/settings'} replace />} />
              <Route path="employees" element={<Employees />} />
              <Route path="employees/:id" element={<EmployeeProfile />} />
              <Route path="risk" element={<Risk />} />
              <Route path="behavioral" element={<Behavioral />} />
              <Route path="alerts" element={<Alerts />} />
              <Route path="alerts/:id" element={<AlertDetail />} />
              <Route path="agents" element={<Agents />} />
              <Route path="agents/:assessmentId" element={<Agents />} />
              <Route path="investigations" element={<Investigations />} />
              <Route path="investigations/:id" element={<StoredInvestigation />} />
              <Route path="review" element={<Review />} />
              <Route path="review/decisions/:id" element={<ReviewDecision />} />
              <Route path="review/disagreements/:id" element={<ReviewDisagreement />} />
              <Route path="learning" element={<Learning />} />
              <Route path="frameworks" element={<Frameworks />} />
              <Route path="audit" element={<Audit />} />
              <Route path="admin" element={<Admin />} />
              <Route path="settings" element={<SettingsPage />} />
              <Route path="*" element={<Empty>Page not found.</Empty>} />
            </Route>
          </Routes>
        )
      }}
    </Load>
  )
}

export default function App() {
  const { session, loading } = useAuth()
  if (loading) return <Empty>Loading…</Empty>
  return session ? <SignedIn /> : <SignIn />
}
