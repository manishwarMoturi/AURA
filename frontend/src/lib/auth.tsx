import type { Session } from '@supabase/supabase-js'
import { useQueryClient } from '@tanstack/react-query'
import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { supabase } from './api'

const Ctx = createContext<{ session: Session | null; loading: boolean }>({ session: null, loading: true })
export const useAuth = () => useContext(Ctx)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<{ session: Session | null; loading: boolean }>({ session: null, loading: !!supabase })
  const client = useQueryClient()

  useEffect(() => {
    if (!supabase) return
    let user: string | undefined
    const { data } = supabase.auth.onAuthStateChange((_event, session) => {
      // one analyst's cached data must never be shown to another
      if (user && user !== session?.user.id) client.clear()
      user = session?.user.id
      setState({ session, loading: false })
    })
    return () => data.subscription.unsubscribe()
  }, [client])

  return <Ctx.Provider value={state}>{children}</Ctx.Provider>
}
