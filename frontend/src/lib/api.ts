import { createClient } from '@supabase/supabase-js'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

const url = import.meta.env.VITE_SUPABASE_URL as string | undefined
const key = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY as string | undefined
const BASE = ((import.meta.env.VITE_API_BASE_URL as string) || 'http://127.0.0.1:8000') + '/api/v1'

/** Used for authentication only. All data goes through the AURA API. */
export const supabase = url && key ? createClient(url, key) : null

export class ApiError extends Error {
  constructor(public status: number, public code: string, detail: string) {
    super(detail)
  }
}

type Params = Record<string, string | number | boolean | null | undefined>

export function query(path: string, params?: Params) {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params ?? {})) if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
  return q.size ? `${path}?${q}` : path
}

export async function api<T = any>(path: string, init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}): Promise<T> {
  const session = (await supabase?.auth.getSession())?.data.session
  let res: Response
  try {
    res = await fetch(BASE + path, {
      method: init.method ?? 'GET',
      headers: {
        ...(session ? { Authorization: `Bearer ${session.access_token}` } : {}),
        ...(init.body ? { 'Content-Type': 'application/json' } : {}),
        ...init.headers,
      },
      body: init.body ? JSON.stringify(init.body) : undefined,
    })
  } catch {
    throw new ApiError(0, 'network', 'Cannot reach the AURA API. Is the backend running?')
  }
  const data = await res.json().catch(() => null)
  if (!res.ok) throw new ApiError(res.status, data?.code ?? 'error', data?.detail ?? res.statusText)
  return data as T
}

/** GET with caching. The cache is cleared whenever the signed-in user changes. */
export function useApi<T = any>(path: string | null, params?: Params) {
  const full = path ? query(path, params) : null
  return useQuery<T>({ queryKey: [full], queryFn: () => api<T>(full!), enabled: full !== null })
}

export function useWrite<V>(request: (vars: V) => Promise<unknown>) {
  const client = useQueryClient()
  // refetch after success and after failure: a 409/412 means what is on screen is out of date
  return useMutation({ mutationFn: request, onSettled: () => client.invalidateQueries() })
}
