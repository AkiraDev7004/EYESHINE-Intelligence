import type { IntelResult } from '../shared/types'

export type Fetch = (url: string, init?: RequestInit) => Promise<Response>
export interface Hashes { sha256: string; sha1: string; md5: string }
export interface LookupContext { fetch: Fetch; key?: string; signal?: AbortSignal }
export type Outcome = Omit<IntelResult, 'provider' | 'name' | 'checkedAt'>

/**
 * A provider receives hashes and nothing else. File names, recovered configuration and
 * network indicators never reach this layer.
 */
export interface Provider {
  id: string
  name: string
  /** Providers that share a credential use the same key id. */
  keyId?: string
  keyUrl?: string
  /** Minimum spacing between requests, from the service's published limits. */
  intervalMs: number
  lookup(h: Hashes, ctx: LookupContext): Promise<Outcome>
}

export class HttpError extends Error {
  constructor(readonly status: number, readonly retryAfter?: number) { super(`HTTP ${status}`) }
}

export async function json<T>(ctx: LookupContext, url: string, init: RequestInit = {}, allow: number[] = []): Promise<{ status: number; body: T }> {
  const r = await ctx.fetch(url, { ...init, signal: ctx.signal, redirect: 'error', headers: { Accept: 'application/json', 'User-Agent': 'EYESHINE-Intelligence', ...init.headers } })
  if (!r.ok && !allow.includes(r.status)) throw new HttpError(r.status, Number(r.headers.get('retry-after')) || undefined)
  const text = await r.text()
  try { return { status: r.status, body: JSON.parse(text) as T } } catch { throw new Error('Unexpected response format') }
}

export const day = (t?: number) => (t ? new Date(t * 1000).toISOString().slice(0, 10) : undefined)
export const rows = (o: Record<string, string | number | null | undefined>) => Object.entries(o).filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]): [string, string] => [k, String(v)])
