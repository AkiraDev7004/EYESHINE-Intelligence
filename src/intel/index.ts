import type { IntelResult } from '../shared/types'
import { malwarebazaar, threatfox, urlhaus } from './abusech'
import { hashlookup, otx } from './others'
import { HttpError, type Fetch, type Hashes, type Outcome, type Provider } from './types'
import { virustotal } from './virustotal'

/** Add a provider here and it appears in settings, lookups and reports. */
export const PROVIDERS: Provider[] = [virustotal, malwarebazaar, threatfox, urlhaus, otx, hashlookup]
export const EICAR: Hashes = { sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', sha1: '3395856ce81f2b7382dee72602f798b642f14140', md5: '44d88612fea8a8f36de82e1278abb02f' }

const TIMEOUT = 20_000

export class IntelClient {
  private next = new Map<string, number>()
  private backoff = new Map<string, number>()
  constructor(private fetch: Fetch, private key: (id: string) => Promise<string | undefined>, private enabled: (id: string) => boolean, private now = () => Date.now(), private sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms))) {}

  /** Runs every enabled provider at once and reports each as it lands. Never throws. */
  async lookup(h: Hashes, onResult: (r: IntelResult) => void): Promise<IntelResult[]> {
    return Promise.all(PROVIDERS.map(async (p) => { const r = await this.one(p, h); onResult(r); return r }))
  }

  async one(p: Provider, h: Hashes, force = false): Promise<IntelResult> {
    const wrap = (o: Outcome): IntelResult => ({ provider: p.id, name: p.name, checkedAt: new Date(this.now()).toISOString(), ...o })
    if (!force && !this.enabled(p.id)) return wrap({ status: 'disabled' })
    const key = p.keyId ? await this.key(p.keyId) : undefined
    if (p.keyId && !key) return wrap({ status: 'no-key' })
    const until = this.backoff.get(p.id) ?? 0
    if (until > this.now()) return wrap({ status: 'rate-limited', message: `Try again in ${Math.ceil((until - this.now()) / 1000)} s` })
    const at = Math.max(this.now(), this.next.get(p.id) ?? 0)
    this.next.set(p.id, at + p.intervalMs)
    if (at > this.now()) await this.sleep(at - this.now())
    try { return wrap(await p.lookup(h, { fetch: this.fetch, key, signal: AbortSignal.timeout(TIMEOUT) })) } catch (e) { return wrap(this.explain(p, e)) }
  }

  private explain(p: Provider, e: unknown): Outcome {
    if (e instanceof HttpError) {
      if (e.status === 429 || e.status === 204) { const s = Math.min(e.retryAfter ?? 60, 86_400); this.backoff.set(p.id, this.now() + s * 1000); return { status: 'rate-limited', message: `Limit reached, try again in ${s} s` } }
      if (e.status === 401 || e.status === 403) return { status: 'error', message: 'Key was rejected' }
      return { status: 'error', message: e.status >= 500 ? `Service unavailable (${e.status})` : e.message }
    }
    const x = e as Error & { cause?: { code?: string } }
    if (x.name === 'TimeoutError' || x.name === 'AbortError') return { status: 'error', message: 'No answer within 20 s' }
    if (/ERR_INTERNET_DISCONNECTED|ERR_NAME_NOT_RESOLVED|ERR_NETWORK|ERR_CONNECTION|ERR_ADDRESS|fetch failed|ENOTFOUND/.test(x.message + (x.cause?.code ?? ''))) return { status: 'offline', message: 'No connection' }
    return { status: 'error', message: x.message || 'Request failed' }
  }
}
