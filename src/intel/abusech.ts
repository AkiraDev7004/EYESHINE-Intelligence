import { json, rows, type LookupContext, type Outcome, type Provider } from './types'

const KEY = { keyId: 'abusech', keyUrl: 'https://auth.abuse.ch/' }
const form = (ctx: LookupContext, o: Record<string, string>): RequestInit => ({ method: 'POST', headers: { 'Auth-Key': ctx.key ?? '', 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(o).toString() })
function problem(s?: string): never { throw new Error(/auth|key/i.test(s ?? '') ? 'Key was rejected' : `Service answered: ${s ?? 'nothing'}`) }

interface Mb { query_status: string; data?: { signature?: string | null; file_type?: string; first_seen?: string; last_seen?: string | null; reporter?: string; origin_country?: string; delivery_method?: string; tags?: string[] | null; intelligence?: { downloads?: string } }[] }
export const malwarebazaar: Provider = {
  id: 'malwarebazaar', name: 'MalwareBazaar', ...KEY, intervalMs: 1000,
  async lookup(h, ctx): Promise<Outcome> {
    const { body } = await json<Mb>(ctx, 'https://mb-api.abuse.ch/api/v1/', form(ctx, { query: 'get_info', hash: h.sha256 }))
    if (body.query_status === 'hash_not_found' || body.query_status === 'no_results') return { status: 'not-found' }
    const d = body.data?.[0]; if (body.query_status !== 'ok' || !d) problem(body.query_status)
    return { status: 'found', verdict: 'malicious', family: d.signature ?? undefined, tags: d.tags ?? undefined, link: `https://bazaar.abuse.ch/sample/${h.sha256}/`, facts: rows({ Signature: d.signature, Type: d.file_type, 'First seen': d.first_seen, 'Last seen': d.last_seen, Delivery: d.delivery_method, Origin: d.origin_country, Reporter: d.reporter }) }
  }
}

interface Tf { query_status: string; data?: { id: string; ioc: string; ioc_type?: string; threat_type?: string; malware_printable?: string; confidence_level?: number; first_seen?: string; tags?: string[] | null }[] | string }
export const threatfox: Provider = {
  id: 'threatfox', name: 'ThreatFox', ...KEY, intervalMs: 1000,
  async lookup(h, ctx): Promise<Outcome> {
    const { body } = await json<Tf>(ctx, 'https://threatfox-api.abuse.ch/api/v1/', { method: 'POST', headers: { 'Auth-Key': ctx.key ?? '', 'Content-Type': 'application/json' }, body: JSON.stringify({ query: 'search_hash', hash: h.sha256 }) })
    if (['no_result', 'no_results', 'hash_not_found'].includes(body.query_status)) return { status: 'not-found' }
    if (body.query_status !== 'ok' || !Array.isArray(body.data)) problem(body.query_status)
    if (!body.data.length) return { status: 'not-found' }
    const d = body.data
    return { status: 'found', verdict: Math.max(...d.map((x) => x.confidence_level ?? 0)) >= 50 ? 'malicious' : 'suspicious', family: d[0].malware_printable, tags: [...new Set(d.flatMap((x) => x.tags ?? []))], link: `https://threatfox.abuse.ch/ioc/${encodeURIComponent(d[0].id)}/`, facts: d.slice(0, 50).map((x): [string, string] => [x.threat_type ?? x.ioc_type ?? 'IOC', `${x.ioc}  (${x.confidence_level ?? '?'}%)`]) }
  }
}

interface Uh { query_status: string; signature?: string | null; file_type?: string; firstseen?: string; lastseen?: string | null; url_count?: string | number; urls?: { url: string; url_status: string }[] }
export const urlhaus: Provider = {
  id: 'urlhaus', name: 'URLhaus', ...KEY, intervalMs: 1000,
  async lookup(h, ctx): Promise<Outcome> {
    const { body } = await json<Uh>(ctx, 'https://urlhaus-api.abuse.ch/v1/payload/', form(ctx, { sha256_hash: h.sha256 }))
    if (body.query_status === 'no_results') return { status: 'not-found' }
    if (body.query_status !== 'ok') problem(body.query_status)
    return { status: 'found', verdict: 'malicious', family: body.signature ?? undefined, link: `https://urlhaus.abuse.ch/browse.php?search=${h.sha256}`, facts: [...rows({ Signature: body.signature, Type: body.file_type, 'First seen': body.firstseen, 'Last seen': body.lastseen, 'Distribution URLs': body.url_count }), ...(body.urls ?? []).slice(0, 50).map((u): [string, string] => [u.url_status, u.url])] }
  }
}
