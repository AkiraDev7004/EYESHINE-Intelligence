import type { Detection } from '../shared/types'
import { day, HttpError, json, rows, type LookupContext, type Outcome, type Provider } from './types'

interface VtFile {
  data: { attributes: {
    last_analysis_stats: Record<string, number>
    last_analysis_results: Record<string, { category: string; engine_name: string; result: string | null }>
    popular_threat_classification?: { suggested_threat_label?: string; popular_threat_name?: { value: string }[] }
    first_submission_date?: number; last_analysis_date?: number; times_submitted?: number; reputation?: number; type_description?: string; meaningful_name?: string; tags?: string[]
  } }
}
const API = 'https://www.virustotal.com/api/v3'
const auth = (ctx: LookupContext) => ({ 'x-apikey': ctx.key ?? '' })

export function readVt(body: VtFile, sha256: string): Outcome {
  const a = body.data.attributes, s = a.last_analysis_stats
  const detections = Object.values(a.last_analysis_results).map((r): Detection => ({ engine: r.engine_name, result: r.result, category: r.category === 'malicious' || r.category === 'suspicious' || r.category === 'undetected' ? r.category : r.category === 'harmless' ? 'undetected' : 'other' }))
    .sort((x, y) => rank(x) - rank(y) || x.engine.localeCompare(y.engine))
  const hits = (s.malicious ?? 0) + (s.suspicious ?? 0), total = hits + (s.undetected ?? 0) + (s.harmless ?? 0)
  return {
    // One or two engines disagreeing with the rest is routine, so only a cluster counts as malicious.
    status: 'found', verdict: (s.malicious ?? 0) >= 5 ? 'malicious' : hits > 0 ? 'suspicious' : 'clean', ratio: { hits, total }, detections,
    family: a.popular_threat_classification?.popular_threat_name?.[0]?.value, tags: a.tags, link: `https://www.virustotal.com/gui/file/${sha256}`,
    facts: rows({ 'Threat label': a.popular_threat_classification?.suggested_threat_label, 'Known as': a.meaningful_name, Type: a.type_description, 'First seen': day(a.first_submission_date), 'Last analyzed': day(a.last_analysis_date), Submissions: a.times_submitted, Reputation: a.reputation })
  }
}
const rank = (d: Detection) => ['malicious', 'suspicious', 'undetected', 'other'].indexOf(d.category)

export const virustotal: Provider = {
  id: 'virustotal', name: 'VirusTotal', keyId: 'virustotal', keyUrl: 'https://www.virustotal.com/gui/my-apikey', intervalMs: 15_500,
  async lookup(h, ctx) {
    const { status, body } = await json<VtFile>(ctx, `${API}/files/${h.sha256}`, { headers: auth(ctx) }, [404])
    return status === 404 ? { status: 'not-found' } : readVt(body, h.sha256)
  }
}

/** Only reachable from the confirmation dialog in the main process. */
export async function uploadToVt(name: string, data: Blob, sha256: string, ctx: LookupContext, onStatus: (s: string) => void, wait = (ms: number) => new Promise((r) => setTimeout(r, ms))): Promise<Outcome> {
  let url = `${API}/files`
  if (data.size > 32 * 1024 * 1024) url = (await json<{ data: string }>(ctx, `${API}/files/upload_url`, { headers: auth(ctx) })).body.data
  if (new URL(url).protocol !== 'https:' || !/(^|\.)virustotal\.com$/.test(new URL(url).hostname)) throw new Error('Unexpected upload address')
  const form = new FormData(); form.append('file', data, name)
  onStatus('Uploading')
  const { body } = await json<{ data: { id: string } }>(ctx, url, { method: 'POST', headers: auth(ctx), body: form })
  for (let i = 0; i < 40; i++) {
    onStatus('Waiting for engines')
    await wait(20_000)
    try {
      const r = await json<{ data: { attributes: { status: string } } }>(ctx, `${API}/analyses/${encodeURIComponent(body.data.id)}`, { headers: auth(ctx) })
      if (r.body.data.attributes.status === 'completed') { await wait(15_000); return await virustotal.lookup({ sha256, sha1: '', md5: '' }, ctx) }
    } catch (e) { if (!(e instanceof HttpError && e.status === 429)) throw e; await wait(40_000) }
  }
  throw new Error('VirusTotal is still analyzing. Refresh the lookup later')
}
