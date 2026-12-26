import { json, rows, type Outcome, type Provider } from './types'

interface Otx { pulse_info?: { count: number; pulses: { name: string; tags?: string[]; malware_families?: { display_name?: string }[]; created?: string }[] } }
export const otx: Provider = {
  id: 'otx', name: 'LevelBlue OTX', keyId: 'otx', keyUrl: 'https://otx.alienvault.com/api', intervalMs: 1000,
  async lookup(h, ctx): Promise<Outcome> {
    const { status, body } = await json<Otx>(ctx, `https://otx.alienvault.com/api/v1/indicators/file/${h.sha256}/general`, { headers: { 'X-OTX-API-KEY': ctx.key ?? '' } }, [404])
    const p = body.pulse_info
    if (status === 404 || !p?.count) return { status: 'not-found' }
    // Pulses are community notes and also list benign tools, so they raise suspicion rather than settle it.
    return { status: 'found', verdict: 'suspicious', family: p.pulses.flatMap((x) => x.malware_families ?? [])[0]?.display_name, tags: [...new Set(p.pulses.flatMap((x) => x.tags ?? []))].slice(0, 30), link: `https://otx.alienvault.com/indicator/file/${h.sha256}`, facts: [['Pulses', String(p.count)], ...p.pulses.slice(0, 30).map((x): [string, string] => [x.created?.slice(0, 10) ?? 'Pulse', x.name])] }
  }
}

interface Circl { FileName?: string; ProductName?: string; source?: string; KnownMalicious?: string; 'hashlookup:trust'?: number; ProductCode?: { ProductName?: string } }
export const hashlookup: Provider = {
  id: 'hashlookup', name: 'CIRCL hashlookup', intervalMs: 500,
  async lookup(h, ctx): Promise<Outcome> {
    const { status, body } = await json<Circl>(ctx, `https://hashlookup.circl.lu/lookup/sha256/${h.sha256}`, {}, [404])
    if (status === 404) return { status: 'not-found' }
    return { status: 'found', verdict: body.KnownMalicious ? 'malicious' : (body['hashlookup:trust'] ?? 50) >= 50 ? 'clean' : undefined, facts: rows({ File: body.FileName, Product: body.ProductName ?? body.ProductCode?.ProductName, Source: body.source, Trust: body['hashlookup:trust'], 'Known malicious': body.KnownMalicious }) }
  }
}
