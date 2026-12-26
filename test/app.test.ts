import { describe, expect, it } from 'vitest'
import { mkdtempSync, writeFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { EICAR, IntelClient, PROVIDERS } from '../src/intel'
import { uploadToVt } from '../src/intel/virustotal'
import { Store } from '../src/main/store'
import { toHtml } from '../src/main/export'
import type { Report } from '../src/shared/types'

const p = (id: string) => PROVIDERS.find((x) => x.id === id)!
const reply = (body: unknown, status = 200, headers = {}) => new Response(JSON.stringify(body), { status, headers })
const client = (f: (u: string, i?: RequestInit) => Promise<Response>, key: string | undefined = 'k') => new IntelClient(f, async () => key, () => true, undefined, async () => {})
const vt = (malicious: number) => ({ data: { attributes: { last_analysis_stats: { malicious, suspicious: 0, undetected: 60 - malicious, harmless: 0, timeout: 3 }, last_analysis_results: { A: { category: 'undetected', engine_name: 'A', result: null }, B: { category: 'malicious', engine_name: 'B', result: 'Trojan.X' } } } } })

describe('intelligence providers', () => {
  it('VirusTotal: ratio excludes engines that gave no verdict', async () => { const r = await client(async () => reply(vt(40))).one(p('virustotal'), EICAR); expect(r).toMatchObject({ status: 'found', verdict: 'malicious', ratio: { hits: 40, total: 60 } }); expect(r.detections![0]).toMatchObject({ engine: 'B', result: 'Trojan.X' }) })
  it('404 is "not found", not an error', async () => { expect((await client(async () => reply({ error: {} }, 404)).one(p('virustotal'), EICAR)).status).toBe('not-found') })
  it('429 backs off without another request', async () => { let n = 0; const c = client(async () => { n++; return reply({}, 429, { 'retry-after': '30' }) }); expect((await c.one(p('virustotal'), EICAR)).status).toBe('rate-limited'); expect((await c.one(p('virustotal'), EICAR)).status).toBe('rate-limited'); expect(n).toBe(1) })
  it('explains rejected keys, outages and garbage', async () => {
    expect((await client(async () => reply({}, 401)).one(p('otx'), EICAR)).message).toBe('Key was rejected')
    expect((await client(async () => { throw new Error('net::ERR_INTERNET_DISCONNECTED') }).one(p('otx'), EICAR)).status).toBe('offline')
    expect((await client(async () => new Response('<html>')).one(p('otx'), EICAR)).message).toBe('Unexpected response format')
  })
  it('makes no request without a key', async () => { let n = 0; const c = new IntelClient(async () => { n++; return reply({}) }, async () => undefined, () => true); const r = await c.lookup(EICAR, () => {}); expect(r.filter((x) => x.status === 'no-key')).toHaveLength(5); expect(n).toBe(1) })
  it('sends hashes only', async () => { const seen: string[] = []; await client(async (u, i) => { seen.push(u + String(i?.body ?? '')); return reply({ query_status: 'no_results' }, 200) }).lookup(EICAR, () => {}); expect(seen).toHaveLength(6); expect(seen.every((s) => s.includes(EICAR.sha256))).toBe(true) })
  it('abuse.ch services parse hits', async () => {
    expect(await client(async () => reply({ query_status: 'ok', data: [{ signature: 'XWorm', tags: ['exe'] }] })).one(p('malwarebazaar'), EICAR)).toMatchObject({ verdict: 'malicious', family: 'XWorm' })
    expect(await client(async () => reply({ query_status: 'ok', data: [{ id: '1', ioc: 'a:1', malware_printable: 'njRAT', confidence_level: 75 }] })).one(p('threatfox'), EICAR)).toMatchObject({ verdict: 'malicious', family: 'njRAT' })
  })
  it('refuses to upload anywhere but VirusTotal', async () => { await expect(uploadToVt('x', new Blob([new Uint8Array(33 << 20)]), EICAR.sha256, { fetch: async () => reply({ data: 'https://evil.example/upload' }), key: 'k' }, () => {})).rejects.toThrow('Unexpected upload address') })
})

describe('local storage', () => {
  const report = (id: string) => ({ id, startedAt: '2026-01-01T00:00:00Z', file: { name: '<img src=x>.exe', size: 1, typeName: 'PE', mime: '', path: '', extension: '', extensionMismatch: false }, hashes: { sha256: 'a', sha1: 'b', md5: 'c' }, entropy: 1, verdict: 'unknown', reasons: [], intel: [], configs: [], network: [], findings: [], sections: [], metadata: [], nested: [], strings: [], warnings: [], rules: [], byteMap: [], signature: { status: 'unsigned', summary: '', certificates: [] } }) as unknown as Report
  const id = '00000000-0000-4000-8000-000000000001'
  it('persists, deletes and clears', async () => {
    const d = mkdtempSync(join(tmpdir(), 'eye-')); const s = new Store(d); s.update({ username: '  Mika  ' }); await s.save(report(id)); await s.save(report(id.replace(/1$/, '2')))
    const t = new Store(d); expect(t.settings.username).toBe('Mika'); expect(t.history()).toHaveLength(2)
    await t.remove(id); expect(await t.report(id)).toBeNull(); expect(existsSync(join(d, 'reports', id + '.json'))).toBe(false); await t.clear(); expect(new Store(d).history()).toEqual([])
  })
  it('rejects path traversal in ids', async () => { const s = new Store(mkdtempSync(join(tmpdir(), 'eye-'))); await expect(s.remove('../settings')).rejects.toThrow('Invalid') })
  it('keeps a damaged settings file aside', () => { const d = mkdtempSync(join(tmpdir(), 'eye-')); writeFileSync(join(d, 'settings.json'), '{oops'); expect(new Store(d).settings.username).toBeNull(); expect(existsSync(join(d, 'settings.json.damaged'))).toBe(true) })
  it('escapes hostile names in HTML reports', () => { const h = toHtml(report(id)); expect(h).not.toContain('<img'); expect(h).toContain('&#60;img') })
})
