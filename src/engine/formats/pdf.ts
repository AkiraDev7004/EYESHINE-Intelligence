import { inflateSync, constants } from 'node:zlib'

export interface Pdf { version: string; info: [string, string][]; counts: Record<string, number>; encrypted: boolean; text: string[]; objects: number }
const NAMES = ['JavaScript', 'JS', 'OpenAction', 'AA', 'Launch', 'EmbeddedFile', 'RichMedia', 'XFA', 'SubmitForm', 'URI', 'ObjStm', 'JBIG2Decode']

export function parsePdf(b: Buffer): Pdf {
  const raw = b.toString('latin1')
  const text: string[] = []
  let budget = 64 * 1024 * 1024
  const re = /<<(?:[^>]|>(?!>)|>>(?!\s*stream))*>>\s*stream\r?\n/g
  let plain = raw
  if (raw.length < 100 * 1024 * 1024) {
    for (const m of raw.matchAll(re)) {
      if (!/\/(?:FlateDecode|Fl)\b/.test(m[0]) || /\/Subtype\s*\/Image/.test(m[0])) continue
      const s = m.index + m[0].length, e = raw.indexOf('endstream', s)
      if (e < 0 || budget <= 0) break
      try { const d = inflateSync(b.subarray(s, e), { finishFlush: constants.Z_SYNC_FLUSH, maxOutputLength: Math.min(budget, 16 * 1024 * 1024) }); budget -= d.length; text.push(d.toString('latin1')) } catch { /* damaged or predictor-coded stream */ }
    }
    plain = raw.replace(/stream\r?\n[\s\S]*?endstream/g, '')
  }
  // Names may be hex-escaped to dodge scanners: /J#61vaScript
  const norm = (s: string) => s.replace(/#([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
  const all = [plain, ...text].map(norm)
  const counts: Record<string, number> = {}
  for (const n of NAMES) { const c = all.reduce((a, t) => a + (t.match(new RegExp(`/${n}(?![A-Za-z0-9])`, 'g'))?.length ?? 0), 0); if (c) counts[n] = c }
  const info: [string, string][] = []
  for (const k of ['Title', 'Author', 'Creator', 'Producer', 'CreationDate', 'ModDate']) {
    const m = new RegExp(`/${k}\\s*\\(((?:\\\\.|[^\\\\)])*)\\)`).exec(plain)
    if (m?.[1]) info.push([k, m[1].startsWith('\xfe\xff') ? Buffer.from(m[1].slice(2, 2 + ((m[1].length - 2) & ~1)), 'latin1').swap16().toString('utf16le') : m[1].replace(/\\(.)/g, '$1')])
  }
  return { version: /%PDF-(\d\.\d)/.exec(raw)?.[1] ?? '?', info, counts, encrypted: /\/Encrypt\b/.test(plain), text, objects: plain.match(/\b\d+ \d+ obj\b/g)?.length ?? 0 }
}
