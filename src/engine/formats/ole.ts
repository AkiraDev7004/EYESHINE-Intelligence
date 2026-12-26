import { Reader } from '../core/reader'

export interface OleStream { path: string; size: number; data: Buffer }
const END = 0xfffffffa

export function parseOle(b: Buffer): OleStream[] {
  const r = new Reader(b)
  if (r.u32(0) !== 0xe011cfd0) throw new Error('Not an OLE document')
  const ss = 1 << r.u16(30), mss = 1 << r.u16(32), cutoff = r.u32(56)
  if (ss < 512 || ss > 4096 || mss > 512) throw new Error('Unsupported OLE sector size')
  const off = (s: number) => (s + 1) * ss
  const fatSecs: number[] = []
  for (let i = 0; i < 109; i++) { const s = r.u32(76 + i * 4); if (s < END) fatSecs.push(s) }
  for (let s = r.u32(68), n = r.u32(72); s < END && n > 0 && r.has(off(s), ss); n--) { for (let i = 0; i < ss / 4 - 1; i++) { const x = r.u32(off(s) + i * 4); if (x < END) fatSecs.push(x) } s = r.u32(off(s) + ss - 4) }
  const fat: number[] = []
  for (const s of fatSecs) if (r.has(off(s), ss)) for (let i = 0; i < ss / 4; i++) fat.push(r.u32(off(s) + i * 4))
  const chain = (s: number) => { const out: Buffer[] = [], seen = new Set<number>(); while (s < END && !seen.has(s)) { seen.add(s); if (!r.has(off(s), 1)) break; out.push(b.subarray(off(s), Math.min(b.length, off(s) + ss))); s = fat[s] ?? 0xfffffffe } return Buffer.concat(out) }
  const dir = chain(r.u32(48)), miniFat = chain(r.u32(60))
  const ent = (i: number) => { const e = dir.subarray(i * 128, i * 128 + 128); return { name: e.toString('utf16le', 0, Math.max(0, Math.min(64, e.readUInt16LE(64)) - 2)), type: e[66], left: e.readUInt32LE(68), right: e.readUInt32LE(72), child: e.readUInt32LE(76), start: e.readUInt32LE(116), size: e.readUInt32LE(120) } }
  const total = Math.floor(dir.length / 128)
  if (!total) throw new Error('Empty OLE directory')
  const mini = chain(ent(0).start)
  const out: OleStream[] = [], seen = new Set<number>()
  const walk = (i: number, path: string) => {
    if (i >= total || seen.has(i)) return
    seen.add(i)
    const e = ent(i)
    walk(e.left, path)
    if (e.type === 2) {
      let data: Buffer
      if (e.size >= cutoff) data = chain(e.start).subarray(0, e.size)
      else { const parts: Buffer[] = [], used = new Set<number>(); let s = e.start; while (s < END && !used.has(s) && s * 4 + 4 <= miniFat.length) { used.add(s); parts.push(mini.subarray(s * mss, s * mss + mss)); s = miniFat.readUInt32LE(s * 4) } data = Buffer.concat(parts).subarray(0, e.size) }
      out.push({ path: path + e.name, size: e.size, data })
    } else if (e.type === 1) walk(e.child, path + e.name + '/')
    walk(e.right, path)
  }
  walk(ent(0).child, '')
  return out
}

/** MS-OVBA 2.4.1 decompression. */
export function vbaDecompress(b: Buffer): Buffer {
  if (b[0] !== 1) throw new Error('Not a VBA container')
  const out: number[] = []
  let p = 1
  while (p + 2 <= b.length) {
    const h = b.readUInt16LE(p); if (((h >> 12) & 7) !== 3) break
    const end = Math.min(b.length, p + (h & 0xfff) + 3), base = out.length
    p += 2
    if (!(h & 0x8000)) { for (; p < end; p++) out.push(b[p]); continue }
    while (p < end) {
      const flags = b[p++]
      for (let i = 0; i < 8 && p < end; i++) {
        if (!(flags & (1 << i))) { out.push(b[p++]); continue }
        if (p + 1 >= b.length) return Buffer.from(out)
        const t = b.readUInt16LE(p); p += 2
        let bits = 4; while (1 << bits < out.length - base) bits++
        const lenMask = 0xffff >> bits, len = (t & lenMask) + 3, back = (t >> (16 - bits)) + 1
        for (let k = 0; k < len; k++) out.push(out[out.length - back] ?? 0)
      }
    }
  }
  return Buffer.from(out)
}

export function vbaModules(streams: OleStream[]): { name: string; code: string }[] {
  const out: { name: string; code: string }[] = []
  for (const s of streams) {
    const i = s.data.indexOf('\0Attribut', 0, 'latin1')
    if (i < 3) continue
    try { const code = vbaDecompress(s.data.subarray(i - 3)).toString('latin1'); if (code.startsWith('Attribut')) out.push({ name: s.path.split('/').at(-1)!, code }) } catch { /* not a module */ }
  }
  return out
}

/** Title, author and similar from \x05SummaryInformation. */
export function summaryInfo(streams: OleStream[]): [string, string][] {
  const s = streams.find((x) => x.path === '\x05SummaryInformation')?.data
  if (!s || s.length < 56) return []
  const names: Record<number, string> = { 2: 'Title', 3: 'Subject', 4: 'Author', 5: 'Keywords', 6: 'Comments', 7: 'Template', 8: 'Last saved by', 9: 'Revision', 18: 'Application' }
  const out: [string, string][] = []
  try {
    const o = s.readUInt32LE(44), n = Math.min(64, s.readUInt32LE(o + 4))
    for (let i = 0; i < n; i++) {
      const id = s.readUInt32LE(o + 8 + i * 8), at = o + s.readUInt32LE(o + 12 + i * 8)
      if (names[id] && s.readUInt32LE(at) === 0x1e) { const v = s.toString('latin1', at + 8, at + 8 + s.readUInt32LE(at + 4)).replace(/\0.*$/s, '').trim(); if (v) out.push([names[id], v]) }
    }
  } catch { /* partial property set */ }
  return out
}
