import { Reader } from '../core/reader'
import { entropy } from '../core/entropy'
import type { SectionInfo } from '../../shared/types'

export function parseElf(b: Buffer) {
  const is64 = b[4] === 2, le = b[5] === 1
  const u16 = (o: number) => (le ? b.readUInt16LE(o) : b.readUInt16BE(o)), u32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o))
  const ptr = (o: number) => (is64 ? Number(le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o)) : u32(o))
  const machine = ({ 3: 'x86', 8: 'MIPS', 20: 'PowerPC', 40: 'ARM', 62: 'x86-64', 183: 'AArch64', 243: 'RISC-V' } as Record<number, string>)[u16(18)] ?? String(u16(18))
  const type = ({ 1: 'Relocatable', 2: 'Executable', 3: 'Shared object / PIE', 4: 'Core dump' } as Record<number, string>)[u16(16)] ?? String(u16(16))
  const shoff = ptr(is64 ? 40 : 32), size = u16(is64 ? 58 : 46), n = u16(is64 ? 60 : 48), idx = u16(is64 ? 62 : 50)
  const raw = Array.from({ length: n }, (_, i) => shoff + i * size).filter((o) => o + size <= b.length).map((o) => ({ n: u32(o), t: u32(o + 4), f: ptr(o + 8), off: ptr(o + (is64 ? 24 : 16)), sz: ptr(o + (is64 ? 32 : 20)) }))
  const strs = raw[idx]
  const sections: SectionInfo[] = raw.slice(1).map((s) => { const at = (strs?.off ?? 0) + s.n; const e = b.indexOf(0, at); return { name: strs ? b.toString('latin1', at, Math.min(e, at + 64)) : '', offset: s.off, size: s.t === 8 ? 0 : s.sz, entropy: s.t === 8 ? 0 : entropy(b.subarray(s.off, s.off + s.sz)), flags: (s.f & 2 ? 'R' : '') + (s.f & 1 ? 'W' : '') + (s.f & 4 ? 'X' : '') } })
  return { machine, type, entry: ptr(24), sections, stripped: !sections.some((s) => s.name === '.symtab') }
}

export function parseLnk(b: Buffer) {
  const r = new Reader(b), flags = r.u32(20)
  let o = 76
  if (flags & 1) o += 2 + r.u16(o)
  let target: string | undefined
  if (flags & 2) { const size = r.u32(o), lb = r.u32(o + 16); if (r.u32(o + 8) & 1 && lb) target = r.cstr(o + lb, 1024); o += size }
  const out: Record<string, string> = {}
  for (const [bit, key] of [[4, 'Description'], [8, 'Relative path'], [16, 'Working directory'], [32, 'Arguments'], [64, 'Icon']] as const) if (flags & bit) { const n = r.u16(o); o += 2; const wide = flags & 128; out[key] = r.slice(o, wide ? n * 2 : n).toString(wide ? 'utf16le' : 'latin1'); o += wide ? n * 2 : n }
  return { target, fields: out }
}

/** Android binary XML: enough to read the manifest. */
export function parseManifest(b: Buffer) {
  const r = new Reader(b)
  if (r.u16(0) !== 3) throw new Error('Not Android binary XML')
  let o = 8
  const n = r.u32(o + 8), utf8 = !!(r.u32(o + 16) & 0x100), base = o + r.u32(o + 20)
  const strs = Array.from({ length: Math.min(n, 100_000) }, (_, i) => {
    let p = base + r.u32(o + 28 + i * 4)
    if (utf8) { p += r.u8(p) & 0x80 ? 2 : 1; let len = r.u8(p++); if (len & 0x80) len = ((len & 0x7f) << 8) | r.u8(p++); return r.slice(p, len).toString('utf8') }
    let len = r.u16(p); p += 2; if (len & 0x8000) { len = ((len & 0x7fff) << 16) | r.u16(p); p += 2 }
    return r.slice(p, len * 2).toString('utf16le')
  })
  const nodes: { tag: string; attrs: Record<string, string> }[] = []
  o += r.u32(o + 4)
  while (r.has(o, 8)) {
    const type = r.u16(o), size = r.u32(o + 4); if (size < 8) break
    if (type === 0x102) {
      const attrs: Record<string, string> = {}, as = o + 16 + r.u16(o + 24), count = r.u16(o + 28)
      for (let i = 0; i < count; i++) { const a = as + i * 20, rawV = r.u32(a + 8), t = r.u8(a + 15), d = r.u32(a + 16); attrs[strs[r.u32(a + 4)] ?? '?'] = rawV !== 0xffffffff ? strs[rawV] : t === 3 ? strs[d] : t === 0x12 ? String(d !== 0) : String(d) }
      nodes.push({ tag: strs[r.u32(o + 20)], attrs })
    }
    o += size
  }
  const names = (tag: string) => nodes.filter((x) => x.tag === tag).map((x) => x.attrs.name).filter(Boolean)
  return { manifest: nodes.find((x) => x.tag === 'manifest')?.attrs ?? {}, sdk: nodes.find((x) => x.tag === 'uses-sdk')?.attrs ?? {}, permissions: names('uses-permission'), receivers: names('receiver'), services: names('service'), activities: names('activity') }
}
