import { Reader, hex } from '../core/reader'
import { entropy } from '../core/entropy'
import { digest } from '../core/hash'
import type { SectionInfo } from '../../shared/types'

export interface PeSection extends SectionInfo { rva: number }
export interface PeResource { type: string; name: string; lang: number; offset: number; size: number }
export interface Pe {
  is64: boolean; isDll: boolean; machine: string; subsystem: string; timestamp: number; entryPoint: number; imageBase: number
  optOffset: number; checksumOffset: number; dirOffset: number; dirs: { rva: number; size: number }[]
  sections: PeSection[]; imports: { dll: string; functions: string[] }[]; exports: string[]; exportName?: string
  resources: PeResource[]; version: Record<string, string>; pdb?: string; imphash?: string; mitigations: string[]
  overlay?: { offset: number; size: number; entropy: number }; toOffset(rva: number): number | undefined
}

const MACHINE: Record<number, string> = { 0x14c: 'x86', 0x8664: 'x64', 0xaa64: 'ARM64', 0x1c0: 'ARM', 0x1c4: 'ARMv7' }
const SUBSYSTEM: Record<number, string> = { 1: 'Native', 2: 'Windows GUI', 3: 'Windows console', 10: 'EFI application', 14: 'Xbox' }
const RT: Record<number, string> = { 1: 'CURSOR', 2: 'BITMAP', 3: 'ICON', 4: 'MENU', 5: 'DIALOG', 6: 'STRING', 9: 'ACCELERATOR', 10: 'RCDATA', 11: 'MESSAGETABLE', 12: 'GROUP_CURSOR', 14: 'GROUP_ICON', 16: 'VERSION', 24: 'MANIFEST' }

export function parsePe(b: Buffer, warnings: string[] = []): Pe {
  const r = new Reader(b)
  const pe = r.u32(0x3c)
  if (r.u32(pe) !== 0x4550) throw new Error('PE signature missing')
  const nSec = r.u16(pe + 6), chars = r.u16(pe + 22), optSize = r.u16(pe + 20), opt = pe + 24
  const is64 = r.u16(opt) === 0x20b
  const dirOffset = opt + (is64 ? 112 : 96)
  const nDirs = Math.min(16, r.u32(dirOffset - 4))
  const dirs = Array.from({ length: nDirs }, (_, i) => ({ rva: r.u32(dirOffset + i * 8), size: r.u32(dirOffset + i * 8 + 4) }))
  const sections: PeSection[] = []
  for (let i = 0; i < nSec; i++) {
    const o = opt + optSize + i * 40
    if (!r.has(o, 40)) { warnings.push('PE section table is truncated'); break }
    const offset = r.u32(o + 20), size = r.u32(o + 16), fl = r.u32(o + 36)
    const data = b.subarray(Math.min(offset, b.length), Math.min(offset + size, b.length))
    sections.push({ name: r.slice(o, 8).toString('latin1').replace(/\0.*$/s, ''), virtualSize: r.u32(o + 8), rva: r.u32(o + 12), offset, size, entropy: entropy(data), flags: (fl & 0x40000000 ? 'R' : '') + (fl & 0x80000000 ? 'W' : '') + (fl & 0x20000000 ? 'X' : '') })
  }
  const toOffset = (rva: number) => {
    for (const s of sections) if (rva >= s.rva && rva < s.rva + Math.max(s.virtualSize ?? 0, s.size)) { const d = rva - s.rva; return d < s.size ? s.offset + d : undefined }
    return rva < (sections[0]?.rva ?? 0x1000) ? rva : undefined
  }
  const dc = r.u16(opt + 70)
  const out: Pe = {
    is64, isDll: !!(chars & 0x2000), machine: MACHINE[r.u16(pe + 4)] ?? hex(r.u16(pe + 4)), subsystem: SUBSYSTEM[r.u16(opt + 68)] ?? String(r.u16(opt + 68)),
    timestamp: r.u32(pe + 8), entryPoint: r.u32(opt + 16), imageBase: is64 ? r.u64(opt + 24) : r.u32(opt + 28), optOffset: opt, checksumOffset: opt + 64, dirOffset, dirs, sections,
    imports: [], exports: [], resources: [], version: {}, toOffset,
    mitigations: ([[0x40, 'ASLR'], [0x100, 'DEP'], [0x4000, 'CFG'], [0x20, 'High-entropy ASLR']] as const).filter(([m]) => dc & m).map(([, n]) => n)
  }
  const part = (n: string, f: () => void) => { try { f() } catch (e) { warnings.push(`PE ${n}: ${(e as Error).message}`) } }

  part('imports', () => {
    const d = dirs[1]; if (!d?.rva) return
    let o = toOffset(d.rva); if (o === undefined) return
    const names: string[] = []
    for (let n = 0; n < 512 && r.has(o, 20); n++, o += 20) {
      const nameRva = r.u32(o + 12); if (!nameRva) break
      const no = toOffset(nameRva); if (no === undefined) break
      const dll = r.cstr(no, 256), functions: string[] = []
      let t = toOffset(r.u32(o) || r.u32(o + 16))
      const step = is64 ? 8 : 4
      for (let k = 0; t !== undefined && k < 8192 && r.has(t, step); k++, t += step) {
        const lo = r.u32(t), hi = is64 ? r.u32(t + 4) : lo
        if (!lo && !hi) break
        if (hi & 0x80000000) functions.push(`ord${lo & 0xffff}`)
        else { const h = toOffset(lo); if (h === undefined) break; functions.push(r.cstr(h + 2, 512)) }
      }
      out.imports.push({ dll, functions })
      const base = dll.toLowerCase().replace(/\.(dll|ocx|sys)$/, '')
      names.push(...functions.map((f) => `${base}.${f.toLowerCase()}`))
    }
    // Ordinal-only imports from ws2_32/oleaut32 have no names here, so skip the hash rather than publish a wrong one.
    if (names.length && !names.some((n) => /^(?:ws2_32|wsock32|oleaut32)\.ord/.test(n))) out.imphash = digest('md5', Buffer.from(names.join(',')))
  })
  part('exports', () => {
    const d = dirs[0]; if (!d?.rva) return
    const o = toOffset(d.rva); if (o === undefined) return
    const n = toOffset(r.u32(o + 12)); if (n !== undefined) out.exportName = r.cstr(n, 256)
    const tbl = toOffset(r.u32(o + 32)); if (tbl === undefined) return
    for (let i = 0; i < Math.min(r.u32(o + 24), 5000); i++) { const x = toOffset(r.u32(tbl + i * 4)); if (x !== undefined) out.exports.push(r.cstr(x, 512)) }
  })
  part('resources', () => {
    const d = dirs[2]; if (!d?.rva) return
    const base = toOffset(d.rva); if (base === undefined) return
    const label = (v: number, depth: number) => v & 0x80000000 ? r.slice(base + (v & 0x7fffffff) + 2, r.u16(base + (v & 0x7fffffff)) * 2).toString('utf16le') : depth === 0 ? RT[v] ?? String(v) : String(v)
    const walk = (o: number, depth: number, path: string[]) => {
      if (depth > 2 || out.resources.length > 4000) return
      const n = Math.min(r.u16(o + 12) + r.u16(o + 14), 4096)
      for (let i = 0; i < n; i++) {
        const id = r.u32(o + 16 + i * 8), t = r.u32(o + 20 + i * 8)
        if (t & 0x80000000) walk(base + (t & 0x7fffffff), depth + 1, [...path, label(id, depth)])
        else {
          const off = toOffset(r.u32(base + t)), size = r.u32(base + t + 4)
          if (off !== undefined && r.has(off, size)) out.resources.push({ type: path[0] ?? '?', name: path[1] ?? label(id, depth), lang: id & 0xffff, offset: off, size })
        }
      }
    }
    walk(base, 0, [])
  })
  part('version', () => {
    const v = out.resources.find((x) => x.type === 'VERSION'); if (v) out.version = versionStrings(b.subarray(v.offset, v.offset + v.size))
  })
  part('debug', () => {
    const d = dirs[6]; if (!d?.rva) return
    const o = toOffset(d.rva); if (o === undefined) return
    for (let i = 0; i < Math.min(16, d.size / 28); i++) {
      const p = r.u32(o + i * 28 + 24)
      if (r.u32(o + i * 28 + 12) === 2 && r.has(p, 24) && r.u32(p) === 0x53445352) out.pdb = r.cstr(p + 24, 512)
    }
  })
  let end = 0
  for (const s of sections) if (s.size) end = Math.max(end, s.offset + s.size)
  const cert = dirs[4]
  const limit = cert?.rva && cert.rva >= end ? cert.rva : b.length
  if (end && limit > end) { const data = b.subarray(end, limit); if (data.some((x) => x)) out.overlay = { offset: end, size: data.length, entropy: entropy(data) } }
  return out
}

function versionStrings(v: Buffer): Record<string, string> {
  const out: Record<string, string> = {}
  const al = (n: number) => (n + 3) & ~3
  const node = (o: number, end: number, depth: number) => {
    if (o + 6 > end || depth > 4) return end
    const len = v.readUInt16LE(o), vlen = v.readUInt16LE(o + 2), type = v.readUInt16LE(o + 4)
    if (len < 6) return end
    const stop = Math.min(o + len, end)
    let k = o + 6; while (k + 1 < stop && v.readUInt16LE(k)) k += 2
    const key = v.toString('utf16le', o + 6, k)
    let p = al(k + 2)
    if (depth === 3) { const s = v.toString('utf16le', p, Math.min(stop, p + vlen * 2)).replace(/\0.*$/s, '').trim(); if (s) out[key] = s }
    else { p = al(p + vlen * (type ? 2 : 1)); if (key !== 'VarFileInfo') while (p < stop) { const n = node(p, stop, depth + 1); if (n <= p) break; p = al(n) } }
    return stop
  }
  node(0, v.length, 0)
  return out
}
