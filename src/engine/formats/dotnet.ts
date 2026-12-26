import { Reader } from '../core/reader'
import type { Pe } from './pe'

export type NetValue = string | number | boolean | null | Buffer | NetValue[]
export interface NetField { name: string; value: NetValue; offset?: number; assigned: boolean; computed?: string }
export interface NetType { name: string; fields: NetField[] }
export interface DotNet { runtime: string; assembly?: string; version?: string; types: NetType[]; typeNames: string[]; userStrings: { value: string; offset: number }[]; members: Set<string>; pinvokes: string[]; resources: { name: string; size: number; offset: number }[]; references: string[]; guid?: string }

const [S, G, B, U2, U4] = ['S', 'G', 'B', 2, 4] as const
const CODED: Record<string, [number, (number | -1)[]]> = {
  TDR: [2, [2, 1, 0x1b]], HC: [2, [4, 8, 0x17]], HCA: [5, [6, 4, 1, 2, 8, 9, 10, 0, 14, 0x17, 0x14, 0x11, 0x1a, 0x1b, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2a, 0x2c, 0x2b]], HFM: [1, [4, 8]], HDS: [2, [2, 6, 0x20]],
  MRP: [3, [2, 1, 0x1a, 6, 0x1b]], HS: [1, [0x14, 0x17]], MDR: [1, [6, 10]], MF: [1, [4, 6]], IMP: [2, [0x26, 0x23, 0x27]], CAT: [3, [-1, -1, 6, 10, -1]], RS: [2, [0, 0x1a, 0x23, 1]], TMD: [1, [2, 6]]
}
type Col = string | number
const T = (n: number) => `T${n}`
const SCHEMA: Record<number, Col[]> = {
  0: [U2, S, G, G, G], 1: ['RS', S, S], 2: [U4, S, S, 'TDR', T(4), T(6)], 3: [T(4)], 4: [U2, S, B], 5: [T(6)], 6: [U4, U2, U2, S, B, T(8)], 7: [T(8)], 8: [U2, U2, S], 9: [T(2), 'TDR'], 10: ['MRP', S, B], 11: [U2, 'HC', B],
  12: ['HCA', 'CAT', B], 13: ['HFM', B], 14: [U2, 'HDS', B], 15: [U2, U4, T(2)], 16: [U4, T(4)], 17: [B], 18: [T(2), T(0x14)], 19: [T(0x14)], 20: [U2, S, 'TDR'], 21: [T(2), T(0x17)], 22: [T(0x17)], 23: [U2, S, B], 24: [U2, T(6), 'HS'], 25: [T(2), 'MDR', 'MDR'],
  26: [S], 27: [B], 28: [U2, 'MF', S, T(0x1a)], 29: [U4, T(4)], 30: [U4, U4], 31: [U4], 32: [U4, U2, U2, U2, U2, U4, B, S, S], 33: [U4], 34: [U4, U4, U4], 35: [U2, U2, U2, U2, U4, B, S, S, B], 36: [U4, T(0x23)], 37: [U4, U4, U4, T(0x23)],
  38: [U4, S, B], 39: [U4, U4, S, S, 'IMP'], 40: [U4, U4, S, 'IMP'], 41: [T(2), T(2)], 42: [U2, U2, 'TMD', S], 43: ['MDR', B], 44: [T(0x2a), 'TDR']
}

export function parseDotNet(b: Buffer, pe: Pe): DotNet | undefined {
  const d = pe.dirs[14]
  if (!d?.rva) return undefined
  const r = new Reader(b)
  const clr = pe.toOffset(d.rva); if (clr === undefined) return undefined
  const md = pe.toOffset(r.u32(clr + 8)); if (md === undefined || r.u32(md) !== 0x424a5342) throw new Error('.NET metadata root missing')
  const resRva = r.u32(clr + 24)
  const vlen = r.u32(md + 12), runtime = r.cstr(md + 16, vlen)
  let o = md + 16 + vlen + 2
  const heaps: Record<string, { o: number; n: number }> = {}
  for (let i = r.u16(o), p = (o += 2); i > 0; i--) { const n = r.cstr(p + 8, 32); heaps[n] ??= { o: md + r.u32(p), n: r.u32(p + 4) }; p += 8 + ((n.length + 4) & ~3) }
  const tb = heaps['#~'] ?? heaps['#-']; if (!tb) throw new Error('.NET table stream missing')
  const sh = heaps['#Strings'], us = heaps['#US'], bh = heaps['#Blob']
  const hs = r.u8(tb.o + 6), lo = r.u32(tb.o + 8), hi = r.u32(tb.o + 12)
  const present = (i: number) => (i < 32 ? (lo >>> i) & 1 : (hi >>> (i - 32)) & 1)
  o = tb.o + 24
  const rows = new Array<number>(64).fill(0)
  for (let i = 0; i < 64; i++) if (present(i)) { rows[i] = r.u32(o); o += 4 }
  if (hs & 0x40) o += 4
  const w = (c: Col): number => {
    if (typeof c === 'number') return c
    if (c === S) return hs & 1 ? 4 : 2
    if (c === G) return hs & 2 ? 4 : 2
    if (c === B) return hs & 4 ? 4 : 2
    if (/^T\d/.test(c)) return rows[Number(c.slice(1))] > 0xffff ? 4 : 2
    const [bits, ts] = CODED[c]
    return Math.max(...ts.map((t) => (t < 0 ? 0 : rows[t]))) >= 1 << (16 - bits) ? 4 : 2
  }
  const tables: Record<number, { o: number; size: number; cols: [number, number][] }> = {}
  for (let i = 0; i < 45; i++) if (present(i)) { let x = 0; const cols = SCHEMA[i].map((c): [number, number] => { const n = w(c); x += n; return [x - n, n] }); tables[i] = { o, size: x, cols }; o += x * rows[i] }
  const cell = (t: number, row: number, c: number) => { const q = tables[t]; if (!q || row < 1 || row > rows[t]) throw new RangeError('Bad metadata row'); const [off, n] = q.cols[c]; const at = q.o + (row - 1) * q.size + off; return n === 4 ? r.u32(at) : r.u16(at) }
  const str = (i: number) => (sh && i < sh.n ? r.cstr(sh.o + i, 1024) : '')
  const clen = (at: number): [number, number] => { const x = r.u8(at); return !(x & 0x80) ? [x, 1] : !(x & 0x40) ? [((x & 0x3f) << 8) | r.u8(at + 1), 2] : [((x & 0x1f) << 24) | (r.u8(at + 1) << 16) | (r.u8(at + 2) << 8) | r.u8(at + 3), 4] }
  const blob = (i: number) => { if (!bh) return Buffer.alloc(0); const [n, h] = clen(bh.o + i); return r.slice(bh.o + i + h, n) }
  const user = (i: number) => { const [n, h] = clen(us.o + i); return { value: r.slice(us.o + i + h, Math.max(0, n - 1)).toString('utf16le'), offset: us.o + i + h } }

  const out: DotNet = { runtime, types: [], typeNames: [], userStrings: [], members: new Set(), pinvokes: [], resources: [], references: [] }
  if (us) for (let i = 1; i < us.n; ) { try { const [n, h] = clen(us.o + i); if (n > 1) out.userStrings.push(user(i)); i += n + h } catch { break } }
  const safe = (f: () => void) => { try { f() } catch { /* damaged or deliberately malformed row */ } }
  safe(() => { if (rows[32]) { out.assembly = str(cell(32, 1, 7)); out.version = [1, 2, 3, 4].map((c) => cell(32, 1, c)).join('.') } })
  for (let i = 1; i <= rows[35]; i++) safe(() => { out.references.push(str(cell(35, i, 6))) })
  for (let i = 1; i <= rows[28]; i++) safe(() => { out.pinvokes.push(`${str(cell(26, cell(28, i, 3), 0))}!${str(cell(28, i, 2))}`) })
  const memberName = (i: number) => str(cell(10, i, 1))
  for (let i = 1; i <= Math.min(rows[10], 50000); i++) safe(() => { const p = cell(10, i, 0); out.members.add((p & 7) === 1 ? `${str(cell(1, p >>> 3, 1))}.${memberName(i)}` : memberName(i)) })
  const resBase = resRva ? pe.toOffset(resRva) : undefined
  for (let i = 1; i <= rows[40]; i++) safe(() => { if (cell(40, i, 3) === 0 && resBase !== undefined) { const at = resBase + cell(40, i, 0); out.resources.push({ name: str(cell(40, i, 2)), size: r.u32(at), offset: at + 4 }) } })

  const typeName = (t: number) => { const ns = str(cell(2, t, 2)); return (ns ? ns + '.' : '') + str(cell(2, t, 1)) }
  const range = (t: number, c: number, target: number) => [cell(2, t, c), t < rows[2] ? cell(2, t + 1, c) : rows[target] + 1]
  const rva = new Map<number, number>()
  for (let i = 1; i <= rows[29]; i++) safe(() => { rva.set(cell(29, i, 1), cell(29, i, 0)) })
  const constants = new Map<number, number>()
  for (let i = 1; i <= rows[11]; i++) safe(() => { const p = cell(11, i, 1); if ((p & 3) === 0) constants.set(p >>> 2, i) })
  const isBool = (f: number) => { const sig = blob(cell(4, f, 2)); return sig[0] === 6 && sig[1] === 2 }
  const params = (sig: Buffer): { n: number; ret: boolean } => { let p = 1; if (sig[0] & 0x10) p++; return { n: sig[p] + (sig[0] & 0x20 ? 1 : 0), ret: sig[p + 1] !== 1 } }

  /** Straight-line evaluation of a type initializer. Pure data flow: no IL is ever run. */
  const evaluate = (row: number) => {
    const set = new Map<number, { value: NetValue; offset?: number; computed?: string }>()
    const start = pe.toOffset(cell(6, row, 0)); if (!start) return set
    const h = r.u8(start); let ip: number, end: number
    if ((h & 3) === 2) { ip = start + 1; end = ip + (h >> 2) } else { ip = start + (r.u16(start) >> 12) * 4; end = ip + r.u32(start + 4) }
    interface V { v: NetValue; at?: number; via?: string; hole?: boolean; ref?: number }
    const st: V[] = [], pop = (): V => st.pop() ?? { v: null, hole: true }
    const num = (n: number) => st.push({ v: n })
    const locals = new Map<number, V>()
    const call = (name: string, sig: Buffer, ctor: boolean) => {
      const { n, ret } = params(sig)
      const count = ctor ? n - (sig[0] & 0x20 ? 1 : 0) : n
      const a = Array.from({ length: count }, pop).reverse()
      const at = a.find((x) => x.at !== undefined)?.at, last = a.at(-1)
      const push = (v: NetValue, extra: Partial<V> = {}) => st.push({ v, at, ...extra })
      if (name === 'InitializeArray') { const dst = a[0], src = a[1]?.ref; const x = src && rva.get(src); if (x && Array.isArray(dst.v)) { const f = pe.toOffset(x); const width = (dst as V & { width?: number }).width ?? 1; if (f !== undefined && width === 1) { const arr = dst.v, data = Buffer.from(r.slice(f, arr.length)); for (const s of [...st, ...locals.values()]) if (s.v === arr) s.v = data } } return }
      if (ctor) return push(a.length === 1 && !a[0].hole ? a[0].v : null, { hole: !a.length || a[0].hole, via: name })
      if (!ret) return
      if (name === 'Concat' && a.every((x) => typeof x.v === 'string')) return push(a.map((x) => x.v).join(''))
      if (name === 'GetBytes' && typeof last?.v === 'string') return push(Buffer.from(last.v, 'utf8'))
      if (name === 'GetString' && Buffer.isBuffer(last?.v)) return push(last.v.toString('utf8'))
      if (name === 'FromBase64String' && typeof last?.v === 'string') return push(Buffer.from(last.v, 'base64'))
      if (name === 'Replace' && a.length === 3 && a.every((x) => typeof x.v === 'string')) return push((a[0].v as string).split(a[1].v as string).join(a[2].v as string))
      if (/^(?:ToString|ToInt32|Parse|ToBoolean|ToInteger|Trim)$/.test(name) && last && !last.hole) return push(name === 'ToString' ? String(a[0].v) : a[0].v)
      // Unknown call: keep the literal it consumed and say so.
      const lit = a.find((x) => typeof x.v === 'string')
      push(lit ? lit.v : null, { via: name, hole: !lit })
    }
    for (let guard = 0; ip < end && guard < 200_000; guard++) {
      const at = ip; let op = r.u8(ip++)
      if (op === 0xfe) {
        op = r.u8(ip++)
        if (op <= 5) { pop(); pop(); num(0) } else if (op === 6) { ip += 4; st.push({ v: null, hole: true }) } else if (op === 0x0c) { st.push(locals.get(r.u16(ip)) ?? { v: null, hole: true }); ip += 2 } else if (op === 0x0e) { locals.set(r.u16(ip), pop()); ip += 2 }
        else if ([7, 0x15, 0x16, 0x1c].includes(op)) { ip += 4; if (op === 0x15) pop() } else if ([9, 10, 11, 13].includes(op)) ip += 2; else if (op === 0x12 || op === 0x19) ip += 1
        continue
      }
      if (op >= 0x06 && op <= 0x09) st.push({ ...(locals.get(op - 6) ?? { v: null, hole: true }) })
      else if (op >= 0x0a && op <= 0x0d) locals.set(op - 10, pop())
      else if (op === 0x11) st.push(locals.get(r.u8(ip++)) ?? { v: null, hole: true })
      else if (op === 0x13) locals.set(r.u8(ip++), pop())
      else if (op >= 0x0e && op <= 0x12) { ip++; if (op !== 0x10) st.push({ v: null, hole: true }) }
      else if (op >= 2 && op <= 5) st.push({ v: null, hole: true })
      else if (op === 0x14) st.push({ v: null })
      else if (op === 0x15) num(-1)
      else if (op >= 0x16 && op <= 0x1e) num(op - 0x16)
      else if (op === 0x1f) { num(b.readInt8(ip)); ip++ }
      else if (op === 0x20) { num(r.i32(ip)); ip += 4 }
      else if (op === 0x21) { num(Number(b.readBigInt64LE(ip))); ip += 8 }
      else if (op === 0x22) { num(b.readFloatLE(ip)); ip += 4 }
      else if (op === 0x23) { num(b.readDoubleLE(ip)); ip += 8 }
      else if (op === 0x25) { const t = pop(); st.push(t, t) }
      else if (op === 0x26) pop()
      else if (op === 0x2a) break
      else if (op >= 0x2b && op <= 0x37) { ip++; if (op > 0x2b) { pop(); if (op > 0x2d) pop() } }
      else if (op >= 0x38 && op <= 0x44) { ip += 4; if (op > 0x38) { pop(); if (op > 0x3a) pop() } }
      else if (op === 0x45) { ip += 4 + r.u32(ip) * 4; pop() }
      else if (op === 0x72) { const tk = r.u32(ip); ip += 4; if (us) { const s = user(tk & 0xffffff); st.push({ v: s.value, at: s.offset }) } }
      else if (op === 0x28 || op === 0x6f || op === 0x73) {
        let tk = r.u32(ip); ip += 4
        if (tk >>> 24 === 0x2b) { const m = cell(43, tk & 0xffffff, 0); tk = (m & 1 ? 0x0a000000 : 0x06000000) | (m >>> 1) }
        const i = tk & 0xffffff
        if (tk >>> 24 === 10) call(memberName(i), blob(cell(10, i, 2)), op === 0x73)
        else if (tk >>> 24 === 6) call(str(cell(6, i, 3)), blob(cell(6, i, 4)), op === 0x73)
      }
      else if (op === 0x7e) { const f = r.u32(ip) & 0xffffff; ip += 4; const known = set.get(f); st.push(known ? { v: known.value, at: known.offset, via: known.computed } : { v: null, hole: true }) }
      else if (op === 0x7f) { ip += 4; st.push({ v: null, hole: true }) }
      else if (op === 0x80) {
        const tk = r.u32(ip); ip += 4; const v = pop()
        if (tk >>> 24 === 4) { const f = tk & 0xffffff; let value = v.v; if (typeof value === 'number' && isBool(f)) value = value !== 0; if (!v.hole) set.set(f, { value, offset: v.at, computed: v.via }); else set.set(f, { value: null, computed: v.via ?? 'runtime expression' }) }
      }
      else if (op === 0x7b || op === 0x7c || op === 0x71 || op === 0x74 || op === 0x75 || op === 0x79 || op === 0x8c || op === 0xa5 || op === 0xa3 || op === 0x8f) { ip += 4; if (op === 0x7b || op === 0x7c) { pop(); st.push({ v: null, hole: true }) } else if (op === 0xa3 || op === 0x8f) { pop(); pop(); st.push({ v: null, hole: true }) } }
      else if (op === 0x7d || op === 0x81 || op === 0x70) { ip += 4; pop(); pop() }
      else if (op === 0xa4) { ip += 4; const v = pop(), i = pop(), arr = pop(); if (Array.isArray(arr.v) && typeof i.v === 'number' && i.v >= 0 && i.v < arr.v.length) arr.v[i.v] = v.v }
      else if (op === 0x8d) {
        const tk = r.u32(ip); ip += 4; const n = pop().v
        const elem = tk >>> 24 === 1 ? str(cell(1, tk & 0xffffff, 1)) : ''
        st.push({ v: typeof n === 'number' && n >= 0 && n < 65536 ? new Array(n).fill(null) : null, width: elem === 'Byte' || elem === 'SByte' ? 1 : 4 } as V)
      }
      else if (op >= 0x9b && op <= 0xa2) { const v = pop(), i = pop(), arr = pop(); if (Array.isArray(arr.v) && typeof i.v === 'number' && i.v >= 0 && i.v < arr.v.length) arr.v[i.v] = v.v }
      else if (op === 0xd0) { const tk = r.u32(ip); ip += 4; st.push({ v: null, hole: true, ref: tk >>> 24 === 4 ? tk & 0xffffff : undefined }) }
      else if ((op >= 0x58 && op <= 0x64) || (op >= 0xd6 && op <= 0xdb)) { const y = pop().v, x = pop().v; num(typeof x === 'number' && typeof y === 'number' ? (op === 0x58 ? x + y : op === 0x59 ? x - y : op === 0x5a ? x * y : op === 0x61 ? x ^ y : 0) : 0) }
      else if (op === 0x27 || op === 0x29 || op === 0xc2 || op === 0xc6) ip += 4
      else if (op === 0xdd) ip += 4
      else if (op === 0xde) ip += 1
      else if (op >= 0x46 && op <= 0x50) { pop(); st.push({ v: null, hole: true }) }
      else if (op >= 0x90 && op <= 0x9a) { pop(); pop(); st.push({ v: null, hole: true }) }
      if (ip <= at) break
    }
    // `new byte[] { ... }` written element by element.
    for (const x of set.values()) if (Array.isArray(x.value) && x.value.length > 3 && x.value.every((n) => typeof n === 'number' && n >= 0 && n < 256)) x.value = Buffer.from(x.value as number[])
    return set
  }

  for (let t = 1; t <= Math.min(rows[2], 20000); t++) safe(() => {
    const nm = typeName(t); out.typeNames.push(nm)
    const [m0, m1] = range(t, 5, 6), [f0, f1] = range(t, 4, 4)
    let set: ReturnType<typeof evaluate> = new Map()
    for (let m = m0; m < m1; m++) if (str(cell(6, m, 3)) === '.cctor') safe(() => { set = evaluate(m) })
    const fields: NetField[] = []
    for (let f = f0; f < f1; f++) safe(() => {
      const flags = cell(4, f, 0); if (!(flags & 0x10)) return
      const name2 = str(cell(4, f, 1)), got = set.get(f), k = constants.get(f)
      if (k) { const ty = cell(11, k, 0) & 0xff, v = blob(cell(11, k, 2)); fields.push({ name: name2, assigned: true, value: ty === 0x0e ? v.toString('utf16le') : ty === 2 ? !!v[0] : ty === 8 && v.length >= 4 ? v.readInt32LE(0) : null }) }
      else fields.push({ name: name2, value: got?.value ?? null, offset: got?.offset, assigned: !!got, computed: got?.computed })
    })
    if (fields.length) out.types.push({ name: nm, fields })
  })
  return out
}
