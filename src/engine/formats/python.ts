import { inflateSync } from 'node:zlib'

export interface PyEntry { name: string; type: string; data: Buffer }
const MAGIC = Buffer.from('4d45490c0b0a0b0e', 'hex')

/** Reads the PyInstaller table of contents and inflates its members. */
export function unpackPyInstaller(b: Buffer): { python: number; entries: PyEntry[] } | undefined {
  const at = b.lastIndexOf(MAGIC)
  if (at < 0 || at + 24 > b.length) return undefined
  const pkg = b.readUInt32BE(at + 8), toc = b.readUInt32BE(at + 12), tocLen = b.readUInt32BE(at + 16), python = b.readUInt32BE(at + 20)
  // 2.1+ appends the 64-byte library name to the cookie.
  const start = [at + 88 - pkg, at + 24 - pkg].find((s) => { const o = s + toc; if (s < 0 || o + 18 > b.length) return false; const n = b.readUInt32BE(o); return n >= 18 && n < 4096 && b.readUInt8(o + 16) <= 1 && /[a-zA-Z]/.test(String.fromCharCode(b[o + 17])) })
  if (start === undefined) return undefined
  const entries: PyEntry[] = []
  let total = 0
  for (let o = start + toc; o + 18 <= start + toc + tocLen && o + 18 <= b.length; ) {
    const n = b.readUInt32BE(o); if (n < 18) break
    const pos = start + b.readUInt32BE(o + 4), clen = b.readUInt32BE(o + 8), packed = b[o + 16], type = String.fromCharCode(b[o + 17])
    const name = b.toString('utf8', o + 18, o + n).replace(/\0.*$/s, '')
    const raw = b.subarray(pos, pos + clen)
    // Only scripts and modules matter here; bundled DLLs would just waste memory.
    if ('sSmMo'.includes(type) && total < 128 << 20) { try { const data = packed ? inflateSync(raw, { maxOutputLength: 64 << 20 }) : raw; total += data.length; entries.push({ name, type, data }) } catch { entries.push({ name, type, data: Buffer.alloc(0) }) } }
    else entries.push({ name, type, data: Buffer.alloc(0) })
    o += n
  }
  return { python, entries }
}

export type PyValue = string | number | boolean | null | Buffer | PyValue[] | PyCode | { ref: number }
export interface PyCode { code: Buffer; consts: PyValue[]; names: string[]; name: string }
export const isCode = (v: PyValue): v is PyCode => !!v && typeof v === 'object' && !Array.isArray(v) && 'consts' in v

/** Minimal marshal reader. `python` is e.g. 310 for 3.10. */
export function unmarshal(b: Buffer, python: number): PyValue {
  let o = 0, depth = 0
  const refs: PyValue[] = []
  const need = (n: number) => { if (n < 0 || o + n > b.length) throw new Error('Truncated bytecode'); o += n; return o - n }
  const i32 = () => b.readInt32LE(need(4))
  const read = (): PyValue => {
    if (++depth > 400) throw new Error('Bytecode nested too deeply')
    const t = b[need(1)], flag = t & 0x80, c = String.fromCharCode(t & 0x7f)
    let slot = -1
    if (flag) { slot = refs.length; refs.push(null) }
    const text = (n: number, enc: BufferEncoding) => { const s = need(n); return b.toString(enc, s, s + n) }
    const seq = (n: number) => { if (n < 0 || n > b.length) throw new Error('Bad length'); const a: PyValue[] = []; for (let i = 0; i < n; i++) a.push(read()); return a }
    let v: PyValue
    switch (c) {
      case 'N': case '0': case 'S': case '.': v = null; break
      case 'T': v = true; break
      case 'F': v = false; break
      case 'i': v = i32(); break
      case 'I': v = Number(b.readBigInt64LE(need(8))); break
      case 'l': { const n = i32(); let big = 0n; for (let i = 0; i < Math.abs(n); i++) big += BigInt(b.readUInt16LE(need(2))) << BigInt(15 * i); if (n < 0) big = -big; v = Number.isSafeInteger(Number(big)) ? Number(big) : big.toString(); break }
      case 'g': v = b.readDoubleLE(need(8)); break
      case 'y': need(16); v = null; break
      case 'f': v = Number(text(b[need(1)], 'latin1')); break
      case 's': { const n = i32(), s = need(n); v = b.subarray(s, s + n); break }
      case 'a': case 'A': v = text(i32(), 'latin1'); break
      case 'z': case 'Z': v = text(b[need(1)], 'latin1'); break
      case 'u': case 't': v = text(i32(), 'utf8'); break
      case ')': v = seq(b[need(1)]); break
      case '(': case '[': case '<': case '>': v = seq(i32()); break
      case '{': { const a: PyValue[] = []; while (b[o] !== 0x30) a.push([read(), read()]); o++; v = a; break }
      case 'r': { const i = i32(); v = refs[i] ?? { ref: i }; break }
      case 'c': {
        i32(); if (python >= 308) i32(); i32(); if (python < 311) i32(); i32(); i32()
        const code = read() as Buffer, consts = read() as PyValue[], names = read() as string[]
        let name: string
        if (python >= 311) { read(); read(); read(); name = String(read()); read(); i32(); read(); read() }
        else { read(); read(); read(); read(); name = String(read()); i32(); read() }
        v = { code, consts, names, name }; break
      }
      default: throw new Error(`Unknown marshal type ${JSON.stringify(c)}`)
    }
    if (slot >= 0) refs[slot] = v
    depth--
    return v
  }
  return read()
}

export function pyStrings(v: PyValue, out: string[] = []): string[] {
  if (typeof v === 'string') out.push(v)
  else if (Buffer.isBuffer(v)) { const s = v.toString('latin1'); if (/^[\x20-\x7e\s]{4,}$/.test(s)) out.push(s) }
  else if (Array.isArray(v)) for (const x of v) pyStrings(x, out)
  else if (v && isCode(v)) { pyStrings(v.consts, out); }
  return out
}

/**
 * `NAME = constant` pairs from bytecode. Opcode numbers are stable from 3.6 to 3.12;
 * later versions renumber them, so callers must fall back to constants only.
 */
export function pyAssignments(v: PyValue, python: number, out: { name: string; value: PyValue; scope: string }[] = []) {
  if (!v || !isCode(v)) return out
  if (python >= 306 && python <= 312) {
    let ext = 0, last: PyValue | undefined
    for (let i = 0; i + 1 < v.code.length; i += 2) {
      const op = v.code[i], arg = v.code[i + 1] | ext
      ext = 0
      if (op === 144) { ext = arg << 8; continue }
      if (op === 100) { last = v.consts[arg]; continue }
      if ((op === 90 || op === 97) && last !== undefined && !isCode(last)) out.push({ name: v.names[arg], value: last, scope: v.name })
      if (op !== 0) last = undefined
    }
  }
  for (const c of v.consts) if (c && isCode(c)) pyAssignments(c, python, out)
  return out
}
