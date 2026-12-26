/** Bounds-checked little-endian reader. Hostile files lie about their offsets. */
export class Reader {
  constructor(readonly buf: Buffer) {}
  get length() { return this.buf.length }
  has(o: number, n: number) { return Number.isInteger(o) && o >= 0 && n >= 0 && o + n <= this.buf.length }
  private need(o: number, n: number) { if (!this.has(o, n)) throw new RangeError(`Read past end of data at 0x${o.toString(16)}`) }
  u8(o: number) { this.need(o, 1); return this.buf[o] }
  u16(o: number) { this.need(o, 2); return this.buf.readUInt16LE(o) }
  u32(o: number) { this.need(o, 4); return this.buf.readUInt32LE(o) }
  i32(o: number) { this.need(o, 4); return this.buf.readInt32LE(o) }
  u64(o: number) { this.need(o, 8); return Number(this.buf.readBigUInt64LE(o)) }
  slice(o: number, n: number) { this.need(o, n); return this.buf.subarray(o, o + n) }
  cstr(o: number, max = 1024) {
    this.need(o, 0)
    let e = o
    const lim = Math.min(this.buf.length, o + max)
    while (e < lim && this.buf[e]) e++
    return this.buf.toString('utf8', o, e)
  }
}

export const hex = (n: number) => '0x' + n.toString(16).toUpperCase()

/** Runs an optional parser; damage is reported, never fatal. */
export function attempt<T>(label: string, warnings: string[], fn: () => T): T | undefined {
  try { return fn() } catch (e) {
    warnings.push(`${label}: ${e instanceof Error ? e.message : String(e)}`)
    return undefined
  }
}

export function isPrintable(s: string) {
  if (!s.length) return true
  let bad = 0
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c === 0xfffd || (c < 32 && c !== 9 && c !== 10 && c !== 13)) bad++
  }
  return bad === 0
}

export function b64(s: string): Buffer | null {
  const t = s.trim()
  if (t.length < 4 || t.length % 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(t)) return null
  return Buffer.from(t, 'base64')
}
