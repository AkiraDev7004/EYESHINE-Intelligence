import type { ByteCell } from '../../shared/types'

export function entropy(b: Uint8Array): number {
  if (!b.length) return 0
  const n = new Uint32Array(256)
  for (let i = 0; i < b.length; i++) n[b[i]]++
  let h = 0
  for (const c of n) if (c) { const p = c / b.length; h -= p * Math.log2(p) }
  return Math.max(0, h)
}

export function byteMap(b: Uint8Array, cells = 256): ByteCell[] {
  // Below 16 bytes a cell says nothing about entropy.
  const count = Math.min(cells, Math.max(1, Math.ceil(b.length / 16)))
  const out: ByteCell[] = []
  for (let i = 0; i < count; i++) {
    const s = b.subarray(Math.floor((i * b.length) / count), Math.floor(((i + 1) * b.length) / count))
    let zero = 0, text = 0
    for (let j = 0; j < s.length; j++) {
      const c = s[j]
      if (c === 0) zero++
      else if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13) text++
    }
    const e = entropy(s)
    // Small cells cannot reach 8 bits, so scale against what the cell size allows.
    const max = Math.min(8, Math.log2(Math.max(2, s.length)))
    out.push({
      e: Math.round((e / max) * 800) / 100,
      c: zero > s.length * 0.7 ? 'zero' : text > s.length * 0.8 ? 'text' : e / max > 0.93 ? 'high' : 'code'
    })
  }
  return out
}
