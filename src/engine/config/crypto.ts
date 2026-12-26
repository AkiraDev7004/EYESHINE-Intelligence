import { createDecipheriv, createHash, createHmac, pbkdf2Sync, timingSafeEqual } from 'node:crypto'
import { b64, isPrintable } from '../core/reader'
import { entropy } from '../core/entropy'

export function rc4(key: Uint8Array, data: Uint8Array): Buffer {
  const s = Uint8Array.from({ length: 256 }, (_, i) => i)
  for (let i = 0, j = 0; i < 256; i++) { j = (j + s[i] + key[i % key.length]) & 255; [s[i], s[j]] = [s[j], s[i]] }
  const out = Buffer.alloc(data.length)
  for (let n = 0, i = 0, j = 0; n < data.length; n++) { i = (i + 1) & 255; j = (j + s[i]) & 255; [s[i], s[j]] = [s[j], s[i]]; out[n] = data[n] ^ s[(s[i] + s[j]) & 255] }
  return out
}

/** Layout shared by Quasar and its descendants: HMAC-SHA256(32) | IV(16) | AES-CBC. */
export interface HmacAes { aes: Buffer; auth: Buffer }
export const isHmacBlob = (s: string) => { if ((s.match(/\d/g)?.length ?? 0) < 3 || !/[a-z]/.test(s) || !/[A-Z]/.test(s)) return null; const b = b64(s); return b && b.length >= 64 && (b.length - 48) % 16 === 0 && entropy(b) > 4.8 ? b : null }

export function deriveKeys(master: Buffer, salt: Buffer): HmacAes[] {
  const d = pbkdf2Sync(master, salt, 50000, 96, 'sha1')
  return [32, 16].map((n) => ({ aes: d.subarray(0, n), auth: d.subarray(n, n + 64) }))
}
export function openBlob(b: Buffer, k: HmacAes): Buffer | null {
  if (!timingSafeEqual(createHmac('sha256', k.auth).update(b.subarray(32)).digest(), b.subarray(0, 32))) return null
  try { const c = createDecipheriv(k.aes.length === 32 ? 'aes-256-cbc' : 'aes-128-cbc', k.aes, b.subarray(32, 48)); return Buffer.concat([c.update(b.subarray(48)), c.final()]) } catch { return null }
}

/** XWorm key schedule: MD5 written twice with a one byte overlap. */
export function xwormKey(secret: string) {
  const h = createHash('md5').update(secret, 'utf8').digest(), k = Buffer.alloc(32)
  h.copy(k, 0); h.copy(k, 15); return k
}
export function ecbText(s: string, key: Buffer): string | null {
  const b = b64(s); if (!b || !b.length || b.length % 16) return null
  try { const c = createDecipheriv('aes-256-ecb', key, null); const t = Buffer.concat([c.update(b), c.final()]).toString('utf8'); return isPrintable(t) ? t : null } catch { return null }
}
