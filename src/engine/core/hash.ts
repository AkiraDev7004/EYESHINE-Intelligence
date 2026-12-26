import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'

export const digest = (alg: string, b: Uint8Array) => createHash(alg).update(b).digest('hex')

export async function hashFile(path: string, size: number, onProgress: (p: number) => void) {
  const h = ['sha256', 'sha1', 'md5'].map((a) => createHash(a))
  let seen = 0
  for await (const chunk of createReadStream(path, { highWaterMark: 1 << 20 })) {
    for (const x of h) x.update(chunk)
    seen += chunk.length
    onProgress(size ? seen / size : 1)
  }
  const [sha256, sha1, md5] = h.map((x) => x.digest('hex'))
  return { sha256, sha1, md5 }
}
