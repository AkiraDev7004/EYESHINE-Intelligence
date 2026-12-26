import { X509Certificate, createHash, verify as cryptoVerify, constants } from 'node:crypto'
import * as tls from 'node:tls'
import type { CertificateInfo, SignatureInfo } from '../../shared/types'
import type { Pe } from './pe'

export interface Der { tag: number; start: number; head: number; end: number; buf: Buffer }
export function der(buf: Buffer, o = 0): Der {
  const tag = buf[o]
  let len = buf[o + 1], head = o + 2
  if (len === undefined) throw new Error('Truncated ASN.1')
  if (len & 0x80) { const n = len & 0x7f; if (!n || n > 4) throw new Error('Unsupported ASN.1 length'); len = buf.readUIntBE(head, n); head += n }
  if (head + len > buf.length) throw new Error('Truncated ASN.1')
  return { tag, start: o, head, end: head + len, buf }
}
export function kids(n: Der): Der[] { const out: Der[] = []; let o = n.head; while (o < n.end) { const k = der(n.buf, o); out.push(k); o = k.end } return out }
const body = (n: Der) => n.buf.subarray(n.head, n.end)
const full = (n: Der) => n.buf.subarray(n.start, n.end)
export function oid(n: Der): string {
  const b = body(n), out = [Math.min(2, Math.floor(b[0] / 40)), 0]; out[1] = b[0] - out[0] * 40
  let v = 0; for (const x of b.subarray(1)) { v = v * 128 + (x & 0x7f); if (!(x & 0x80)) { out.push(v); v = 0 } }
  return out.join('.')
}
const HASH: Record<string, string> = { '1.3.14.3.2.26': 'sha1', '2.16.840.1.101.3.4.2.1': 'sha256', '2.16.840.1.101.3.4.2.2': 'sha384', '2.16.840.1.101.3.4.2.3': 'sha512', '1.2.840.113549.2.5': 'md5' }

export function authentihash(b: Buffer, pe: Pe, alg: string) {
  const h = createHash(alg), sec = pe.dirOffset + 32, cert = pe.dirs[4]
  h.update(b.subarray(0, pe.checksumOffset)); h.update(b.subarray(pe.checksumOffset + 4, sec))
  const end = cert?.rva && cert.rva < b.length ? cert.rva : b.length
  h.update(b.subarray(sec + 8, end))
  if (cert?.rva && cert.rva + cert.size < b.length) h.update(b.subarray(cert.rva + cert.size))
  return h.digest()
}

const name = (dn: string) => /(?:^|\n)CN=([^\n]+)/.exec(dn)?.[1] ?? dn.split('\n').join(', ')
export const describeCert = (c: X509Certificate): CertificateInfo => ({ subject: name(c.subject ?? ''), issuer: name(c.issuer ?? ''), serial: c.serialNumber, validFrom: new Date(c.validFrom).toISOString(), validTo: new Date(c.validTo).toISOString(), thumbprint: c.fingerprint.replace(/:/g, '') })

/**
 * Microsoft's own code signing roots by SHA-256. Windows installs roots on first use, so a
 * fresh system lacks some of these although it trusts them.
 */
const PINNED = new Set([
  'CACA93B9D23D2B6FA76E8B8471931E0DF3EC6F63AF3CDBB936C41954A1872326', // ECC Product Root 2018
  '5367F20C7ADE0E2BCA790915056D086B720C33C1FA2A2661ACF787E3292E1270', // Identity Verification Root 2020
  'DF545BF919A2439C36983B54CDFC903DFA4F37D3996D8D84B4C31EEC6F3C163E', // Root 2010
  '847DF6A78497943F27FC72EB93F9A637320A02B561D0A91B09E87A7807ED7C61' // Root 2011
])
let roots: X509Certificate[] | undefined
let extraRoots: string[] = []
/** DER certificates (Base64) from the operating system's own store. */
export function useRoots(der64: string[]) { extraRoots = der64; roots = undefined }
function trustRoots() {
  if (roots) return roots
  const pem = new Set<string>(tls.rootCertificates)
  try { for (const c of (tls as unknown as { getCACertificates(t: string): string[] }).getCACertificates('system')) pem.add(c) } catch { /* older runtime */ }
  return (roots = [...pem, ...extraRoots.map((r) => Buffer.from(r, 'base64'))].flatMap((p) => { try { return [new X509Certificate(p)] } catch { return [] } }))
}

export function verifyPeSignature(b: Buffer, pe: Pe): SignatureInfo {
  const d = pe.dirs[4]
  if (!d?.rva || !d.size) return { status: 'unsigned', summary: 'No embedded signature', certificates: [] }
  try {
    if (d.rva + 8 > b.length) throw new Error('Certificate table lies outside the file')
    const len = b.readUInt32LE(d.rva)
    if (b.readUInt16LE(d.rva + 6) !== 2) throw new Error('Unsupported certificate type')
    return verifyPkcs7(b.subarray(d.rva + 8, Math.min(b.length, d.rva + len)), (alg) => authentihash(b, pe, alg))
  } catch (e) { return { status: 'invalid', summary: `Unreadable signature: ${(e as Error).message}`, certificates: [] } }
}

export function verifyPkcs7(p7: Buffer, contentHash: (alg: string) => Buffer): SignatureInfo {
  const sd = kids(kids(kids(der(p7))[1])[0])
  const encap = kids(sd[2])
  const certs = (sd.find((x) => x.tag === 0xa0) ? kids(sd.find((x) => x.tag === 0xa0)!) : []).flatMap((c) => { try { return [new X509Certificate(full(c))] } catch { return [] } })
  const certificates = certs.map(describeCert)
  const fail = (summary: string, extra: Partial<SignatureInfo> = {}): SignatureInfo => ({ status: 'invalid', summary, certificates, ...extra })

  const spc = kids(encap[1])[0]
  const di = kids(kids(spc)[1])
  const alg = HASH[oid(kids(di[0])[0])]
  if (!alg) return fail('Unknown digest algorithm')
  const si = kids(kids(sd[sd.length - 1])[0])
  const [issuer, serial] = kids(si[1])
  const leaf = certs.find((c) => { const tbs = kids(kids(der(c.raw))[0]); const i = tbs[0].tag === 0xa0 ? 1 : 0; return body(tbs[i]).equals(body(serial)) && full(tbs[i + 2]).equals(full(issuer)) })
  const base = { digestAlgorithm: alg.toUpperCase(), signer: leaf ? name(leaf.subject) : undefined }
  if (!body(di[1]).equals(contentHash(alg))) return fail('File was modified after signing', base)
  if (!leaf) return fail('Signer certificate missing', base)

  const sHash = HASH[oid(kids(si[2])[0])] ?? 'sha256'
  const attrs = si.find((x) => x.tag === 0xa0)
  if (!attrs) return fail('Signed attributes missing', base)
  const md = kids(attrs).map(kids).find((a) => oid(a[0]) === '1.2.840.113549.1.9.4')
  if (!md || !body(kids(md[1])[0]).equals(createHash(sHash).update(body(spc)).digest())) return fail('Signed digest does not match', base)
  const signed = Buffer.from(full(attrs)); signed[0] = 0x31
  const sig = si.filter((x) => x.tag === 0x04).at(-1)!
  const key = leaf.publicKey
  const good = cryptoVerify(sHash, signed, key.asymmetricKeyType === 'rsa' ? { key, padding: constants.RSA_PKCS1_PADDING } : key, body(sig))
  if (!good) return fail('Signature does not verify', base)

  const un = si.find((x) => x.tag === 0xa1)
  const timestamp = un ? findTime(un) : undefined
  let cur = leaf, trusted = false
  for (let i = 0; i < 8 && !trusted; i++) {
    if (PINNED.has(cur.fingerprint256.replace(/:/g, '')) || trustRoots().some((r) => r.fingerprint256 === cur.fingerprint256 || (cur.checkIssued(r) && safe(() => cur.verify(r.publicKey))))) { trusted = true; break }
    const up = certs.find((c) => c !== cur && c.ca && cur.checkIssued(c) && safe(() => cur.verify(c.publicKey)))
    if (!up) break
    cur = up
  }
  const eku = leaf.keyUsage ?? []
  const when = timestamp ? new Date(timestamp) : new Date()
  const inDate = when >= new Date(leaf.validFrom) && when <= new Date(leaf.validTo)
  const all = { ...base, timestamp, certificates }
  if (!trusted) return { status: 'untrusted', summary: leaf.checkIssued(leaf) ? 'Self-signed certificate' : 'Chain does not reach a root trusted on this PC', ...all }
  if (eku.length && !eku.includes('1.3.6.1.5.5.7.3.3')) return { status: 'untrusted', summary: 'Certificate is not issued for code signing', ...all }
  if (!inDate) return { status: 'untrusted', summary: 'Certificate expired without a covering timestamp', ...all }
  return { status: 'valid', summary: 'Intact, chains to a trusted root', ...all }
}
const safe = (f: () => boolean) => { try { return f() } catch { return false } }

/** The claimed signing time. The timestamp authority's own signature is not checked. */
function findTime(n: Der): string | undefined {
  let found: string | undefined
  const walk = (x: Der, depth: number) => {
    if (found || depth > 24) return
    if (x.tag === 0x30) {
      const k = safeKids(x)
      if (k[0]?.tag === 0x06) {
        const id = oid(k[0])
        if (id === '1.2.840.113549.1.9.5' && k[1]) { found = asTime(safeKids(k[1])[0]); return }
        // TSTInfo is wrapped in an OCTET STRING.
        if (id === '1.2.840.113549.1.9.16.1.4' && k[1]) {
          const oct = safeKids(k[1])[0]
          if (oct?.tag === 0x04) { const t = safeKids(der(body(oct))).find((y) => y.tag === 0x18); if (t) { found = asTime(t); return } }
        }
      }
    }
    if (x.tag & 0x20) for (const k of safeKids(x)) walk(k, depth + 1)
  }
  try { walk(n, 0) } catch { /* no usable time */ }
  return found
}
const safeKids = (n: Der) => { try { return kids(n) } catch { return [] } }
function asTime(n?: Der) {
  if (!n) return undefined
  let s = body(n).toString('latin1')
  if (n.tag === 0x17) s = (Number(s.slice(0, 2)) >= 50 ? '19' : '20') + s
  const m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)/.exec(s)
  return m ? `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}.000Z` : undefined
}
