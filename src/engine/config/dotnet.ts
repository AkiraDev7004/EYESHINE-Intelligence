import { X509Certificate } from 'node:crypto'
import type { ConfigBlock, ConfigField } from '../../shared/types'
import { b64, isPrintable } from '../core/reader'
import { entropy } from '../core/entropy'
import type { DotNet, NetField, NetType, NetValue } from '../formats/dotnet'
import { deriveKeys, ecbText, isHmacBlob, openBlob, xwormKey, type HmacAes } from './crypto'
import { decorate, field, roleOf, DISCORD_TOKEN, DISCORD_WEBHOOK } from './tokens'

const INIT = 'Type initializer'
const SALTS: [string, Buffer][] = [
  ['Quasar', Buffer.from('bfeb1e56fbcd973bb219022430a57843003d5644d21e62b9d4f180e7e6c33941', 'hex')],
  ['DcRat', Buffer.from('DcRatByqwqdanchun', 'ascii')], ['VenomRAT', Buffer.from('VenomRATByVenom', 'ascii')]
]
const strs = (t: NetType) => t.fields.filter((f): f is NetField & { value: string } => typeof f.value === 'string' && f.value.length > 0)
const get = (t: NetType, re: RegExp) => t.fields.find((f) => re.test(f.name))
const has = (n: DotNet, re: RegExp) => n.userStrings.some((s) => re.test(s.value)) || n.typeNames.some((s) => re.test(s))

function plain(v: NetValue): ConfigField['value'] {
  if (Buffer.isBuffer(v)) return v.toString('hex')
  if (Array.isArray(v)) return v.map((x, i) => ({ key: String(i), value: plain(x), state: x === null ? 'unknown' : 'extracted', method: INIT, confidence: 'medium' }) as ConfigField)
  return v
}
/** A field exactly as the initializer leaves it, including the ones it never sets. */
function rawField(f: NetField): ConfigField[] {
  if (!f.assigned) return [{ key: f.name, role: roleOf(f.name, null), value: null, state: 'unrecovered', method: 'Assigned at run time', confidence: 'low' }]
  if (f.value === null) return [{ key: f.name, role: roleOf(f.name, null), value: null, state: f.computed ? 'unknown' : 'extracted', method: f.computed ? `Computed by ${f.computed}` : INIT, confidence: f.computed ? 'low' : 'high' }]
  const v = f.value
  const sealed = typeof v === 'string' && ((b64(v)?.length ?? 0) >= 16 && (b64(v)!.length % 16 === 0) && entropy(b64(v)!) > 3.4 && !isPrintable(b64(v)!.toString('latin1')))
  return decorate(field(f.name, plain(v), INIT + (Buffer.isBuffer(v) ? ' (hex bytes)' : ''), f.computed ? 'medium' : 'high', { state: sealed ? 'encrypted' : f.computed ? 'partial' : 'extracted', ...(f.computed ? { method: `Input to ${f.computed}` } : {}) }))
}

function certFields(v: string): ConfigField[] | null {
  const d = b64(v); if (!d || d[0] !== 0x30) return null
  try { const c = new X509Certificate(d), m = 'Certificate parse'; return [['Subject', c.subject], ['Issuer', c.issuer], ['Serial', c.serialNumber], ['Valid from', c.validFrom], ['Valid to', c.validTo], ['SHA-1 thumbprint', c.fingerprint.replace(/:/g, '')], ['DER (Base64)', v]].map(([key, value]) => ({ key, value, state: 'extracted', method: m, confidence: 'high' }) as ConfigField) } catch { return null }
}

export function endpoints(hosts: string[], ports: string[], method: string): ConfigField | undefined {
  const list = hosts.flatMap((h) => { const m = /^(.*):(\d{1,5})$/.exec(h); return m ? [`${m[1]}:${m[2]}`] : ports.length ? ports.map((p) => `${h}:${p}`) : [h] })
  return list.length ? { key: 'C2 endpoints', role: 'C2 address', state: 'extracted', confidence: 'high', method, value: list.map((v, i) => ({ key: String(i), value: v, state: 'extracted', method, confidence: 'high' })) } : undefined
}
const split = (v: unknown) => (typeof v === 'string' || typeof v === 'number' ? String(v).split(/[,;|]/).map((x) => x.trim()).filter((x) => x && x !== 'null') : [])

/** AsyncRAT, DcRat, VenomRAT, Quasar and forks: authenticated, so a decrypt is proof. */
function hmacFamily(n: DotNet): ConfigBlock | undefined {
  const extra: [string, Buffer][] = []
  for (const t of n.types) for (const f of t.fields) if (Buffer.isBuffer(f.value) && f.value.length >= 8 && f.value.length <= 64 && extra.length < 6 && !SALTS.some(([, s]) => s.equals(f.value as Buffer))) extra.push(['', f.value])
  let budget = 160 // key derivations; each costs tens of milliseconds by design
  for (const t of n.types) {
    const s = strs(t), blobs = s.filter((f) => isHmacBlob(f.value))
    if (blobs.length < 2) continue
    const cands = s.filter((f) => !blobs.includes(f)).sort((a, b) => Number(/key/i.test(b.name)) - Number(/key/i.test(a.name))).slice(0, 10)
      .flatMap((f) => { const d = b64(f.value); return d && isPrintable(d.toString('latin1')) ? [Buffer.from(d.toString('utf8')), Buffer.from(f.value)] : [Buffer.from(f.value)] })
    let hit: { k: HmacAes; salt: string; custom: boolean } | undefined
    const probe = isHmacBlob(blobs[0].value)!
    search: for (const c of cands) for (const [name, salt] of [...SALTS, ...extra]) if (budget-- > 0) for (const k of deriveKeys(c, salt)) if (openBlob(probe, k)) { hit = { k, salt: name, custom: !name }; break search }
    if (!hit) continue
    const isQuasar = !!get(t, /^(?:RECONNECTDELAY|ENCRYPTIONKEY|SUBDIRECTORY|LOGDIRECTORYNAME)$/i) || has(n, /\bQuasar\b/i)
    const family = hit.salt === 'DcRat' ? 'DcRat' : hit.salt === 'VenomRAT' ? 'VenomRAT' : isQuasar ? 'Quasar RAT' : 'AsyncRAT'
    const named = isQuasar || !!get(t, /^(?:Hosts|MTX|Pastebin|Serversignature)$/i) || has(n, /AsyncClient|AsyncRAT|DcRat|Venom/i)
    const method = `AES-${hit.k.aes.length * 8}-CBC, HMAC verified`
    const plainOf = new Map<string, string>()
    const fields = t.fields.flatMap((f): ConfigField[] => {
      const blob = typeof f.value === 'string' ? isHmacBlob(f.value) : null
      const open = blob && openBlob(blob, hit!.k)
      if (!open) return rawField(f)
      const text = open.toString('utf8'), ok = isPrintable(text), v = ok ? text : open.toString('hex')
      plainOf.set(f.name.toLowerCase(), v)
      const cert = /cert/i.test(f.name) || v.length > 400 ? certFields(v) : null
      return decorate(field(f.name, cert ?? v, method, 'high', { raw: f.value as string, role: roleOf(f.name, v) }))
    })
    const c2 = endpoints(split(plainOf.get('hosts') ?? get(t, /^hosts$/i)?.value), split(plainOf.get('ports') ?? get(t, /^ports$/i)?.value), 'Hosts × ports')
    fields.push(field('Encryption', [['Cipher', `AES-${hit.k.aes.length * 8}-CBC`], ['Authentication', 'HMAC-SHA256'], ['Derivation', 'PBKDF2-HMAC-SHA1, 50000 rounds'], ['Salt', hit.custom ? 'custom (from sample)' : `${hit.salt} constant`], ['Derived AES key', hit.k.aes.toString('hex')], ['Derived HMAC key', hit.k.auth.toString('hex')]].map(([k, v]) => field(k, v, 'Derived from sample', 'high', { role: undefined })), 'Derived from sample', 'high'))
    return { family: named ? family : `${family} lineage`, identified: true, type: 'Remote access trojan', method, confidence: named ? 'high' : 'medium', fields: c2 ? [c2, ...fields] : fields }
  }
  return undefined
}

function xworm(n: DotNet): ConfigBlock | undefined {
  for (const t of n.types) {
    const s = strs(t); if (s.length < 4) continue
    const sealed = s.filter((f) => { const b = b64(f.value); return b && b.length && b.length % 16 === 0 })
    if (sealed.length < 3) continue
    const cands = s.filter((f) => !sealed.includes(f) || /mutex/i.test(f.name)).sort((a, b) => Number(/mutex/i.test(b.name)) - Number(/mutex/i.test(a.name)))
    for (const c of cands) {
      const key = xwormKey(c.value), open = new Map(sealed.map((f) => [f.name, ecbText(f.value, key)]).filter((x): x is [string, string] => x[1] !== null))
      if (open.size < 3 || open.size < sealed.length * 0.6) continue
      const method = `AES-256-ECB, key from ${c.name}`
      const fields = t.fields.flatMap((f): ConfigField[] => open.has(f.name) ? decorate(field(f.name, open.get(f.name)!, method, 'high', { raw: f.value as string })) : rawField(f))
      const val = (re: RegExp) => { const f = get(t, re); return f && (open.get(f.name) ?? f.value) }
      const c2 = endpoints(split(val(/^hosts?$/i)), split(val(/^ports?$/i)), 'Hosts × port')
      fields.push(field('Encryption', [field('Cipher', 'AES-256-ECB', 'Derived from sample', 'high'), field('Derived key', key.toString('hex'), 'Derived from sample', 'high', { role: undefined })], 'Derived from sample', 'high'))
      const named = !!get(t, /^(?:Groub|USBNM|SPL)$/i) || has(n, /XWorm/i)
      return { family: named ? 'XWorm' : 'XWorm lineage', identified: true, type: 'Remote access trojan', method, confidence: named ? 'high' : 'medium', fields: c2 ? [c2, ...fields] : fields }
    }
  }
  return undefined
}

function njrat(n: DotNet): ConfigBlock | undefined {
  for (const t of n.types) {
    const names = new Set(t.fields.map((f) => f.name.toUpperCase()))
    if (!['H', 'P', 'VN', 'VR', 'Y'].every((x) => names.has(x)) || !['H', 'P'].every((x) => strs(t).some((f) => f.name.toUpperCase() === x))) continue
    const label: Record<string, string> = { H: 'C2 address', P: 'C2 port', VN: 'Campaign', VR: 'Build', Y: 'Protocol delimiter', RG: 'Startup entry', EXE: 'Install file name', DR: 'Install location', BD: 'Protection', IDR: 'Persistence', ISF: 'Persistence', ISU: 'Persistence' }
    const fields = t.fields.flatMap((f): ConfigField[] => {
      const u = f.name.toUpperCase()
      if (u === 'VN' && typeof f.value === 'string') { const d = b64(f.value)?.toString('utf8'); if (d && isPrintable(d)) return [field(f.name, d, 'Base64', 'high', { raw: f.value, role: label.VN })] }
      return rawField(f).map((x) => ({ ...x, role: label[u] ?? x.role }))
    })
    const v = (k: string) => t.fields.find((f) => f.name.toUpperCase() === k)?.value
    const c2 = endpoints(split(v('H')), split(v('P')), 'H × P')
    const strong = has(n, /netsh firewall add allowedprogram|SEE_MASK_NOZONECHECKS|\|'\|'\|/)
    return { family: 'njRAT', identified: true, type: 'Remote access trojan', method: 'Settings layout match', confidence: strong ? 'high' : 'medium', fields: c2 ? [c2, ...fields] : fields }
  }
  return undefined
}

const isNoise = (t: string) => /^(?:<|System\.|Microsoft\.|Newtonsoft\.|Costura)|\.(?:Properties\.Resources|My\.Resources)|PrivateImplementationDetails|__StaticArray/.test(t)

function discordNet(n: DotNet): ConfigBlock | undefined {
  for (const t of n.types) {
    if (isNoise(t.name)) continue
    const cred = strs(t).find((f) => new RegExp(DISCORD_TOKEN.source).test(f.value) || new RegExp(DISCORD_WEBHOOK.source, 'i').test(f.value))
    const layout = get(t, /^bot_?token$/i) && get(t, /^(?:guild|server)_?id$/i)
    if (!cred && !layout) continue
    const rat = has(n, /^!(?:shell|screenshot|keylog|uacbypass|getdiscordinfo|dumpkeys|password|critproc|webcampic)/i) || has(n, /Discord.?RAT/i)
    return { family: rat ? 'Discord RAT' : 'Discord client', identified: rat, type: rat ? 'Remote access trojan' : 'Discord-connected program', method: 'Type initializer', confidence: rat ? 'high' : 'medium', fields: t.fields.flatMap(rawField) }
  }
  return undefined
}

/** Roles that make an unrecognized settings class worth showing. */
const TELLING = new Set(['C2 address', 'C2 port', 'Mutex', 'Campaign', 'Discord server ID', 'Discord channel ID', 'Discord bot token', 'Discord webhook', 'Telegram bot token', 'Telegram chat ID', 'Startup entry', 'Webhook', 'Install file name', 'Wallet address'])

function generic(n: DotNet): ConfigBlock[] {
  return n.types.filter((t) => !isNoise(t.name) && /(?:settings?|config|configuration|stub|params|globals?)$/i.test(t.name) && strs(t).length >= 2 && t.fields.some((f) => TELLING.has(roleOf(f.name, f.value) ?? ''))).slice(0, 6)
    .map((t) => ({ family: t.name, identified: false, type: 'Unrecognized settings class', method: 'Type initializer', confidence: 'low' as const, fields: t.fields.flatMap(rawField) }))
}

export function dotnetConfigs(n: DotNet): ConfigBlock[] {
  const known = [hmacFamily, xworm, njrat, discordNet].map((f) => f(n)).filter((x): x is ConfigBlock => !!x)
  return known.length ? known : generic(n)
}
