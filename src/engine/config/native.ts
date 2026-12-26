import type { ConfigBlock, ConfigField } from '../../shared/types'
import type { Pe } from '../formats/pe'
import { rc4 } from './crypto'
import { endpoints } from './dotnet'
import { hex } from '../core/reader'

const REMCOS: Record<number, string> = {
  0: 'Hosts:Port:Password', 1: 'Assigned name', 2: 'Connect interval', 3: 'Install flag', 4: 'Setup HKCU\\Run', 5: 'Setup HKLM\\Run', 6: 'Setup HKLM\\Explorer\\Run', 7: 'Setup HKLM\\Winlogon\\Shell', 8: 'Setup HKLM\\Winlogon\\Userinit', 9: 'Install path', 10: 'Copy file', 11: 'Startup value', 12: 'Hide file', 14: 'Mutex', 15: 'Keylog flag', 16: 'Keylog path', 17: 'Keylog file', 18: 'Keylog crypt', 19: 'Hide keylog file', 20: 'Screenshot flag', 21: 'Screenshot time', 22: 'Take Screenshot option', 23: 'Take screenshot title', 24: 'Take screenshot time', 25: 'Screenshot path', 26: 'Screenshot file', 27: 'Screenshot crypt', 28: 'Mouse option', 30: 'Delete file', 36: 'Audio record time', 37: 'Audio path', 38: 'Audio folder', 48: 'Copy folder', 49: 'Keylog folder'
}
const ROLE: Record<number, string> = { 0: 'C2 address', 1: 'Campaign', 2: 'Timing', 10: 'Install file name', 11: 'Startup entry', 14: 'Mutex', 17: 'Keylogger', 48: 'Install location', 49: 'Keylogger' }

export function remcos(b: Buffer, pe: Pe): ConfigBlock | undefined {
  const r = pe.resources.find((x) => x.type === 'RCDATA' && x.name.toUpperCase() === 'SETTINGS')
  if (!r || r.size < 8) return undefined
  const d = b.subarray(r.offset, r.offset + r.size), n = d[0]
  if (!n || n + 2 > d.length) return undefined
  const key = d.subarray(1, 1 + n), text = rc4(key, d.subarray(1 + n)).toString('latin1')
  const sep = ['|\x1e\x1e\x1f|', '\x7c\x1f\x1e\x1e\x7c', '@@'].find((s) => text.split(s).length > 10)
  if (!sep) return { family: 'Remcos', identified: true, type: 'Remote access trojan', method: 'Resource name only', confidence: 'low', fields: [{ key: 'SETTINGS', value: d.toString('hex'), state: 'encrypted', method: `RCDATA at ${hex(r.offset)}`, confidence: 'medium' }] }
  const method = 'RC4, SETTINGS resource'
  const parts = text.split(sep)
  const flag = (s: string) => (s === '\x01' ? true : s === '\x00' ? false : undefined)
  const wide = (s: string) => (s.length > 2 && s.length % 2 === 0 && [...s].every((c, i) => i % 2 === 0 || c === '\0') ? Buffer.from(s, 'latin1').toString('utf16le') : s).replace(/\0+$/, '')
  const hosts = parts[0].split(/\x1e|\|/).filter(Boolean)
  const fields: ConfigField[] = parts.flatMap((p, i): ConfigField[] => {
    if (i === 0) return hosts.map((h, j) => { const m = /^(.*?):(\d+)(?::(.*))?$/s.exec(h); return { key: hosts.length > 1 ? `${REMCOS[0]} [${j}]` : REMCOS[0], role: ROLE[0], state: m ? 'extracted' : 'partial', method, confidence: 'high', value: m ? [['Host', m[1]], ['Port', m[2]], ['Password', m[3] ?? '']].map(([key2, value]) => ({ key: key2, value: value as string, state: 'extracted' as const, method, confidence: 'high' as const })) : h } })
    const known = REMCOS[i], f = flag(p), v = f ?? wide(p), clean = typeof v === 'boolean' || !/[\x00-\x08\x0e-\x1f\x7f-\x9f]/.test(v)
    return [{ key: known ?? `Field ${i}`, role: ROLE[i], value: clean ? v : Buffer.from(p, 'latin1').toString('hex'), state: known && clean ? 'extracted' : 'unknown', method: known ? `${method}, index ${i}` : `${method}, unmapped index ${i}`, confidence: known ? 'medium' : 'low' }]
  })
  fields.push({ key: 'RC4 key', role: 'Encryption', value: key.toString('hex'), state: 'extracted', method: 'SETTINGS resource', confidence: 'high' })
  const c2 = endpoints(hosts.map((h) => h.split(':').slice(0, 2).join(':')), [], method)
  return { family: 'Remcos', identified: true, type: 'Remote access trojan', method, confidence: 'high', fields: c2 ? [c2, ...fields] : fields }
}

const BEACON: Record<number, string> = {
  1: 'BeaconType', 2: 'Port', 3: 'SleepTime', 4: 'MaxGetSize', 5: 'Jitter', 6: 'MaxDNS', 7: 'PublicKey', 8: 'C2Server', 9: 'UserAgent', 10: 'HttpPostUri', 11: 'Malleable_C2_Instructions', 12: 'HttpGet_Metadata', 13: 'HttpPost_Metadata', 14: 'SpawnTo', 15: 'PipeName', 16: 'KillDate_Year', 17: 'KillDate_Month', 18: 'KillDate_Day', 19: 'DNS_Idle', 20: 'DNS_Sleep', 21: 'SSH_Host', 22: 'SSH_Port', 23: 'SSH_Username', 24: 'SSH_Password_Plaintext', 25: 'SSH_Password_Pubkey', 26: 'HttpGet_Verb', 27: 'HttpPost_Verb', 28: 'HttpPostChunk', 29: 'Spawnto_x86', 30: 'Spawnto_x64', 31: 'CryptoScheme', 32: 'Proxy_Config', 33: 'Proxy_User', 34: 'Proxy_Password', 35: 'Proxy_Behavior', 37: 'Watermark', 38: 'bStageCleanup', 39: 'bCFGCaution', 40: 'KillDate', 43: 'bProcInject_StartRWX', 44: 'bProcInject_UseRWX', 45: 'bProcInject_MinAllocSize', 46: 'ProcInject_PrependAppend_x86', 47: 'ProcInject_PrependAppend_x64', 51: 'ProcInject_Execute', 52: 'ProcInject_AllocationMethod', 53: 'ProcInject_Stub', 54: 'Host_Header'
}
export function beacon(b: Buffer): ConfigBlock | undefined {
  for (const key of [0x69, 0x2e, 0x00]) {
    // id=1 type=short len=2 value, then id=2 type=short len=2
    const pat = Buffer.from([0, 1, 0, 1, 0, 2]).map((x) => x ^ key), next = Buffer.from([0, 2, 0, 1, 0, 2]).map((x) => x ^ key)
    for (let at = b.indexOf(pat); at >= 0; at = b.indexOf(pat, at + 1)) {
      if (!b.subarray(at + 8, at + 14).equals(next)) continue
      const d = Buffer.from(b.subarray(at, at + 4096)).map((x) => x ^ key) as Buffer, buf = Buffer.from(d)
      const method = `${key ? `XOR 0x${key.toString(16)} ` : ''}settings table at ${hex(at)}`, fields: ConfigField[] = []
      let prev = 0, table = false
      for (let o = 0; o + 6 <= buf.length; ) {
        const id = buf.readUInt16BE(o), type = buf.readUInt16BE(o + 2), len = buf.readUInt16BE(o + 4); if (id <= prev || type < 1 || type > 3 || o + 6 + len > buf.length) break
        const v = buf.subarray(o + 6, o + 6 + len), name = BEACON[id]
        prev = id
        // The server list is a fixed 256 byte string slot. Chance matches never have one.
        if (id === 8 && type === 3 && len >= 128) table = true
        let value: string | number
        if (type === 1 && len === 2) value = v.readUInt16BE(0); else if (type === 2 && len === 4) value = v.readUInt32BE(0)
        else { const t = v.toString('latin1').replace(/\0+$/, ''); value = /^[\x20-\x7e]*$/.test(t) ? t : v.toString('hex').replace(/(?:00)+$/, '') }
        const types: Record<number, string> = { 0: 'HTTP', 1: 'Hybrid HTTP DNS', 2: 'SMB', 4: 'TCP', 8: 'HTTPS', 16: 'Bind TCP' }
        if (id === 1) value = types[value as number] ? `${types[value as number]} (${value})` : value
        fields.push({ key: name ?? `Setting ${id}`, value, state: name ? 'extracted' : 'unknown', method, confidence: 'high', role: ({ 2: 'C2 port', 8: 'C2 address', 9: 'User agent', 10: 'URL', 3: 'Timing', 37: 'Campaign', 15: 'Pipe name' } as Record<number, string>)[id] })
        o += 6 + len
      }
      if (fields.length < 6 || !table) continue
      const srv = String(fields.find((f) => f.key === 'C2Server')?.value ?? ''), port = String(fields.find((f) => f.key === 'Port')?.value ?? '')
      const c2 = endpoints(srv.split(',').filter((x) => x && !x.startsWith('/')), port ? [port] : [], 'C2Server × Port')
      return { family: 'Cobalt Strike', identified: true, type: 'Post-exploitation beacon', method, confidence: 'high', fields: c2 ? [c2, ...fields] : fields }
    }
  }
  return undefined
}
