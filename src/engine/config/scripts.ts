import type { ConfigBlock, ConfigField } from '../../shared/types'
import type { Layer } from '../formats/script'
import { isCode, pyAssignments, pyStrings, unmarshal, unpackPyInstaller, type PyValue } from '../formats/python'
import { decorate, field } from './tokens'

const KEY = /token|webhook|guild|channel|server|host|port|c2|mutex|key|passw|secret|chat_?id|prefix|url|endpoint|install|startup|persist|version|build|campaign|group|interval|delay|sleep|user_?agent|bot|admin|owner|wallet|btc|eth|config|\bip\b|address|pastebin/i
const RAT = /@(?:bot|client)\.command|bot\.run\(|client\.run\(|commands\.Bot\(|discord\.Client\(|new Discord\.Client|GatewayIntentBits|\.login\(/
const ACTS = /screenshot|ImageGrab|keylog|pynput|GetAsyncKeyState|subprocess|os\.system|child_process|webcam|VideoCapture|CryptUnprotectData|Login Data|getdiscordinfo|uacbypass|taskkill/gi

function assignments(text: string, method: string): ConfigField[] {
  const out: ConfigField[] = [], seen = new Set<string>()
  const add = (k: string, v: string | number | boolean) => { if (seen.has(k + v) || !KEY.test(k) || out.length > 400) return; seen.add(k + v); out.push(...decorate(field(k, v, method, 'high'))) }
  // name = "x", "name": "x", $name = 'x', set name=x, name = 123
  for (const m of text.matchAll(/(?:^|[\s{,;(])["']?\$?((?:[A-Za-z_][\w.-]{0,60}))["']?\s*(?::\s*\w+\s*)?(?:=|:|:=)\s*(?:[rbuf]|int\()?\s*(["'`])((?:\\.|(?!\2)[^\\\r\n]){1,4096})\2/gm)) add(m[1], m[3].replace(/\\\\/g, '\\'))
  for (const m of text.matchAll(/(?:^|[\s{,;])["']?\$?([A-Za-z_][\w.-]{0,60})["']?\s*(?:=|:)\s*(\d{1,20}|true|false)\b(?![ \t]*[.(\w])/gim)) add(m[1], /^\d+$/.test(m[2]) ? (m[2].length > 15 ? m[2] : Number(m[2])) : m[2].toLowerCase() === 'true')
  for (const m of text.matchAll(/^\s*set\s+"?([A-Za-z_]\w{0,60})=([^"\r\n]{1,2048})"?\s*$/gim)) add(m[1], m[2].trim())
  return out
}

const interesting = (f: ConfigField[]) => f.some((x) => x.role && !['Build', 'Timing', 'URL', 'Encryption', 'Token', 'Command prefix'].includes(x.role))

function classify(all: string): Pick<ConfigBlock, 'family' | 'identified' | 'type'> {
  const acts = new Set((all.match(ACTS) ?? []).map((x) => x.toLowerCase())).size, bot = RAT.test(all), hook = /discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks/i.test(all)
  if (bot && acts >= 2) return { family: 'Discord RAT', identified: true, type: 'Remote access trojan' }
  if (hook && acts >= 2) return { family: 'Discord webhook stealer', identified: true, type: 'Information stealer' }
  if (bot) return { family: 'Discord bot', identified: false, type: 'Discord-connected program' }
  return { family: 'Script settings', identified: false, type: 'Unrecognized settings' }
}

export function scriptConfig(text: string, layers: Layer[]): ConfigBlock | undefined {
  const fields = [assignments(text, 'Assignment in source'), ...layers.map((l) => assignments(l.text, `Assignment, ${l.method} layer ${l.depth}`))].flat()
  const c = classify([text, ...layers.map((l) => l.text)].join('\n'))
  if (!fields.length || (!c.identified && !interesting(fields))) return undefined
  return { ...c, method: 'Source assignments', confidence: c.identified ? 'medium' : 'low', fields }
}

export interface PyResult { block?: ConfigBlock; strings: string[]; python: string; scripts: string[]; modules: string[]; warnings: string[] }

const BOOT = /^(?:pyi|_pyi|pyiboot|pyimod|struct$|inspect$)/
export function pyInstaller(b: Buffer): PyResult | undefined {
  const p = unpackPyInstaller(b); if (!p) return undefined
  // 2.7 and 3.x below 3.10 are stored as e.g. 27 / 38, later ones as 310.
  const ver = p.python < 100 ? Math.floor(p.python / 10) * 100 + (p.python % 10) : p.python
  const out: PyResult = { strings: [], python: `${Math.floor(ver / 100)}.${ver % 100}`, scripts: [], modules: [], warnings: [] }
  const assigns: { name: string; value: PyValue; scope: string }[] = [], names: string[] = []
  const take = (data: Buffer, label: string) => {
    let last: Error | undefined
    // Scripts are bare marshal in newer builds and carry a .pyc header in older ones.
    for (const skip of [0, 16, 12, 8]) { if (((data[skip] ?? 0) & 0x7f) !== 0x63) continue; try { const c = unmarshal(data.subarray(skip), ver); out.strings.push(...pyStrings(c)); assigns.push(...pyAssignments(c, ver)); collect(c, names); return } catch (e) { last = e as Error } }
    out.warnings.push(`${label}: ${last?.message ?? 'unrecognized bytecode'}`)
  }
  for (const e of p.entries) {
    if (e.type === 's' && !BOOT.test(e.name)) { out.scripts.push(e.name); if (e.data.length) take(e.data, e.name); else out.warnings.push(`${e.name}: encrypted or damaged`) }
    else if ((e.type === 'z' || e.type === 'Z') && e.name) out.modules.push(e.name)
  }
  const constFields = assigns.filter((a) => a.name && KEY.test(a.name) && ['string', 'number', 'boolean'].includes(typeof a.value)).flatMap((a) => decorate(field(a.scope === '<module>' ? a.name : `${a.scope}.${a.name}`, a.value as string, 'Bytecode assignment', 'high')))
  const all = [...out.strings, ...names.map((n) => n + '(')].join('\n')
  const discord = names.includes('discord') || names.includes('commands')
  const acts = new Set((all.match(ACTS) ?? []).map((x) => x.toLowerCase())).size
  const hook = /discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks/i.test(all)
  const rat = discord && acts >= 2, steal = !discord && hook && acts >= 2
  if (constFields.length && (rat || steal || interesting(constFields))) out.block = { family: rat ? 'Discord RAT' : steal ? 'Discord webhook stealer' : discord ? 'Discord bot' : 'Python program settings', identified: rat || steal, type: rat ? 'Remote access trojan' : steal ? 'Information stealer' : 'Unrecognized settings', method: 'PyInstaller bytecode', confidence: rat || steal ? 'medium' : 'low', fields: constFields }
  return out
}
function collect(v: PyValue, out: string[]) { if (v && isCode(v)) { if (Array.isArray(v.names)) out.push(...v.names.filter((x) => typeof x === 'string')); for (const c of v.consts) collect(c, out) } }
