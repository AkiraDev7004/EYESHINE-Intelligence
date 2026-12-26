import { gunzipSync, inflateSync, inflateRawSync } from 'node:zlib'
import type { Finding, Severity } from '../../shared/types'

export interface Layer { depth: number; method: string; text: string }
export interface Payload { method: string; data: Buffer }

const readable = (s: string) => s.length > 3 && !/[^\t\r\n\x20-\x7e\u00a0-\u024f\u2010-\u2030]/.test(s.slice(0, 4000))
function asText(b: Buffer): string | undefined {
  if (b.length > 4 && b[1] === 0 && b[3] === 0) { const w = b.toString('utf16le'); if (readable(w)) return w }
  const u = b.toString('utf8'); return readable(u) ? u : undefined
}

/** Peels static encodings only. Expressions that need execution are left alone. */
export function peel(text: string, maxDepth = 6): { layers: Layer[]; payloads: Payload[] } {
  const layers: Layer[] = [], payloads: Payload[] = [], seen = new Set<string>()
  const accept = (d: Buffer, method: string, depth: number) => {
    for (const [n, f] of [['', (x: Buffer) => x], [' + gzip', gunzipSync], [' + zlib', inflateSync], [' + deflate', inflateRawSync]] as [string, (b: Buffer, o?: object) => Buffer][]) {
      let x: Buffer; try { x = n ? f(d, { maxOutputLength: 32 << 20 }) : d } catch { continue }
      if (x.length < 6) continue
      if (x[0] === 0x4d && x[1] === 0x5a && x.length > 256) { payloads.push({ method: method + n, data: x }); return }
      const t = asText(x)
      if (t) { visit(t, depth + 1, method + n); return }
    }
  }
  const visit = (t: string, depth: number, method: string) => {
    const key = t.length + ':' + t.slice(0, 256)
    if (depth > maxDepth || layers.length > 200 || seen.has(key)) return
    seen.add(key)
    if (depth) layers.push({ depth, method, text: t })
    for (const m of t.matchAll(/[A-Za-z0-9+/]{24,}={0,2}/g)) if (m[0].length % 4 === 0 && !/^[a-f0-9]+$/i.test(m[0])) accept(Buffer.from(m[0], 'base64'), 'Base64', depth)
    for (const m of t.matchAll(/(?:0x[0-9a-f]{1,2}\s*,\s*){15,}0x[0-9a-f]{1,2}/gi)) accept(Buffer.from(m[0].split(',').map((x) => parseInt(x.trim(), 16))), 'Byte array', depth)
    for (const m of t.matchAll(/(?:\\x[0-9a-f]{2}){6,}/gi)) accept(Buffer.from(m[0].replace(/\\x/gi, ''), 'hex'), 'Hex escapes', depth)
    for (const m of t.matchAll(/["']((?:[0-9a-f]{2}){20,})["']/gi)) accept(Buffer.from(m[1], 'hex'), 'Hex string', depth)
    for (const m of t.matchAll(/(?:\d{2,3}\s*,\s*){7,}\d{2,3}/g)) { const n = m[0].split(',').map(Number); if (n.every((x) => x < 256)) accept(Buffer.from(n), 'Character codes', depth) }
    // 'pow'+'ers'+'hell'
    if (/(['"])\s*\+\s*\1/.test(t)) { const j = t.replace(/(['"])\s*\+\s*\1/g, ''); if (j !== t) visit(j, depth + 1, 'Joined strings') }
    if (/%[0-9a-f]{2}(?:%[0-9a-f]{2}){5}/i.test(t)) { try { visit(decodeURIComponent(t), depth + 1, 'URL encoding') } catch { /* not valid percent-encoding */ } }
  }
  visit(text, 0, '')
  return { layers, payloads }
}

const RULES: [string, Severity, string, RegExp][] = [
  ['Runs code built at runtime', 'medium', 'execution', /\bInvoke-Expression\b|\biex\b\s*[($"']|\beval\s*\(|\bexec\s*\(|ExecuteGlobal|\bFunction\s*\(\s*["']/i],
  ['Downloads remote content', 'medium', 'network', /DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|\biwr\b|Start-BitsTransfer|urlretrieve|MSXML2\.XMLHTTP|WinHttp\.WinHttpRequest|\bcurl(?:\.exe)?\s+-|certutil(?:\.exe)?\s.*-urlcache/i],
  ['Encoded PowerShell command', 'high', 'evasion', /-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}/i],
  ['Hidden window execution', 'medium', 'evasion', /-w(?:indowstyle)?\s+hidden|CREATE_NO_WINDOW|SW_HIDE/i],
  ['Execution policy bypass', 'medium', 'evasion', /-ex(?:ecutionpolicy|ec)?\s+bypass/i],
  ['Weakens Microsoft Defender', 'high', 'evasion', /(?:Add|Set)-MpPreference|DisableRealtimeMonitoring|DisableAntiSpyware|sc\s+(?:stop|config)\s+WinDefend/i],
  ['Interferes with AMSI', 'high', 'evasion', /amsi(?:Utils|InitFailed|ScanBuffer|Context)/i],
  ['Creates persistence', 'high', 'persistence', /CurrentVersion\\+Run|schtasks(?:\.exe)?\s+\/create|New-ScheduledTask|Register-ScheduledTask|\\Startup\\/i],
  ['Deletes recovery points', 'high', 'impact', /vssadmin.*delete|shadowcopy\s+delete|wbadmin\s+delete|bcdedit.*recoveryenabled/i],
  ['Loads an assembly from memory', 'high', 'injection', /\[?(?:System\.)?Reflection\.Assembly\]?::Load|\bVirtualAlloc\b|CreateRemoteThread|WriteProcessMemory/i],
  ['Reads browser or wallet data', 'high', 'collection', /Login Data|Local State.*encrypted_key|leveldb|CryptUnprotectData|wallet\.dat/i],
  ['Captures keyboard or screen', 'medium', 'collection', /pynput|GetAsyncKeyState|ImageGrab|CopyFromScreen|SetWindowsHookEx/i],
  ['Launches a shell', 'low', 'execution', /WScript\.Shell|subprocess\.|os\.system|child_process|Shell\.Application|Start-Process/i]
]

export function scriptFindings(texts: { text: string; where?: string }[]): Finding[] {
  const out: Finding[] = []
  for (const [title, severity, category, re] of RULES) {
    const evidence: string[] = []; let where: string | undefined, offset: number | undefined
    for (const t of texts) { const m = re.exec(t.text); if (m) { const s = t.text.lastIndexOf('\n', m.index) + 1, e = t.text.indexOf('\n', m.index); evidence.push(t.text.slice(Math.max(s, m.index - 80), Math.min(e < 0 ? t.text.length : e, m.index + 160)).trim()); where ??= t.where; if (!t.where) offset ??= m.index } }
    if (evidence.length) out.push({ id: 'script.' + title, title, severity, category, evidence: [...new Set(evidence)].slice(0, 12), detail: where, offset })
  }
  return out
}
