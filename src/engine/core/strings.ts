import type { ExtractedString, NetworkIndicator } from '../../shared/types'

export const LIMIT = 150_000
const MAX_LEN = 16_384

export function extractStrings(b: Buffer, min = 5): ExtractedString[] {
  const out: ExtractedString[] = []
  const ok = (c: number) => (c >= 32 && c < 127) || c === 9
  let start = -1
  for (let i = 0; i <= b.length && out.length < LIMIT; i++) {
    if (i < b.length && ok(b[i]) && (start < 0 || i - start < MAX_LEN)) { if (start < 0) start = i; continue }
    if (start >= 0 && i - start >= min) out.push({ value: b.toString('latin1', start, i), offset: start, encoding: 'ascii' })
    start = -1
  }
  // UTF-16LE runs may begin on either parity.
  for (let i = 0; i + 1 < b.length && out.length < LIMIT * 2; ) {
    if (!ok(b[i]) || b[i + 1] !== 0) { i++; continue }
    let e = i
    while (e + 1 < b.length && ok(b[e]) && b[e + 1] === 0 && e - i < MAX_LEN * 2) e += 2
    if ((e - i) / 2 >= min) out.push({ value: b.toString('utf16le', i, e), offset: i, encoding: 'utf16' })
    i = Math.max(e, i + 1)
  }
  return out
}

const TAGS: [string, RegExp][] = [
  ['discord', /discord(?:app)?\.(?:com|gg)|gateway\.discord/i],
  ['telegram', /api\.telegram\.org|\b\d{8,10}:[\w-]{35}\b/],
  ['paste site', /pastebin\.com|paste\.ee|hastebin|rentry\.co|transfer\.sh|gofile\.io/i],
  ['persistence', /CurrentVersion\\+Run|schtasks|\\Start Menu\\Programs\\Startup|Winlogon\\+(?:Shell|Userinit)/i],
  ['evasion', /VBoxGuest|VBoxService|vmtoolsd|SbieDll|wireshark|IsDebuggerPresent|CheckRemoteDebugger|AmsiScanBuffer|DisableAntiSpyware|Add-MpPreference|Set-MpPreference/i],
  ['execution', /powershell|cmd(?:\.exe)? \/c|wscript|mshta|rundll32|regsvr32|bitsadmin|certutil/i],
  ['credentials', /\\Login Data|\\Local State|key4\.db|logins\.json|wallet\.dat|\\Local Storage\\leveldb|sqlite3_|cookies\.sqlite/i],
  ['recovery', /vssadmin|wbadmin|bcdedit|shadowcopy/i],
  ['injection', /VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|QueueUserAPC|SetThreadContext/],
  ['keylogging', /GetAsyncKeyState|SetWindowsHookEx|GetForegroundWindow/],
  ['tor', /\b[a-z2-7]{56}\.onion\b/],
  ['debug path', /[a-z]:\\[^"<>|]{3,200}\.pdb/i],
  ['registry', /^(?:HKEY_|HKLM|HKCU|SOFTWARE\\)/i],
  ['network', /https?:\/\/|\bftp:\/\//i]
]
export function tagString(s: string): string | undefined {
  for (const [t, r] of TAGS) if (r.test(s)) return t
  return undefined
}

const COMMON = /(?:^|\.)(?:w3\.org|xmlsoap\.org|openxmlformats\.org|microsoft\.com|windows\.com|windowsupdate\.com|digicert\.com|verisign\.com|symantec\.com|symcb\.com|symcd\.com|thawte\.com|globalsign\.(?:com|net)|sectigo\.com|comodoca?\.com|usertrust\.com|entrust\.net|letsencrypt\.org|lencr\.org|adobe\.com|purl\.org|apache\.org|python\.org|mozilla\.org|gnu\.org|iptc\.org|npes\.org|aiim\.org|schemas\.android\.com|android\.com|openssl\.org|github\.com|googleapis\.com|google\.com|sun\.com|oracle\.com|java\.com|example\.(?:com|org|net))$/i
const TLD = 'com|net|org|info|biz|xyz|top|ru|cn|de|uk|io|co|me|cc|tk|ml|ga|cf|gq|pw|su|online|site|club|shop|live|pro|app|dev|link|space|website|icu|vip|us|eu|fr|nl|pl|br|in|ir|kr|jp|tr|ua|vn|id|to|ws|gg|ly|onion|duckdns\\.org|cloud|host|fun|store|tech|work|life|world|today|network|lol|sbs|cfd|click|monster|rest|buzz|quest|zip'
const URL_RE = /\b(?:https?|ftp|wss?|tcp):\/\/[^\s"'<>`{}|\\^\x00-\x1f]{4,2048}/gi
const IP_RE = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?(?![\d.])/g
const DOMAIN_RE = new RegExp(`(?<![\\w@.\\-/\\\\])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:${TLD})(?::\\d{1,5})?(?![\\w.-])`, 'g')
const MAIL_RE = /\b[\w.+-]{2,64}@(?:[a-z0-9-]+\.)+[a-z]{2,10}\b/gi

export function networkFrom(strings: ExtractedString[], cap = 2000): NetworkIndicator[] {
  const seen = new Map<string, NetworkIndicator>()
  const add = (kind: NetworkIndicator['kind'], value: string, s: ExtractedString) => {
    if (seen.size >= cap || seen.has(kind + value)) return
    let host = value
    if (kind === 'url') { try { host = new URL(value).hostname } catch { return } }
    if (kind === 'email') host = value.split('@')[1]
    host = host.replace(/:\d+$/, '')
    seen.set(kind + value, { kind, value, offset: s.offset, source: s.source, common: COMMON.test(host) || /^(?:127\.|255\.|localhost$)/.test(host) || undefined })
  }
  for (const s of strings) {
    const v = s.value
    if (v.length < 6 || !(v.includes('.') || v.includes('://'))) continue
    for (const m of v.matchAll(URL_RE)) add('url', m[0].replace(/[),.;\]]+$/, ''), s)
    if (!/version|assembly|culture=/i.test(v)) {
      for (const m of v.matchAll(IP_RE)) if (!/^0\.|\.0(?::|$)|^[1-9]\.\d\.\d\.\d$/.test(m[0])) add('ip', m[0], s)
    }
    for (const m of v.matchAll(MAIL_RE)) add('email', m[0], s)
    if (!v.includes('://')) for (const m of v.matchAll(DOMAIN_RE)) add('domain', m[0], s)
  }
  return [...seen.values()]
}
