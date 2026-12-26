import type { ConfigField, Confidence, ExtractedString } from '../../shared/types'

export const DISCORD_TOKEN = /(?<![\w-])(?:mfa\.[\w-]{80,95}|[MNO][\w-]{23,27}\.[\w-]{6}\.[\w-]{27,45})(?![\w-])/g
export const DISCORD_WEBHOOK = /https?:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/(\d{15,21})\/([\w-]{20,100})/gi
export const TELEGRAM_TOKEN = /(?<![\w-])(\d{8,10}):[\w-]{35}(?![\w-])/g
const SNOWFLAKE = /^\d{17,20}$/

/** Discord IDs embed their creation time. Decoded offline. */
export function snowflakeDate(id: string) {
  if (!SNOWFLAKE.test(id)) return undefined
  const t = Number(BigInt(id) >> 22n) + 1420070400000
  return t > 1420070400000 && t < Date.now() + 86400000 ? new Date(t).toISOString() : undefined
}

/** The first token segment is the bot's user ID in Base64. */
export function tokenOwner(token: string) {
  const id = Buffer.from(token.split('.')[0], 'base64url').toString('latin1')
  return SNOWFLAKE.test(id) ? id : undefined
}

const test = (re: RegExp, s: string) => { re.lastIndex = 0; const r = re.test(s); re.lastIndex = 0; return r }

export function roleOf(key: string, value: unknown): string | undefined {
  const v = typeof value === 'string' ? value : ''
  if (test(DISCORD_WEBHOOK, v)) return 'Discord webhook'
  if (test(DISCORD_TOKEN, v)) return 'Discord bot token'
  if (test(TELEGRAM_TOKEN, v)) return 'Telegram bot token'
  const k = key.toLowerCase().replace(/[^a-z0-9]/g, '')
  const map: [RegExp, string][] = [
    [/^(?:guild|server)s?id|guild/, 'Discord server ID'], [/channel|category/, 'Discord channel ID'], [/chatid/, 'Telegram chat ID'],
    [/^(?:hosts?|c2|c2server|serverip|ip|ipaddress|address|callback|pastebin)$/, 'C2 address'], [/^ports?$|c2port|serverport/, 'C2 port'],
    [/^(?:mtx|mutex\w*|mutexname)$/, 'Mutex'], [/^(?:group|groub|tag|campaign\w*|campaignid|botnet)$/, 'Campaign'], [/^(?:version|vr|ver|build\w*)$/, 'Build'],
    [/^(?:installdir|directory|subdirectory|installfolder|installpath|dr)$/, 'Install location'], [/^(?:installstr|installname|installfile|exe|filename)$/, 'Install file name'],
    [/^(?:install|startup|autorun|persistence|isf|isu)$/, 'Persistence'], [/startupkey|^rg$|runkey/, 'Startup entry'], [/^(?:anti\w*|antivm|antidebug|bdos|bsod)$/, 'Protection'],
    [/^(?:key|encryptionkey|authkey|aeskey|password|pwd|pass|kik)$/, 'Encryption'], [/delay|sleep|interval|reconnect/, 'Timing'], [/^(?:spl|splitter|y|delimiter)$/, 'Protocol delimiter'],
    [/logger|keylog|logdirectory/, 'Keylogger'], [/usb/, 'USB spreading'], [/certificate|^serversignature/, 'Server certificate'], [/prefix/, 'Command prefix'], [/webhook/, 'Webhook'], [/token/, 'Token'], [/url|uri|endpoint/, 'URL'], [/^(?:btc|eth|trc\w*|xmr|ltc)$|wallet/, 'Wallet address'], [/useragent/, 'User agent'], [/hwid/, 'Hardware ID']
  ]
  return map.find(([r]) => r.test(k))?.[1]
}

export const field = (key: string, value: ConfigField['value'], method: string, confidence: Confidence, extra: Partial<ConfigField> = {}): ConfigField => ({ key, value, state: 'extracted', method, confidence, role: Array.isArray(value) ? undefined : roleOf(key, value), ...extra })

/** Expands a credential into what can be decoded from it without contacting anyone. */
export function decorate(f: ConfigField): ConfigField[] {
  const v = f.value
  if (typeof v !== 'string' && typeof v !== 'number') return [f]
  const s = String(v), out = [f]
  const sub = (key: string, value: string | undefined, role: string) => { if (value) out.push({ key, value, role, state: 'extracted', method: 'Decoded offline', confidence: 'high' }) }
  if (f.role === 'Discord bot token') { const id = tokenOwner(s); sub(`${f.key} → bot user ID`, id, 'Bot identifier'); if (id) sub(`${f.key} → bot created`, snowflakeDate(id), 'Bot identifier') }
  if (f.role === 'Discord webhook') { DISCORD_WEBHOOK.lastIndex = 0; const m = DISCORD_WEBHOOK.exec(s); DISCORD_WEBHOOK.lastIndex = 0; if (m) { sub(`${f.key} → webhook ID`, m[1], 'Webhook identifier'); sub(`${f.key} → webhook token`, m[2], 'Webhook token'); sub(`${f.key} → webhook created`, snowflakeDate(m[1]), 'Webhook identifier') } }
  if (f.role === 'Discord server ID') sub(`${f.key} → created`, snowflakeDate(s), 'Discord server')
  return out
}

export function credentialsFrom(strings: ExtractedString[]): ConfigField[] {
  const seen = new Set<string>(), out: ConfigField[] = []
  for (const s of strings) {
    if (s.value.length < 40) continue
    for (const [re, key] of [[DISCORD_WEBHOOK, 'Discord webhook'], [DISCORD_TOKEN, 'Discord bot token'], [TELEGRAM_TOKEN, 'Telegram bot token']] as const) {
      for (const m of s.value.matchAll(re)) {
        if (seen.has(m[0])) continue
        // A token whose first segment is not a user ID is only a lookalike.
        const sure = key !== 'Discord bot token' || !!tokenOwner(m[0])
        seen.add(m[0])
        if (key === 'Discord bot token' && !sure && !m[0].startsWith('mfa.')) continue
        out.push(...decorate(field(key, m[0], `String pattern at 0x${s.offset.toString(16).toUpperCase()}`, sure ? 'high' : 'low')))
      }
    }
  }
  return out
}
