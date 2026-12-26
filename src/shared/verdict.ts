import type { Report, Verdict } from './types'

/** Combines local evidence with whatever intelligence is available. Pure, so it can be re-run after a new lookup. */
export function judge(r: Pick<Report, 'findings' | 'rules' | 'configs' | 'intel' | 'signature'>): { verdict: Verdict; reasons: string[]; family?: string } {
  const reasons: string[] = []
  let level = 0
  const raise = (n: number, why: string) => { level = Math.max(level, n); reasons.push(why) }
  const found = r.intel.filter((i) => i.status === 'found')
  for (const i of found) {
    const ratio = i.ratio ? ` (${i.ratio.hits}/${i.ratio.total})` : ''
    if (i.verdict === 'malicious') raise(2, `${i.name} reports malicious${ratio}`)
    else if (i.verdict === 'suspicious') raise(1, `${i.name} reports suspicious${ratio}`)
  }
  for (const c of r.configs) if (c.identified) raise(c.confidence === 'low' ? 1 : 2, `${c.family} configuration recovered`)
  for (const m of r.rules) if (m.severity === 'high') raise(m.family ? 2 : 1, `Rule ${m.rule}`)
  const own = r.findings.filter((f) => f.category !== 'rule match' && f.category !== 'malware')
  const high = own.filter((f) => f.severity === 'high'), med = own.filter((f) => f.severity === 'medium')
  if (high.length) raise(1, high.map((f) => f.title).slice(0, 3).join(', '))
  // Vendors with a verified signature legitimately use hooks, services and the like.
  else if (med.length >= 2 && r.signature.status !== 'valid') raise(1, `${med.length} notable static findings`)
  if (r.configs.some((c) => c.fields.some((f) => f.role === 'Discord webhook' || f.role === 'Discord bot token' || f.role === 'Telegram bot token'))) raise(1, 'Embedded messaging credentials')

  const family = r.configs.find((c) => c.identified)?.family ?? r.rules.find((m) => m.family && m.severity === 'high')?.family ?? found.find((i) => i.family && i.verdict === 'malicious')?.family
  if (level) return { verdict: level === 2 ? 'malicious' : 'suspicious', reasons, family }
  const clear = found.filter((i) => i.verdict === 'clean')
  // Local analysis finding nothing is not evidence of safety, so it stays unknown without a database record.
  if (clear.length) return { verdict: 'undetected', reasons: clear.map((i) => i.ratio ? `${i.name}: 0/${i.ratio.total}` : `Known to ${i.name}`), family }
  return { verdict: 'unknown', reasons: [], family }
}
