import type { ConfigField, Report } from '../shared/types'

const esc = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`)
const table = (r: (string | number | undefined)[][]) => `<table>${r.map((x) => `<tr>${x.map((c, i) => (i ? `<td>${esc(c)}</td>` : `<th>${esc(c)}</th>`)).join('')}</tr>`).join('')}</table>`
const fields = (f: ConfigField[]): string => `<table>${f.map((x) => `<tr class="${x.state}"><th>${esc(x.key)}${x.role ? `<small>${esc(x.role)}</small>` : ''}</th><td>${Array.isArray(x.value) ? fields(x.value) : x.value === null ? `<i>${x.state === 'unrecovered' ? 'could not be recovered' : x.state === 'extracted' ? 'null' : esc(x.state)}</i>` : x.value === '' ? '<i>empty</i>' : esc(x.value)}</td><td class="m">${esc(x.state)} · ${esc(x.confidence)}<small>${esc(x.method)}</small></td></tr>`).join('')}</table>`

/** Self-contained page: no scripts, no remote resources, every value escaped. */
export function toHtml(r: Report): string {
  const color = { malicious: '#ff4d5e', suspicious: '#ff9a3d', undetected: '#63d2b0', unknown: '#98a1b0' }[r.verdict]
  const sec = (t: string, h: string) => (h ? `<section><h2>${t}</h2>${h}</section>` : '')
  const net = r.network.filter((n) => !n.common)
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>${esc(r.file.name)} · EYESHINE Intelligence</title><style>
body{background:#000;color:#d9dbe0;font:14px/1.5 system-ui,sans-serif;max-width:1040px;margin:48px auto;padding:0 24px}h1{font-size:24px;margin:0;overflow-wrap:anywhere}h2{font-size:15px;margin:40px 0 10px;color:#fff}h3{font-size:14px;margin:20px 0 6px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:6px 14px 6px 0;border-top:1px solid #1c1d20;font:12.5px/1.5 ui-monospace,Consolas,monospace;overflow-wrap:anywhere;white-space:pre-wrap}th{width:210px;color:#8b909b;font-weight:400}td.m{width:210px;color:#8b909b}small{display:block;color:#6d727d}i{color:#8b909b}.v{color:${color};font-size:18px;font-weight:600;margin:6px 0 0}.encrypted>td:nth-child(2){color:#c9a86a}
@media print{body{background:#fff;color:#111}h2{color:#000}th,td,small,i,td.m{color:#333;border-color:#ccc}}</style></head><body>
<h1>${esc(r.file.name)}</h1><p class="v">${esc(r.verdict[0].toUpperCase() + r.verdict.slice(1))}${r.family ? ` · ${esc(r.family)}` : ''}</p><p>${r.reasons.map(esc).join('<br>')}</p>
${sec('File', table([['Type', r.file.typeName], ['MIME', r.file.mime], ['Size', `${r.file.size} bytes`], ['SHA-256', r.hashes.sha256], ['SHA-1', r.hashes.sha1], ['MD5', r.hashes.md5], ...(r.hashes.imphash ? [['Imphash', r.hashes.imphash]] : []), ...(r.hashes.authentihash ? [['Authentihash', r.hashes.authentihash]] : []), ['Entropy', r.entropy.toFixed(3)], ['Signature', `${r.signature.summary}${r.signature.signer ? ` (${r.signature.signer})` : ''}`], ['Analyzed', r.startedAt]]))}
${sec('Malware configuration', r.configs.map((c) => `<h3>${esc(c.family)} · ${esc(c.type)}${c.source ? ` · ${esc(c.source)}` : ''}</h3><p>${esc(c.method)}, ${c.confidence} confidence</p>${fields(c.fields)}`).join(''))}
${sec('Threat intelligence', table(r.intel.map((i) => [i.name, i.ratio ? `${i.ratio.hits}/${i.ratio.total}` : i.status, [i.family, ...(i.facts ?? []).map(([a, b]) => `${a}: ${b}`), i.message].filter(Boolean).join('\n')])))}
${sec('Detections', (() => { const d = r.intel.flatMap((i) => i.detections ?? []).filter((x) => x.result); return d.length ? table(d.map((x) => [x.engine, x.result ?? ''])) : '' })())}
${sec('Findings', r.findings.length ? table(r.findings.map((f) => [f.severity, f.title + (f.source ? `\n${f.source}` : ''), (f.evidence ?? []).join('\n') || f.detail])) : '')}
${sec('Network indicators', net.length ? table(net.map((n) => [n.kind, n.value, n.fromConfig ? 'configuration' : n.source ?? ''])) : '')}
${sec('Sections', r.sections.length ? table(r.sections.map((s) => [s.name, `${s.size} bytes`, `entropy ${s.entropy.toFixed(2)}`, s.flags ?? ''])) : '')}
${r.metadata.map((m) => sec(esc(m.title), table(m.rows))).join('')}
${sec('Nested files', r.nested.length ? table(r.nested.map((n) => [n.type ?? '—', n.path, n.sha256 ?? (n.encrypted ? 'encrypted' : '')])) : '')}
${sec('Notable strings', (() => { const t = r.strings.filter((s) => s.tag); return t.length ? table(t.map((s) => [s.tag!, s.value])) : '' })())}
${sec('Incomplete steps', r.warnings.length ? table(r.warnings.map((w) => ['', w])) : '')}
</body></html>`
}
