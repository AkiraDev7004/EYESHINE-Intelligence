import { useEffect, useMemo, useRef, useState } from 'react'
import type { AppState, ExtractedString, Finding, IntelResult, NetworkIndicator, Report } from '../../shared/types'
import { ByteMap } from './ByteMap'
import { ConfigTab } from './Config'
import { Tap, type Mood } from './Tap'
import { api, bytes, Copy, hex, Rows, Sev, useAsync, useCopy, VERDICT } from './ui'

const TABS = ['Overview', 'Malware Config', 'Findings', 'Network', 'Strings', 'Intelligence', 'File'] as const
type Tab = (typeof TABS)[number]
export const moodOf = (r: Report): Mood => (r.verdict === 'undetected' ? 'clear' : r.verdict)

export function Results({ report: r, state, onReport, onAgain, onSettings }: { report: Report; state: AppState; onReport: (r: Report) => void; onAgain: (path: string, pw?: string) => void; onSettings: () => void }) {
  const [tab, setTab] = useState<Tab>(r.configs.some((c) => c.identified) ? 'Malware Config' : 'Overview'), [busy, run] = useAsync(), bar = useRef<HTMLDivElement>(null)
  const net = r.network.filter((n) => !n.common), vt = r.intel.find((i) => i.ratio)
  const count: Partial<Record<Tab, number>> = { 'Malware Config': r.configs.length, Findings: r.findings.length, Network: net.length, Strings: r.stringTotal, Intelligence: r.intel.filter((i) => i.status === 'found').length }
  const key = (e: React.KeyboardEvent) => { const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0; if (!d) return; const i = (TABS.indexOf(tab) + d + TABS.length) % TABS.length; setTab(TABS[i]); (bar.current?.children[i] as HTMLElement | undefined)?.focus() }
  return (
    <main className={`results v-${r.verdict}`}>
      <header className="verdict">
        <div className="who">
          <h1 title={r.file.path}>{r.file.name}</h1>
          <p className="call"><strong>{VERDICT[r.verdict]}</strong>{r.family && <span>{r.family}</span>}{vt?.ratio && <span className="ratio"><b>{vt.ratio.hits}</b>/{vt.ratio.total}</span>}</p>
          <p className="dim">{r.file.typeName}, {bytes(r.file.size)}</p>
        </div>
        <div className="acts"><button type="button" className="btn" disabled={busy} onClick={() => run(() => api.exportReport(r.id, 'html'))}>Export report</button><button type="button" className="btn" disabled={busy} onClick={() => run(() => api.exportReport(r.id, 'json'))}>Export JSON</button></div>
        <Tap mood={moodOf(r)} size={190} label={`Tap, ${VERDICT[r.verdict].toLowerCase()} result`} />
      </header>
      <div className="tabs" role="tablist" ref={bar} onKeyDown={key}>{TABS.map((t) => <button key={t} type="button" role="tab" tabIndex={t === tab ? 0 : -1} aria-selected={t === tab} onClick={() => setTab(t)}>{t}{!!count[t] && <small>{count[t]!.toLocaleString()}</small>}</button>)}</div>
      <div className="pane" role="tabpanel" aria-label={tab} key={tab}>
        {tab === 'Overview' && <Overview r={r} go={setTab} onAgain={onAgain} />}
        {tab === 'Malware Config' && <ConfigTab blocks={r.configs} />}
        {tab === 'Findings' && <Findings list={r.findings} />}
        {tab === 'Network' && <Network list={r.network} />}
        {tab === 'Strings' && <Strings list={r.strings} total={r.stringTotal} />}
        {tab === 'Intelligence' && <Intel r={r} state={state} onReport={onReport} onSettings={onSettings} />}
        {tab === 'File' && <FileTab r={r} />}
      </div>
    </main>
  )
}

const SIGN: Record<string, string> = { valid: 'undetected', untrusted: 'suspicious', invalid: 'malicious' }
function Overview({ r, go, onAgain }: { r: Report; go: (t: Tab) => void; onAgain: (p: string, pw?: string) => void }) {
  const [pw, setPw] = useState('')
  const c2 = r.configs.flatMap((c) => c.fields.filter((f) => f.key === 'C2 endpoints' && Array.isArray(f.value)).flatMap((f) => (f.value as { value: string }[]).map((x) => x.value)))
  return <>
    <ByteMap report={r} />
    {r.needsPassword && <form className="unlock" onSubmit={(e) => { e.preventDefault(); if (pw) onAgain(r.file.path, pw) }}><label htmlFor="pw">Archive is locked</label><input id="pw" type="password" autoComplete="off" placeholder="Archive password" value={pw} onChange={(e) => setPw(e.target.value)} /><button className="btn" disabled={!pw}>Unlock</button></form>}
    <div className="cols">
      <div>
        {r.reasons.length > 0 && <section><h2>Why</h2><ul className="why">{r.reasons.map((x) => <li key={x}>{x}</li>)}</ul></section>}
        {c2.length > 0 && <section><h2>Command and control</h2><ul className="c2">{c2.map((x) => <li key={x}><Copy value={x} /></li>)}</ul></section>}
        <section><h2>Findings</h2>{r.findings.length ? <><ul className="brief">{r.findings.slice(0, 8).map((f, i) => <li key={i}><Sev s={f.severity} /><span>{f.title}</span></li>)}</ul>{r.findings.length > 8 && <button type="button" className="link" onClick={() => go('Findings')}>All {r.findings.length} findings</button>}</> : <p className="none">Nothing notable in static analysis</p>}</section>
        {r.warnings.length > 0 && <section><h2>Incomplete</h2><ul className="why">{r.warnings.slice(0, 20).map((w, i) => <li key={i}>{w}</li>)}</ul></section>}
      </div>
      <div>
        <section><h2>Hashes</h2><Rows rows={([['SHA-256', r.hashes.sha256], ['SHA-1', r.hashes.sha1], ['MD5', r.hashes.md5], ['Imphash', r.hashes.imphash], ['Authentihash', r.hashes.authentihash]] as [string, string | undefined][]).filter((x): x is [string, string] => !!x[1])} /></section>
        <section><h2>Signature</h2><Rows copyable={false} rows={[['Status', <span className={`v-${SIGN[r.signature.status] ?? 'unknown'} tone`}>{r.signature.summary}</span>], ...(r.signature.signer ? [['Signer', r.signature.signer] as [string, string]] : [])]} /></section>
        <section><h2>Intelligence</h2><ul className="brief">{r.intel.map((i) => <li key={i.provider}><span className="pname">{i.name}</span><IntelStatus i={i} /></li>)}</ul></section>
      </div>
    </div>
  </>
}

function Findings({ list }: { list: Finding[] }) {
  const [open, setOpen] = useState<number | null>(list.length ? 0 : null)
  if (!list.length) return <p className="none">Nothing notable in static analysis</p>
  return <ul className="findings">{list.map((f, i) => <li key={i}>
    <button type="button" aria-expanded={open === i} onClick={() => setOpen(open === i ? null : i)}><Sev s={f.severity} /><span>{f.title}</span><small>{f.category}</small></button>
    {open === i && <div className="ev">{f.detail && <p>{f.detail}</p>}{f.source && <p>In <code>{f.source}</code></p>}{f.offset !== undefined && <p>At <code>{hex(f.offset)}</code></p>}{f.evidence?.map((e, k) => <Copy key={k} value={e} />)}</div>}
  </li>)}</ul>
}

const KINDS: [NetworkIndicator['kind'], string][] = [['url', 'URLs'], ['ip', 'IP addresses'], ['domain', 'Domains'], ['email', 'Email addresses']]
const defang = (s: string) => s.replace(/^http/i, 'hxxp').replace(/\./g, '[.]')
function Network({ list }: { list: NetworkIndicator[] }) {
  const [all, setAll] = useState(false), copy = useCopy(), common = list.filter((n) => n.common).length, shown = list.filter((n) => all || !n.common)
  return <>
    <div className="bar">{shown.length > 0 && <button type="button" className="btn" onClick={() => copy(shown.map((n) => defang(n.value)).join('\n'), 'Defanged list copied')}>Copy defanged</button>}{common > 0 && <label className="check"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />Show {common} common hosts</label>}</div>
    {!shown.length && <p className="none">No network indicators</p>}
    {KINDS.map(([k, t]) => { const x = shown.filter((n) => n.kind === k); return x.length ? <section key={k}><h2>{t}</h2><ul className="net">{x.map((n) => <li key={n.value} className={n.fromConfig ? 'cfg' : ''}><Copy value={n.value} /><small>{n.fromConfig ? 'configuration' : n.offset ? hex(n.offset) : ''}{n.source ? ` ${n.source}` : ''}</small></li>)}</ul></section> : null })}
  </>
}

const ROW = 28
function Strings({ list, total }: { list: ExtractedString[]; total: number }) {
  const [q, setQ] = useState(''), [tag, setTag] = useState<string | null>(null), [top, setTop] = useState(0), [h, setH] = useState(400), [sel, setSel] = useState<ExtractedString | null>(null), box = useRef<HTMLDivElement>(null)
  const tags = useMemo(() => [...list.reduce((m, s) => (s.tag ? m.set(s.tag, (m.get(s.tag) ?? 0) + 1) : m), new Map<string, number>())].sort((a, b) => b[1] - a[1]), [list])
  const rows = useMemo(() => { const n = q.toLowerCase(); return list.filter((s) => (!tag || s.tag === tag) && (!n || s.value.toLowerCase().includes(n))) }, [list, q, tag])
  useEffect(() => { const b = box.current; if (!b) return; const o = new ResizeObserver(() => setH(b.clientHeight)); o.observe(b); return () => o.disconnect() }, [])
  useEffect(() => { box.current?.scrollTo(0, 0) }, [q, tag])
  const from = Math.max(0, Math.floor(top / ROW) - 6), to = Math.min(rows.length, Math.ceil((top + h) / ROW) + 6)
  return <div className="strings">
    <div className="bar"><input type="search" placeholder="Filter strings" aria-label="Filter strings" value={q} onChange={(e) => setQ(e.target.value)} /><span className="dim">{rows.length.toLocaleString()} shown{total > list.length ? `, ${total.toLocaleString()} in file` : ''}</span></div>
    <div className="chips">{tags.map(([t, n]) => <button key={t} type="button" aria-pressed={tag === t} onClick={() => setTag(tag === t ? null : t)}>{t} <b>{n}</b></button>)}</div>
    <div className="scroll" ref={box} onScroll={(e) => setTop(e.currentTarget.scrollTop)} tabIndex={0} aria-label="Strings"><div style={{ height: rows.length * ROW, position: 'relative' }}>{rows.slice(from, to).map((s, i) => <button key={from + i} type="button" className={`sr ${sel === s ? 'on' : ''}`} style={{ top: (from + i) * ROW }} onClick={() => setSel(sel === s ? null : s)}><code>{s.offset ? hex(s.offset) : '—'}</code><span>{s.value}</span>{s.tag && <small>{s.tag}</small>}</button>)}</div></div>
    {sel && <div className="full"><Copy value={sel.value} /><small>{sel.encoding}{sel.source ? `, ${sel.source}` : ''}</small></div>}
  </div>
}

const TXT: Record<IntelResult['status'], string> = { found: 'Known', 'not-found': 'Not listed', error: 'Failed', 'rate-limited': 'Rate limited', 'no-key': 'No key', disabled: 'Off', offline: 'Offline' }
function IntelStatus({ i }: { i: IntelResult }) {
  const v = i.status === 'found' ? (i.verdict === 'clean' ? 'undetected' : i.verdict ?? 'unknown') : 'none'
  return <span className={`ist v-${v}`} title={i.message}>{i.ratio ? `${i.ratio.hits}/${i.ratio.total}` : i.status === 'found' ? (i.verdict ? { malicious: 'Malicious', suspicious: 'Suspicious', clean: 'Known file' }[i.verdict] : 'Known') : TXT[i.status]}</span>
}
function Intel({ r, state, onReport, onSettings }: { r: Report; state: AppState; onReport: (r: Report) => void; onSettings: () => void }) {
  const [busy, run] = useAsync(), [up, setUp] = useState(''), vt = r.intel.find((i) => i.provider === 'virustotal'), hasVt = state.providers.find((p) => p.id === 'virustotal')?.hasKey
  useEffect(() => api.onUpload(setUp), [])
  const det = r.intel.flatMap((i) => i.detections ?? []), hits = det.filter((d) => d.category === 'malicious' || d.category === 'suspicious'), [all, setAll] = useState(false)
  return <>
    <div className="bar"><button type="button" className="btn" disabled={busy} onClick={() => run(async () => onReport(await api.refreshIntel(r.id)))}>Look up again</button>
      {hasVt && vt?.status === 'not-found' && <button type="button" className="btn" disabled={busy} onClick={() => run(async () => { try { onReport(await api.uploadToVirusTotal(r.id)) } finally { setUp('') } })}>Upload to VirusTotal…</button>}
      {!state.providers.some((p) => p.hasKey) && <button type="button" className="btn" onClick={onSettings}>Add API keys</button>}{up && <span className="dim" role="status">{up}…</span>}</div>
    <ul className="intel">{r.intel.map((i) => <li key={i.provider}>
      <div className="ih"><h2>{i.name}</h2><IntelStatus i={i} />{i.family && <span>{i.family}</span>}{i.message && <span className="dim">{i.message}</span>}{i.link && <button type="button" className="link" onClick={() => run(() => api.openLink(i.link!))}>Open report</button>}</div>
      {!!i.facts?.length && <Rows rows={i.facts} />}{!!i.tags?.length && <p className="tags">{i.tags.map((t) => <span key={t}>{t}</span>)}</p>}
    </li>)}</ul>
    {det.length > 0 && <section><h2>Antivirus engines</h2><table className="det"><tbody>{(all ? det : hits).map((d) => <tr key={d.engine} className={`d-${d.category}`}><th scope="row">{d.engine}</th><td>{d.result ? <Copy value={d.result} /> : <span className="dim">{d.category === 'other' ? 'No verdict' : 'Undetected'}</span>}</td></tr>)}</tbody></table>{det.length > hits.length && <button type="button" className="link" onClick={() => setAll(!all)}>{all ? 'Only detections' : `Show all ${det.length} engines`}</button>}</section>}
  </>
}

function FileTab({ r }: { r: Report }) {
  return <div className="filetab">
    <section><h2>File</h2><Rows rows={([['Name', r.file.name], ['Location', r.file.path], ['Size', `${r.file.size.toLocaleString()} bytes`], ['Extension', r.file.extension || '—'], ['Type', r.file.typeName], ['MIME type', r.file.mime], ['Entropy', r.entropy.toFixed(3)], ['Created', r.file.created], ['Modified', r.file.modified], ['Analyzed', `${r.startedAt} in ${((r.durationMs ?? 0) / 1000).toFixed(1)} s`]] as [string, string | undefined][]).filter((x): x is [string, string] => !!x[1])} /></section>
    {r.sections.length > 0 && <section><h2>Sections</h2><table className="tbl"><thead><tr><th>Name</th><th>Offset</th><th>Size</th><th>Access</th><th>Entropy</th></tr></thead><tbody>{r.sections.map((s, i) => <tr key={i}><td>{s.name || '—'}</td><td>{hex(s.offset)}</td><td>{bytes(s.size)}</td><td>{s.flags}</td><td><span className="ent"><i style={{ width: `${(s.entropy / 8) * 100}%` }} className={s.entropy > 7.2 ? 'hot' : ''} /></span>{s.entropy.toFixed(2)}</td></tr>)}</tbody></table></section>}
    {r.nested.length > 0 && <section><h2>Contents</h2><table className="tbl"><tbody>{r.nested.map((n, i) => <tr key={i}><td className="wide">{n.path}</td><td>{n.type ?? (n.encrypted ? 'Encrypted' : '—')}</td><td>{bytes(n.size)}</td><td>{n.sha256 && <Copy value={n.sha256}>{n.sha256.slice(0, 12)}…</Copy>}</td></tr>)}</tbody></table></section>}
    {r.signature.certificates.length > 0 && <section><h2>Certificates</h2>{r.signature.timestamp && <Rows rows={[['Signed', r.signature.timestamp]]} />}{r.signature.certificates.map((c, i) => <details key={i}><summary>{c.subject}</summary><Rows rows={[['Issuer', c.issuer], ['Serial', c.serial], ['Valid', `${c.validFrom.slice(0, 10)} to ${c.validTo.slice(0, 10)}`], ['Thumbprint', c.thumbprint]]} /></details>)}</section>}
    {r.metadata.map((m, i) => <section key={i}><h2>{m.title}</h2>{m.rows.length > 30 ? <details><summary>{m.rows.length} entries</summary><Rows rows={m.rows} /></details> : <Rows rows={m.rows} />}</section>)}
  </div>
}
