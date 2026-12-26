import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { STAGES, type AnalysisEvent, type AppState, type HistoryEntry, type Report } from '../../shared/types'
import { ByteMap } from './ByteMap'
import { Results } from './Results'
import { SettingsView } from './Settings'
import { Tap, type Mood } from './Tap'
import { api, bytes, Dot, Mark, Sev, Toast, useAsync, useKey, VERDICT, when } from './ui'

type Job = { id: string; name: string; stage: number; note?: string; progress: number; partial: Partial<Report>; error?: string; path: string }
type View = { at: 'home' } | { at: 'history' } | { at: 'settings' } | { at: 'job' } | { at: 'report'; report: Report }
const base = (p: string) => p.split(/[\\/]/).at(-1) ?? p

export function App() {
  const [state, setState] = useState<AppState | null>(null), [history, setHistory] = useState<HistoryEntry[]>([]), [view, setView] = useState<View>({ at: 'home' }), [job, setJob] = useState<Job | null>(null)
  const [drag, setDrag] = useState(false), [toast, setToast] = useState<string | null>(null), [met, setMet] = useState(false), current = useRef<string | null>(null), early = useRef<AnalysisEvent[]>([])
  const say = useCallback((m: string) => setToast(m), [])
  useEffect(() => { if (!toast) return; const t = setTimeout(() => setToast(null), 2600); return () => clearTimeout(t) }, [toast])
  useEffect(() => { void api.state().then(setState); void api.history().then(setHistory) }, [])

  const apply = useCallback((e: AnalysisEvent) => {
    if (e.id !== current.current) return
    if (e.type === 'done') { current.current = null; setJob(null); setView((v) => (v.at === 'job' ? { at: 'report', report: e.report } : v)); void api.history().then(setHistory); return }
    setJob((j) => !j ? j : e.type === 'stage' ? { ...j, stage: e.stage, note: e.note, progress: 0 } : e.type === 'progress' ? { ...j, progress: e.value } : e.type === 'patch' ? { ...j, partial: { ...j.partial, ...e.patch } } : { ...j, error: e.message })
    if (e.type === 'failed') current.current = null
  }, [])
  useEffect(() => api.onAnalysis((e) => { if (current.current === '') early.current.push(e); else apply(e) }), [apply])

  const analyze = useCallback(async (path: string, password?: string) => {
    if (!path) return say('Only files from this computer can be analyzed')
    if (current.current !== null) return say('One file at a time')
    current.current = ''; early.current = []
    setJob({ id: '', name: base(path), stage: 0, progress: 0, partial: {}, path }); setView({ at: 'job' })
    try {
      const id = await api.analyze(path, password)
      current.current = id; setJob((j) => j && { ...j, id })
      early.current.splice(0).forEach(apply)
    } catch (e) { current.current = null; setJob((j) => j && { ...j, error: (e as Error).message }) }
  }, [apply, say])
  const pick = useCallback(async () => { const p = await api.pickFile(); if (p) void analyze(p) }, [analyze])

  const named = !!state?.settings.username
  useEffect(() => {
    let depth = 0
    const files = (e: DragEvent) => e.dataTransfer?.types.includes('Files')
    const over = (e: DragEvent) => { e.preventDefault(); if (e.dataTransfer) e.dataTransfer.dropEffect = named && files(e) ? 'copy' : 'none' }
    const enter = (e: DragEvent) => { if (files(e) && named) { depth++; setDrag(true) } }, leave = () => { if (--depth <= 0) { depth = 0; setDrag(false) } }
    const drop = (e: DragEvent) => { e.preventDefault(); depth = 0; setDrag(false); const f = e.dataTransfer?.files; if (!f?.length || !named) return; if (f.length > 1) say('Analyzing the first file'); void analyze(api.pathFor(f[0])) }
    window.addEventListener('dragover', over); window.addEventListener('dragenter', enter); window.addEventListener('dragleave', leave); window.addEventListener('drop', drop)
    return () => { window.removeEventListener('dragover', over); window.removeEventListener('dragenter', enter); window.removeEventListener('dragleave', leave); window.removeEventListener('drop', drop) }
  }, [analyze, named, say])
  useKey('Escape', () => { if (view.at !== 'job' || job?.error) setView({ at: 'home' }) })

  if (!state) return <div className="app"><div className="titlebar" /></div>
  const open = async (id: string) => { const r = await api.report(id); if (r) setView({ at: 'report', report: r }); else say('This report could not be read') }
  const nav = (at: 'home' | 'history' | 'settings') => setView(at === 'home' && job && !job.error ? { at: 'job' } : { at })
  const on = view.at === 'job' || view.at === 'report' ? 'home' : view.at
  return (
    <Toast.Provider value={say}>
      <div className={`app ${state.settings.reduceMotion ? 'calm' : ''} ${drag ? 'dragging' : ''}`}>
        <div className="titlebar"><button type="button" className="brand" disabled={!named} onClick={() => nav('home')} aria-label="EYESHINE Intelligence, home"><Mark /><b>EYESHINE</b><span>Intelligence</span></button>
          {named && <nav>{([['home', 'Analyze'], ['history', 'History'], ['settings', 'Settings']] as const).map(([k, l]) => <button key={k} type="button" aria-current={on === k ? 'page' : undefined} onClick={() => nav(k)}>{l}</button>)}</nav>}</div>
        {!named ? <Welcome onDone={async (n) => { setState(await api.saveSettings({ username: n })); setMet(true) }} />
          : view.at === 'home' ? <Home name={state.settings.username!} fresh={met} drag={drag} history={history} onPick={pick} onOpen={open} onAll={() => setView({ at: 'history' })} />
          : view.at === 'job' && job ? <Working job={job} onHome={() => { setJob(null); setView({ at: 'home' }) }} onRetry={() => { void analyze(job.path) }} />
          : view.at === 'report' ? <Results key={view.report.id} report={view.report} state={state} onAgain={analyze} onSettings={() => setView({ at: 'settings' })} onReport={(r) => { setView((v) => (v.at === 'report' && v.report.id === r.id ? { at: 'report', report: r } : v)); void api.history().then(setHistory) }} />
          : view.at === 'history' ? <History list={history} onOpen={open} onChange={setHistory} />
          : view.at === 'settings' ? <SettingsView state={state} onState={setState} /> : null}
        <div className="toast" role="status" data-on={!!toast}>{toast}</div>
      </div>
    </Toast.Provider>
  )
}

function Welcome({ onDone }: { onDone: (n: string) => Promise<void> }) {
  const [name, setName] = useState(''), [hi, setHi] = useState(false), [busy, run] = useAsync(), ok = name.trim()
  return <main className={`welcome ${hi ? 'hi' : ''}`}>
    <div className="stagey"><Tap mood={hi ? 'clear' : 'greet'} size={420} /></div>
    <form className="ask" onSubmit={(e) => { e.preventDefault(); if (!ok || busy || hi) return; setHi(true); setTimeout(() => void run(() => onDone(ok)), 1700) }}>
      {hi ? <h1 role="status">Aye-aye, {ok}.</h1> : <><h1><label htmlFor="name">I’m Tap. Who are you?</label></h1><div className="inline"><input id="name" autoFocus maxLength={32} autoComplete="off" spellCheck={false} placeholder="Your name" value={name} onChange={(e) => setName(e.target.value)} /><button className="btn primary" disabled={!ok}>Start</button></div></>}
    </form>
  </main>
}

function Home({ name, fresh, drag, history, onPick, onOpen, onAll }: { name: string; fresh: boolean; drag: boolean; history: HistoryEntry[]; onPick: () => void; onOpen: (id: string) => void; onAll: () => void }) {
  const [mood, setMood] = useState<Mood>('greet')
  useEffect(() => { const t = setTimeout(() => setMood('idle'), 4000); return () => clearTimeout(t) }, [])
  const hello = useMemo(() => { const h = new Date().getHours(); return fresh ? 'Ready when you are' : h < 5 ? 'Up late' : h < 12 ? 'Good morning' : h < 18 ? 'Good afternoon' : 'Good evening' }, [fresh])
  return <main className={`home ${history.length ? '' : 'blank'}`}>
    <div className="desk"><Tap mood={drag ? 'alert' : mood} size={380} /><div className="prompt"><h1>{drag ? 'Drop it here' : <>{hello}, {name}.</>}</h1><div><button type="button" className="btn primary big" onClick={onPick}>Choose a file</button><span className="dim">or drop one anywhere</span></div></div></div>
    <div className="recent">{history.length > 0 && <><div className="rh"><h2>Recent</h2>{history.length > 5 && <button type="button" className="link" onClick={onAll}>All {history.length}</button>}</div><Ledger list={history.slice(0, 5)} onOpen={onOpen} /></>}</div>
  </main>
}

function Ledger({ list, onOpen, onDelete }: { list: HistoryEntry[]; onOpen: (id: string) => void; onDelete?: (id: string) => void }) {
  return <ul className="ledger">{list.map((h) => <li key={h.id}><button type="button" className="lr" onClick={() => onOpen(h.id)}><span className="ln">{h.name}</span><span className={`lv v-${h.verdict}`}><Dot v={h.verdict} />{VERDICT[h.verdict]}{h.family ? `, ${h.family}` : ''}</span><span className="lt">{h.typeName}</span><span className="ls">{h.ratio ? `${h.ratio.hits}/${h.ratio.total}` : ''}</span><span className="lw">{when(h.analyzedAt)}</span></button>{onDelete && <button type="button" className="x" aria-label={`Delete ${h.name}`} title="Delete" onClick={() => onDelete(h.id)}>×</button>}</li>)}</ul>
}

function History({ list, onOpen, onChange }: { list: HistoryEntry[]; onOpen: (id: string) => void; onChange: (h: HistoryEntry[]) => void }) {
  const [q, setQ] = useState(''), [, run] = useAsync(), n = q.toLowerCase(), shown = list.filter((h) => !n || [h.name, h.sha256, h.family, h.verdict, h.typeName].some((x) => x?.toLowerCase().includes(n)))
  return <main className="history"><div className="bar"><h1>History</h1>{list.length > 0 && <><input type="search" placeholder="Name, hash or family" aria-label="Search history" value={q} onChange={(e) => setQ(e.target.value)} /><button type="button" className="btn" onClick={() => run(async () => onChange(await api.clearHistory()))}>Clear history</button></>}</div>
    {shown.length ? <Ledger list={shown} onOpen={onOpen} onDelete={(id) => run(async () => onChange(await api.deleteReport(id)))} /> : <div className="hollow"><Tap mood={list.length ? 'unknown' : 'idle'} size={220} /><p className="none">{list.length ? 'No matches' : 'Nothing analyzed yet'}</p></div>}
  </main>
}

function Working({ job, onHome, onRetry }: { job: Job; onHome: () => void; onRetry: () => void }) {
  const p = job.partial, [, run] = useAsync()
  const canceled = job.error === 'Canceled'
  useEffect(() => { if (canceled) onHome() }, [canceled, onHome])
  const reveal = job.stage > 1 ? 1 : job.stage === 1 ? job.progress : 0
  const facts = ([['Type', p.file?.typeName], ['Size', p.file?.size ? bytes(p.file.size) : undefined], ['SHA-256', p.hashes?.sha256], ['Signature', job.stage > 2 ? p.signature?.summary ?? undefined : undefined], ['Family', p.family]] as [string, string | undefined][]).filter((x) => x[1])
  return <main className="working">
    <div className="desk"><Tap mood={job.error ? 'failed' : 'work'} size={380} follow={false} />
      <div className="prompt"><h1>{job.name}</h1>
        {job.error ? <><p className="bad" role="alert">{job.error}</p><div><button type="button" className="btn primary" onClick={onRetry}>Try again</button><button type="button" className="btn" onClick={onHome}>Back</button></div></>
          : <><ol className="stages">{STAGES.map((s, i) => <li key={s} data-s={i < job.stage ? 'done' : i === job.stage ? 'now' : 'next'} aria-current={i === job.stage ? 'step' : undefined}><i />{s}{i === job.stage && job.stage === 1 && job.progress > 0 && <small>{Math.round(job.progress * 100)}%</small>}</li>)}</ol><p className="note" role="status">{job.note ?? ''}</p></>}
      </div></div>
    <div className="live"><div className="meter" aria-hidden="true"><i style={{ width: `${job.error ? 0 : ((job.stage + (job.stage === 1 ? job.progress : 0.5)) / STAGES.length) * 100}%` }} /></div>
      {p.byteMap && p.file && <ByteMap report={{ byteMap: p.byteMap, file: p.file, sections: p.sections ?? [], findings: p.findings ?? [] }} reveal={reveal} />}
      <div className="cols"><dl className="rows">{facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl><ul className="brief">{(p.findings ?? []).slice(0, 6).map((f, i) => <li key={i}><Sev s={f.severity} /><span>{f.title}</span></li>)}</ul></div>
      {!job.error && <button type="button" className="btn stop" disabled={!job.id || job.stage > 5} onClick={() => run(() => api.cancel(job.id))}>Cancel</button>}
    </div>
  </main>
}
