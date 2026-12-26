import { useMemo, useState } from 'react'
import type { ConfigBlock, ConfigField, FieldState } from '../../shared/types'
import { Copy, useCopy } from './ui'

const STATES: [FieldState, string][] = [['extracted', 'Extracted'], ['partial', 'Partial'], ['encrypted', 'Encrypted'], ['unknown', 'Unknown'], ['unrecovered', 'Not recovered']]
const LABEL = Object.fromEntries(STATES) as Record<FieldState, string>

const flat = (f: ConfigField[]): ConfigField[] => f.flatMap((x) => (Array.isArray(x.value) ? flat(x.value) : [x]))
const isList = (f: ConfigField[]) => f.length > 0 && f.every((x, i) => x.key === String(i))
/** Plain name/value structure, with states kept only where a value is missing or incomplete. */
function toJson(f: ConfigField[]): unknown {
  const v = (x: ConfigField): unknown => Array.isArray(x.value) ? toJson(x.value) : x.state === 'extracted' ? x.value : { value: x.value, state: x.state }
  if (isList(f)) return f.map(v)
  const o: Record<string, unknown> = {}
  for (const x of f) { let k = x.key; for (let i = 2; k in o; i++) k = `${x.key} (${i})`; o[k] = v(x) }
  return o
}

function Value({ f }: { f: ConfigField }) {
  const [raw, setRaw] = useState(false)
  if (f.value === null) return <em>{f.state === 'extracted' ? 'null' : f.state === 'unrecovered' ? 'set at run time' : 'no static value'}</em>
  if (f.value === '') return <em>empty</em>
  const v = String(f.value)
  return <><Copy value={v} className={typeof f.value === 'string' ? '' : 'lit'} />{f.raw && f.raw !== v && <button type="button" className="rawtoggle" onClick={() => setRaw(!raw)}>{raw ? 'hide stored' : 'stored as'}</button>}{raw && <Copy value={f.raw!} className="rawvalue" />}</>
}

function Field({ f, depth, only }: { f: ConfigField; depth: number; only: FieldState | null }) {
  const [open, setOpen] = useState(!/certificate/i.test(f.role ?? ''))
  if (Array.isArray(f.value)) {
    if (only && !flat([f]).some((x) => x.state === only)) return null
    return <>
      <div className="cf group" style={{ '--d': depth } as React.CSSProperties}><button type="button" className="ck" aria-expanded={open} onClick={() => setOpen(!open)}><span><i className="caret" />{f.key}</span>{f.role && <small>{f.role}</small>}</button><div className="cv"><em>{f.value.length} {f.value.length === 1 ? 'value' : 'values'}</em></div><div className="cm">{f.method}</div></div>
      {open && f.value.map((x, i) => <Field key={x.key + i} f={x} depth={depth + 1} only={only} />)}
    </>
  }
  if (only && f.state !== only) return null
  return <div className={`cf s-${f.state}`} style={{ '--d': depth } as React.CSSProperties}><div className="ck"><span>{f.key}</span>{f.role && <small>{f.role}</small>}</div><div className="cv"><Value f={f} /></div><div className="cm"><b>{LABEL[f.state]}</b><span>{f.method}, {f.confidence}</span></div></div>
}

function Block({ b }: { b: ConfigBlock }) {
  const [json, setJson] = useState(false), [only, setOnly] = useState<FieldState | null>(null), copy = useCopy()
  const all = useMemo(() => flat(b.fields), [b]), text = useMemo(() => JSON.stringify({ family: b.family, type: b.type, source: b.source, config: toJson(b.fields) }, null, 2), [b])
  return (
    <section className={`config ${b.identified ? 'known' : ''}`}>
      <header>
        <div><h2>{b.family}</h2><p>{b.type}{b.source && <> in <code>{b.source}</code></>}</p><p className="dim">{b.method}, {b.confidence} confidence</p></div>
        <div className="acts"><div className="seg" role="group"><button type="button" aria-pressed={!json} onClick={() => setJson(false)}>Fields</button><button type="button" aria-pressed={json} onClick={() => setJson(true)}>JSON</button></div><button type="button" className="btn" onClick={() => copy(text, 'Configuration copied')}>Copy JSON</button></div>
      </header>
      {json ? <pre className="json">{text.split('\n').map((l, i) => <Line key={i} l={l} />)}</pre> : <>
        <div className="legend">{STATES.map(([s, l]) => { const n = all.filter((x) => x.state === s).length; return n ? <button key={s} type="button" className={`s-${s}`} aria-pressed={only === s} onClick={() => setOnly(only === s ? null : s)}><i />{l} <b>{n}</b></button> : null })}</div>
        <div className="fields">{b.fields.map((f, i) => <Field key={f.key + i} f={f} depth={0} only={only} />)}</div>
      </>}
    </section>
  )
}
function Line({ l }: { l: string }) {
  const m = /^(\s*)("(?:\\.|[^"\\])*")(: )(.*)$/.exec(l)
  return <div>{m ? <>{m[1]}<span className="jk">{m[2]}</span>{m[3]}<span className={m[4].startsWith('"') ? 'js' : 'jn'}>{m[4]}</span></> : <span className={/^\s*"/.test(l) ? 'js' : undefined}>{l}</span>}</div>
}

export function ConfigTab({ blocks }: { blocks: ConfigBlock[] }) {
  if (!blocks.length) return <p className="none">No configuration recovered</p>
  return <div className="configs">{blocks.map((b, i) => <Block key={i} b={b} />)}</div>
}
