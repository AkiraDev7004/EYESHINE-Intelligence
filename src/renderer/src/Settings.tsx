import { useState } from 'react'
import type { AppState, ProviderInfo } from '../../shared/types'
import { api, useAsync } from './ui'

function KeyRow({ keyId, list, available, onState }: { keyId: string; list: ProviderInfo[]; available: boolean; onState: (s: AppState) => void }) {
  const [v, setV] = useState(''), [msg, setMsg] = useState<{ ok: boolean; message: string } | null>(null), [busy, run] = useAsync(), p = list[0]
  const name = keyId === 'abusech' ? 'abuse.ch' : p.name
  return <form className="keyrow" onSubmit={(e) => { e.preventDefault(); void run(async () => { onState(await api.setKey(keyId, v)); setV(''); setMsg(null); setMsg(await api.testProvider(p.id)) }) }}>
    <div><label htmlFor={'k-' + keyId}>{name}</label>{list.length > 1 && <small>{list.map((x) => x.name).join(', ')}</small>}</div>
    <input id={'k-' + keyId} type="password" autoComplete="off" spellCheck={false} disabled={!available} placeholder={p.hasKey ? 'Key saved' : 'API key'} value={v} onChange={(e) => setV(e.target.value)} />
    <div className="acts">{v ? <button className="btn primary" disabled={busy}>Save</button> : p.hasKey ? <><button type="button" className="btn" disabled={busy} onClick={() => run(async () => { setMsg(null); setMsg(await api.testProvider(p.id)) })}>Test</button><button type="button" className="btn" disabled={busy} onClick={() => run(async () => { onState(await api.removeKey(keyId)); setMsg(null) })}>Remove</button></> : <button type="button" className="link" onClick={() => run(() => api.openLink(p.keyUrl!))}>Get a key</button>}</div>
    {msg && <p role="status" className={msg.ok ? 'good' : 'bad'}>{msg.message}</p>}
  </form>
}

export function SettingsView({ state, onState }: { state: AppState; onState: (s: AppState) => void }) {
  const { settings: s, providers } = state, [name, setName] = useState(s.username ?? ''), [, run] = useAsync()
  const save = (p: Parameters<typeof api.saveSettings>[0]) => run(async () => onState(await api.saveSettings(p)))
  const keys = [...new Set(providers.flatMap((p) => (p.keyId ? [p.keyId] : [])))]
  return <main className="settings">
    <h1>Settings</h1>
    <section><h2>Name</h2><form className="inline" onSubmit={(e) => { e.preventDefault(); if (name.trim()) void save({ username: name }) }}><input aria-label="Name" maxLength={32} value={name} onChange={(e) => setName(e.target.value)} />{name.trim() && name.trim() !== s.username && <button className="btn primary">Save</button>}</form></section>
    <section><h2>API keys</h2>{!state.vaultAvailable && <p className="bad">Secure storage is unavailable, so keys cannot be saved</p>}{keys.map((k) => <KeyRow key={k} keyId={k} list={providers.filter((p) => p.keyId === k)} available={state.vaultAvailable} onState={onState} />)}</section>
    <section><h2>Lookups</h2>
      <label className="switch"><span>Look up file hashes online</span><input type="checkbox" role="switch" checked={s.lookups} onChange={(e) => save({ lookups: e.target.checked })} /></label>
      <div className="sub" aria-disabled={!s.lookups}>{providers.map((p) => <label key={p.id} className="switch"><span>{p.name}{p.needsKey && !p.hasKey && <small>no key</small>}</span><input type="checkbox" role="switch" disabled={!s.lookups} checked={p.enabled} onChange={(e) => save({ providers: { [p.id]: e.target.checked } })} /></label>)}</div>
    </section>
    <section><h2>Detection rules</h2><button type="button" className="btn" onClick={() => run(() => api.openRulesFolder())}>Open YARA folder</button></section>
    <section><h2>Display</h2><label className="switch"><span>Reduce motion</span><input type="checkbox" role="switch" checked={s.reduceMotion} onChange={(e) => save({ reduceMotion: e.target.checked })} /></label></section>
    <p className="dim">EYESHINE Intelligence {state.version}</p>
  </main>
}
