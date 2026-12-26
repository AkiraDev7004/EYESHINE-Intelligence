import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import type { Severity, Verdict } from '../../shared/types'

export const api = window.eyeshine
export const VERDICT: Record<Verdict, string> = { malicious: 'Malicious', suspicious: 'Suspicious', undetected: 'Undetected', unknown: 'Unknown' }

export const bytes = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MB` : `${(n / 1073741824).toFixed(2)} GB`)
export const when = (iso: string) => { const d = new Date(iso), t = new Date(); return d.toDateString() === t.toDateString() ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : d.toLocaleDateString([], { day: 'numeric', month: 'short', year: d.getFullYear() === t.getFullYear() ? undefined : 'numeric' }) }
export const hex = (n: number) => '0x' + n.toString(16).toUpperCase()

export const Toast = createContext<(m: string) => void>(() => {})
export function useCopy() { const t = useContext(Toast); return (v: string, what = 'Copied') => { void api.copy(v).then(() => t(what)) } }

/** Click-to-copy text. The whole value stays selectable. */
export function Copy({ value, children, className = '' }: { value: string; children?: ReactNode; className?: string }) {
  const copy = useCopy()
  return <button type="button" className={`copy ${className}`} title="Copy" onClick={() => { if (!window.getSelection()?.toString()) copy(value) }}>{children ?? value}</button>
}
export function Mark({ size = 22 }: { size?: number }) {
  return <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true" className="mark"><path d="M20 30 C14 20 6 12 5 20 C4 30 10 38 17 40 M44 30 C50 20 58 12 59 20 C60 30 54 38 47 40" /><circle cx="21" cy="42" r="10.500" /><circle cx="43" cy="42" r="10.500" /><ellipse cx="23" cy="42" rx="3.200" ry="6.500" /><ellipse cx="41" cy="42" rx="3.200" ry="6.500" /></svg>
}
export const Sev = ({ s }: { s: Severity }) => <span className={`sev sev-${s}`}>{s === 'info' ? 'note' : s}</span>
export const Dot = ({ v }: { v: Verdict }) => <i className={`dot v-${v}`} aria-hidden="true" />
export function Rows({ rows, copyable = true }: { rows: [string, ReactNode][]; copyable?: boolean }) {
  return <dl className="rows">{rows.map(([k, v], i) => <div key={k + i}><dt>{k}</dt><dd>{copyable && typeof v === 'string' && v ? <Copy value={v} /> : v}</dd></div>)}</dl>
}
export function useAsync() {
  const toast = useContext(Toast), [busy, set] = useState(false)
  return [busy, async (f: () => Promise<unknown>) => { set(true); try { await f() } catch (e) { toast((e as Error).message) } finally { set(false) } }] as const
}
export function useKey(key: string, f: () => void) { useEffect(() => { const h = (e: KeyboardEvent) => { if (e.key === key) f() }; window.addEventListener('keydown', h); return () => window.removeEventListener('keydown', h) }) }
