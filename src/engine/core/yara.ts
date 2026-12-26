import type { RuleMatch, Severity } from '../../shared/types'
// @ts-expect-error package ships no types
import createYara from 'libyara-wasm'

interface Vec<T> { size(): number; get(i: number): T; delete(): void }
interface RawMatch {
  ruleName: string
  metadata: Vec<{ identifier: string; data: string }>
  resolvedMatches: Vec<{ location: number; matchLength: number; data: string; stringIdentifier: string }>
}
interface RawResult { compileErrors: Vec<{ message: string; lineNumber: number; warning: boolean }>; matchedRules: Vec<RawMatch>; delete(): void }

/** Copies a WASM vector out and frees it. Skipping the free exhausts the module after a few dozen scans. */
const list = <T>(v: Vec<T>) => { const a = Array.from({ length: v.size() }, (_, i) => v.get(i)); v.delete(); return a }
type Module = { run(buf: ArrayBuffer | string, rules: string): RawResult }
let mod: Promise<Module> | undefined, uses = 0

export const YARA_LIMIT = 64 * 1024 * 1024

export async function scan(buf: Buffer, rules: string, source?: string): Promise<{ matches: RuleMatch[]; errors: string[] }> {
  if (uses++ >= 16) { mod = undefined; uses = 0 }
  mod ??= createYara() as Promise<Module>
  const y = await mod
  const view = buf.subarray(0, YARA_LIMIT)
  let r: RawResult
  try { r = y.run(view.buffer.slice(view.byteOffset, view.byteOffset + view.length) as ArrayBuffer, rules) } catch (e) {
    mod = undefined
    throw e instanceof Error ? e : new Error('scanner ran out of memory')
  }
  const errors = list(r.compileErrors).filter((e) => !e.warning).map((e) => `line ${e.lineNumber}: ${e.message}`)
  const matches = list(r.matchedRules).map((m): RuleMatch => {
    const meta = Object.fromEntries(list(m.metadata).map((x) => [x.identifier, x.data]))
    return {
      rule: m.ruleName,
      family: meta.family,
      description: meta.description,
      severity: (['high', 'medium', 'low', 'info'].includes(meta.severity) ? meta.severity : 'medium') as Severity,
      strings: list(m.resolvedMatches).slice(0, 40).map((s) => {
        const at = Number(s.location)
        const raw = view.subarray(at, at + Math.min(Number(s.matchLength), 96))
        const wide = raw.length > 3 && raw[1] === 0 && raw[3] === 0
        const text = raw.toString(wide ? 'utf16le' : 'latin1')
        return { id: s.stringIdentifier, offset: at, data: /^[\x20-\x7e]+$/.test(text) ? text : raw.toString('hex') }
      }),
      source
    }
  })
  r.delete()
  return { matches, errors }
}
