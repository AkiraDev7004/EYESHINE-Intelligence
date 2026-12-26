import { mkdirSync, promises as fs, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { HistoryEntry, Report, Settings } from '../shared/types'

const DEFAULTS: Settings = { username: null, lookups: true, providers: { virustotal: true, malwarebazaar: true, threatfox: true, urlhaus: true, otx: true, hashlookup: false }, reduceMotion: false }
const ID = /^[a-f0-9-]{36}$/

function readJson<T>(p: string, fallback: T): T {
  try { return JSON.parse(readFileSync(p, 'utf8')) as T } catch (e) {
    // Keep a damaged file for inspection instead of silently overwriting it.
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') try { renameSync(p, `${p}.damaged`) } catch { /* locked */ }
    return fallback
  }
}
function writeJson(p: string, v: unknown) { writeFileSync(p + '.tmp', JSON.stringify(v)); renameSync(p + '.tmp', p) }

/** Plain files under the app's data folder. Nothing here is ever sent anywhere. */
export class Store {
  settings: Settings
  private index: HistoryEntry[]
  private readonly reports: string
  constructor(private readonly dir: string) {
    this.reports = join(dir, 'reports'); mkdirSync(this.reports, { recursive: true })
    const s = readJson<Partial<Settings>>(join(dir, 'settings.json'), {})
    this.settings = { ...DEFAULTS, ...s, providers: { ...DEFAULTS.providers, ...s.providers } }
    this.index = readJson<HistoryEntry[]>(join(dir, 'history.json'), [])
  }
  update(p: Partial<Settings>) {
    const n = { ...this.settings }
    if ('username' in p) n.username = typeof p.username === 'string' && p.username.trim() ? p.username.trim().slice(0, 32) : null
    if (typeof p.lookups === 'boolean') n.lookups = p.lookups
    if (typeof p.reduceMotion === 'boolean') n.reduceMotion = p.reduceMotion
    if (p.providers) n.providers = { ...n.providers, ...Object.fromEntries(Object.entries(p.providers).filter(([k, v]) => k in DEFAULTS.providers && typeof v === 'boolean')) }
    this.settings = n; writeJson(join(this.dir, 'settings.json'), n)
  }
  history() { return this.index }
  async save(r: Report) {
    const vt = r.intel.find((i) => i.ratio)?.ratio
    const e: HistoryEntry = { id: r.id, name: r.file.name, size: r.file.size, sha256: r.hashes.sha256, typeName: r.file.typeName, verdict: r.verdict, family: r.family, ratio: vt, analyzedAt: r.startedAt }
    const p = this.path(r.id); await fs.writeFile(p + '.tmp', JSON.stringify(r)); await fs.rename(p + '.tmp', p)
    const i = this.index.findIndex((x) => x.id === r.id)
    this.index = i < 0 ? [e, ...this.index] : this.index.map((x) => (x.id === r.id ? e : x))
    this.flush()
  }
  async report(id: string): Promise<Report | null> { try { return JSON.parse(await fs.readFile(this.path(id), 'utf8')) as Report } catch { return null } }
  async remove(id: string) { await fs.rm(this.path(id), { force: true }); this.index = this.index.filter((x) => x.id !== id); this.flush(); return this.index }
  async clear() { await fs.rm(this.reports, { recursive: true, force: true }); mkdirSync(this.reports, { recursive: true }); this.index = []; this.flush(); return this.index }
  private flush() { writeJson(join(this.dir, 'history.json'), this.index) }
  private path(id: string) { if (!ID.test(id)) throw new Error('Invalid record id'); return join(this.reports, `${id}.json`) }
}
