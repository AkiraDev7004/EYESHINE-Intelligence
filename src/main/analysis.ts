import { utilityProcess, type UtilityProcess } from 'electron'
import { existsSync, mkdirSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { AnalysisEvent, Report } from '../shared/types'
import builtin from '../../rules/families.yar?raw'

const LIMIT_MS = 10 * 60_000

/** Owns one disposable engine process per analysis. */
export class AnalysisHost {
  private running = new Map<string, { proc: UtilityProcess; stop: (m: string) => void }>()
  constructor(private readonly worker: string, readonly rulesDir: string, private readonly roots: Promise<string[]>) { mkdirSync(rulesDir, { recursive: true }) }

  private rules() {
    const own = existsSync(this.rulesDir) ? readdirSync(this.rulesDir).filter((f) => /\.yara?$/i.test(f)).map((f) => readFileSync(join(this.rulesDir, f), 'utf8')) : []
    return [builtin, ...own].join('\n')
  }

  async run(id: string, path: string, password: string | undefined, emit: (e: AnalysisEvent) => void): Promise<Report> {
    const roots = await this.roots
    return new Promise((resolve, reject) => {
      const proc = utilityProcess.fork(this.worker, [], { serviceName: 'EYESHINE analysis', stdio: 'ignore', execArgv: ['--max-old-space-size=3072'], env: {} })
      let settled = false
      const end = (f: () => void) => { if (settled) return; settled = true; clearTimeout(timer); this.running.delete(id); proc.kill(); f() }
      const stop = (m: string) => end(() => reject(new Error(m)))
      const timer = setTimeout(() => stop('Analysis took longer than 10 minutes and was stopped'), LIMIT_MS)
      this.running.set(id, { proc, stop })
      proc.on('message', (e: AnalysisEvent) => { if (e.type === 'done') end(() => resolve(e.report)); else if (e.type === 'failed') stop(e.message); else if (!settled) emit(e) })
      proc.on('exit', (code) => stop(`The analysis engine stopped unexpectedly (${code}). The file may be malformed`))
      proc.postMessage({ id, path, rules: this.rules(), passwords: [...new Set([...(password ? [password] : []), '', 'infected'])], roots })
    })
  }
  cancel(id: string) { this.running.get(id)?.stop('Canceled') }
}
