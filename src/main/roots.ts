import { execFile } from 'node:child_process'
import { join } from 'node:path'

/**
 * Node only exposes roots trusted for TLS, which leaves out code-signing-only ones.
 * This reads the public certificates of the Windows root store once per session.
 */
export function windowsRoots(): Promise<string[]> {
  if (process.platform !== 'win32') return Promise.resolve([])
  const ps = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32\\WindowsPowerShell\\v1.0\\powershell.exe')
  const cmd = 'Get-ChildItem Cert:\\LocalMachine\\Root, Cert:\\LocalMachine\\AuthRoot | ForEach-Object { [Convert]::ToBase64String($_.RawData) }'
  return new Promise((done) => {
    execFile(ps, ['-NoProfile', '-NonInteractive', '-Command', cmd], { windowsHide: true, timeout: 20_000, maxBuffer: 16 << 20 }, (err, out) => done(err ? [] : [...new Set(out.split(/\r?\n/).filter(Boolean))]))
  })
}
