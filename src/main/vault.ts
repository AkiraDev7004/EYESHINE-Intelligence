import { safeStorage } from 'electron'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

/** API keys, encrypted with the operating system's credential protection (DPAPI on Windows). */
export class Vault {
  private data: Record<string, string> = {}
  private readonly file: string
  available = false
  constructor(dir: string) { this.file = join(dir, 'keys.json'); try { this.data = JSON.parse(readFileSync(this.file, 'utf8')) } catch { /* no keys yet */ } }
  async init() { this.available = await safeStorage.isAsyncEncryptionAvailable(); return this }
  has(id: string) { return id in this.data }
  async get(id: string) {
    if (!this.has(id) || !this.available) return undefined
    try { return (await safeStorage.decryptStringAsync(Buffer.from(this.data[id], 'base64'))).result } catch { return undefined }
  }
  async set(id: string, value: string) {
    if (!this.available) throw new Error('Secure storage is unavailable on this system')
    this.data[id] = (await safeStorage.encryptStringAsync(value)).toString('base64'); this.flush()
  }
  remove(id: string) { delete this.data[id]; this.flush() }
  private flush() { writeFileSync(this.file, JSON.stringify(this.data)) }
}
