import { app, BrowserWindow, clipboard, dialog, ipcMain, session, shell, type IpcMainInvokeEvent } from 'electron'
import { createReadStream, openAsBlob, promises as fs } from 'node:fs'
import { createHash, randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import type { AnalysisEvent, AppState, IntelResult, Report, Settings } from '../shared/types'
import { judge } from '../shared/verdict'
import { EICAR, IntelClient, PROVIDERS } from '../intel'
import { uploadToVt, virustotal } from '../intel/virustotal'
import { AnalysisHost } from './analysis'
import { toHtml } from './export'
import { windowsRoots } from './roots'
import { Store } from './store'
import { Vault } from './vault'

if (process.env.EYESHINE_DATA) app.setPath('userData', process.env.EYESHINE_DATA)
app.setAppUserModelId('app.eyeshine.intelligence')
if (!app.requestSingleInstanceLock()) app.quit()

let win: BrowserWindow | undefined
const here = import.meta.dirname
const devUrl = !app.isPackaged ? process.env.ELECTRON_RENDERER_URL : undefined
const home = devUrl ?? pathToFileURL(join(here, '../renderer/index.html')).href
const LINKS = new Set(['www.virustotal.com', 'bazaar.abuse.ch', 'threatfox.abuse.ch', 'urlhaus.abuse.ch', 'auth.abuse.ch', 'otx.alienvault.com', 'hashlookup.circl.lu'])

function createWindow() {
  win = new BrowserWindow({
    width: 1240, height: 820, minWidth: 940, minHeight: 640, show: false, backgroundColor: '#000000', title: 'EYESHINE Intelligence', icon: join(here, '../../resources/icon.png'),
    titleBarStyle: 'hidden', titleBarOverlay: { color: '#000000', symbolColor: '#8b909b', height: 44 },
    webPreferences: { preload: join(here, '../preload/index.cjs'), sandbox: true, contextIsolation: true, nodeIntegration: false, webviewTag: false, spellcheck: false }
  })
  win.removeMenu()
  win.once('ready-to-show', () => win?.show())
  // Dropped files and links must never navigate the window.
  win.webContents.on('will-navigate', (e) => e.preventDefault())
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  void win.loadURL(home)
}

app.on('second-instance', () => { if (win?.isMinimized()) win.restore(); win?.focus() })
app.on('window-all-closed', () => app.quit())

void app.whenReady().then(async () => {
  const s = session.defaultSession
  s.setPermissionRequestHandler((_w, _p, cb) => cb(false))
  s.setPermissionCheckHandler(() => false)
  // The interface itself is offline. Lookups run in this process through a separate session.
  s.webRequest.onBeforeRequest((d, cb) => cb({ cancel: !/^(?:file|devtools|data|blob):/.test(d.url) && !(devUrl && new URL(d.url).host === new URL(devUrl).host) }))
  const intelSession = session.fromPartition('intel', { cache: false })

  const dir = app.getPath('userData')
  const store = new Store(dir), vault = await new Vault(dir).init()
  const host = new AnalysisHost(join(here, 'worker.js'), join(dir, 'rules'), windowsRoots())
  const request = (url: string, init?: RequestInit) => intelSession.fetch(url, { ...init, credentials: 'omit' })
  const intel = new IntelClient(request, (id) => vault.get(id), (id) => store.settings.lookups && !!store.settings.providers[id])
  const live = new Map<string, Report>()

  const state = (): AppState => ({ settings: store.settings, vaultAvailable: vault.available, version: app.getVersion(), providers: PROVIDERS.map((p) => ({ id: p.id, name: p.name, needsKey: !!p.keyId, keyId: p.keyId, keyUrl: p.keyUrl, enabled: !!store.settings.providers[p.id], hasKey: !!p.keyId && vault.has(p.keyId) })) })
  const send = (e: AnalysisEvent) => { if (win && !win.isDestroyed()) win.webContents.send('analysis', e) }
  const load = async (id: string) => { const r = live.get(id) ?? (await store.report(id)); if (!r) throw new Error('This record no longer exists'); return r }
  const settle = async (r: Report) => { Object.assign(r, judge(r)); await store.save(r); return r }

  const on = <A extends unknown[], R>(ch: string, fn: (...a: A) => R) => ipcMain.handle(ch, (e: IpcMainInvokeEvent, ...a) => {
    if (e.senderFrame !== win?.webContents.mainFrame) throw new Error('Rejected')
    return fn(...(a as A))
  })
  const text = (v: unknown, max = 32_768) => { if (typeof v !== 'string' || !v || v.length > max) throw new Error('Invalid input'); return v }
  const keyId = (v: unknown) => { const k = text(v, 40); if (!PROVIDERS.some((p) => p.keyId === k)) throw new Error('Unknown key'); return k }

  on('state', state)
  on('settings', (p: Partial<Settings>) => { store.update(p ?? {}); return state() })
  on('key:set', async (id: string, v: string) => { const k = text(v, 512).trim(); if (!/^[\x21-\x7e]+$/.test(k)) throw new Error('This does not look like an API key'); await vault.set(keyId(id), k); return state() })
  on('key:remove', (id: string) => { vault.remove(keyId(id)); return state() })
  on('provider:test', async (id: string) => {
    const p = PROVIDERS.find((x) => x.id === id); if (!p) throw new Error('Unknown provider')
    const r = await intel.one(p, EICAR, true)
    return { ok: r.status === 'found' || r.status === 'not-found', message: r.status === 'found' || r.status === 'not-found' ? 'Connected' : r.status === 'no-key' ? 'No key saved' : r.message ?? r.status }
  })
  on('pick', async () => { const r = await dialog.showOpenDialog(win!, { properties: ['openFile', 'dontAddToRecent'] }); return r.canceled ? null : r.filePaths[0] })

  on('analyze', (path: string, password?: string) => {
    const file = text(path), id = randomUUID()
    void (async () => {
      try {
        const r = await host.run(id, file, password ? text(password, 256) : undefined, send)
        live.set(id, r)
        send({ type: 'stage', id, stage: 6 })
        const done: IntelResult[] = []
        const all = await intel.lookup(r.hashes, (x) => { done.push(x); send({ type: 'patch', id, patch: { intel: [...done] } }) })
        r.intel = all
        send({ type: 'stage', id, stage: 7 })
        r.finishedAt = new Date().toISOString(); r.durationMs = Date.now() - Date.parse(r.startedAt)
        await settle(r)
        send({ type: 'done', id, report: r })
      } catch (e) { send({ type: 'failed', id, message: (e as Error).message }) } finally { live.delete(id) }
    })()
    return id
  })
  on('cancel', (id: string) => host.cancel(id))
  on('history', () => store.history())
  on('report', (id: string) => store.report(id))
  on('report:delete', (id: string) => store.remove(id))
  on('history:clear', async () => {
    const r = await dialog.showMessageBox(win!, { type: 'warning', message: 'Delete all local history?', detail: `${store.history().length} reports will be permanently removed.`, buttons: ['Delete all', 'Cancel'], defaultId: 1, cancelId: 1, noLink: true })
    return r.response === 0 ? store.clear() : store.history()
  })
  on('intel:refresh', async (id: string) => { const r = await load(id); r.intel = await intel.lookup(r.hashes, () => {}); return settle(r) })

  on('vt:upload', async (id: string) => {
    const r = await load(id), key = await vault.get('virustotal')
    if (!key) throw new Error('Add a VirusTotal key first')
    if (r.file.size > 650 * 1024 * 1024) throw new Error('VirusTotal accepts files up to 650 MB')
    // The confirmation lives here, so the interface cannot skip it.
    const c = await dialog.showMessageBox(win!, { type: 'warning', message: `Upload "${r.file.name}" to VirusTotal?`, detail: 'The whole file leaves this computer. VirusTotal shares uploads with security vendors and customers, and they cannot be taken back. Do not upload private documents.', buttons: ['Upload file', 'Cancel'], defaultId: 1, cancelId: 1, noLink: true })
    if (c.response !== 0) return r
    const h = createHash('sha256')
    try { for await (const x of createReadStream(r.file.path)) h.update(x) } catch { throw new Error('The original file is no longer available') }
    if (h.digest('hex') !== r.hashes.sha256) throw new Error('The file changed since it was analyzed')
    const out = await uploadToVt(r.file.name, await openAsBlob(r.file.path), r.hashes.sha256, { fetch: request, key }, (m) => win?.webContents.send('upload', m))
    r.intel = [{ provider: virustotal.id, name: virustotal.name, checkedAt: new Date().toISOString(), ...out }, ...r.intel.filter((x) => x.provider !== virustotal.id)]
    return settle(r)
  })
  on('export', async (id: string, format: 'html' | 'json') => {
    const r = await load(id), ext = format === 'json' ? 'json' : 'html'
    const d = await dialog.showSaveDialog(win!, { defaultPath: `${r.file.name.replace(/[^\w.-]+/g, '_')}-report.${ext}`, filters: [{ name: ext.toUpperCase(), extensions: [ext] }] })
    if (d.canceled || !d.filePath) return null
    await fs.writeFile(d.filePath, ext === 'json' ? JSON.stringify({ generator: 'EYESHINE Intelligence', version: app.getVersion(), report: r }, null, 2) : toHtml(r))
    return d.filePath
  })
  on('copy', (t: string) => { if (typeof t !== 'string') throw new Error('Invalid input'); clipboard.writeText(t) })
  on('link', (u: string) => { const x = new URL(text(u, 2048)); if (x.protocol !== 'https:' || !LINKS.has(x.hostname)) throw new Error('Blocked link'); return shell.openExternal(x.href) })
  on('rules', async () => { await shell.openPath(host.rulesDir) })
  createWindow()
})
