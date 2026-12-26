// Smoke test for the packaged build. Its fuses block the Node inspector, so this attaches through DevTools instead.
import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
const exe = process.argv[2] ?? 'release/win-unpacked/EYESHINE Intelligence.exe'
const p = spawn(exe, ['--remote-debugging-port=9333'], { env: { ...process.env, EYESHINE_DATA: mkdtempSync(join(tmpdir(), 'eyeshine-pkg-')) }, stdio: 'ignore' })
try {
  let b; for (let i = 0; i < 40 && !b; i++) { await new Promise((r) => setTimeout(r, 500)); b = await chromium.connectOverCDP('http://127.0.0.1:9333').catch(() => undefined) }
  assert.ok(b, 'app did not start'); const w = b.contexts()[0].pages()[0]
  await w.fill('#name', 'Mika'); await w.click('text=Start'); await w.waitForSelector('.home')
  for (const [f, family] of [['fixture-xworm.exe', /XWorm/], ['locked.7z', /XWorm/], ['bundle.exe', /Discord RAT/]]) {
    await w.click('.titlebar nav >> text=Analyze'); await w.waitForSelector('.home')
    const cdp = await w.context().newCDPSession(w), at = { x: 600, y: 300, data: { items: [], files: [resolve('test/.build', f)], dragOperationsMask: 1 } }
    for (const type of ['dragEnter', 'dragOver', 'drop']) await cdp.send('Input.dispatchDragEvent', { type, ...at })
    await w.waitForSelector('.results', { timeout: 60000 }); assert.match(await w.textContent('.call'), family); console.log('ok', f)
  }
  await b.close()
} finally { p.kill() }
