// Drives the built app through its main flows. Usage: npm run build && node test/e2e.mjs [screenshot dir] [packaged exe]
import { _electron } from 'playwright-core'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const shots = process.argv[2], exe = process.argv[3], data = mkdtempSync(join(tmpdir(), 'eyeshine-e2e-'))
if (shots) mkdirSync(shots, { recursive: true })
const launch = () => _electron.launch({ executablePath: exe, args: exe ? [] : ['.'], env: { ...process.env, EYESHINE_DATA: data } })
let app = await launch(), w = await app.firstWindow()
const errors = []
const watch = () => { w.on('pageerror', (e) => errors.push(e.message)); w.on('console', (m) => m.type() === 'error' && errors.push(m.text())) }
watch()
const shot = async (n) => { if (shots) await w.screenshot({ path: join(shots, n + '.jpg'), type: 'jpeg', quality: 80 }) }
const analyze = async (file) => {
  await app.evaluate(({ dialog }, f) => { dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [f] }) }, resolve(file))
  await w.click('.titlebar nav button:has-text("Analyze")'); await w.click('text=Choose a file')
}

await w.waitForTimeout(3200); await shot('01-welcome')
await w.fill('#name', 'Mika'); await w.click('text=Start'); await w.waitForTimeout(900); await shot('02-hello')
await w.waitForSelector('.home'); await w.waitForTimeout(800); await shot('03-home')

const sample = 'test/.build/fixture-async.exe'
if (existsSync(sample)) {
  await analyze(sample); await w.waitForSelector('.results', { timeout: 60000 }); await w.waitForTimeout(700)
  assert.match(await w.textContent('.call'), /Malicious.*AsyncRAT/); assert.match(await w.textContent('.fields'), /c2\.example-fixture\.net:6606/); await shot('05-config')
  await w.click('.seg >> text=JSON'); await shot('06-json')
  for (const [i, t] of ['Overview', 'Findings', 'Network', 'Strings', 'Intelligence', 'File'].entries()) { await w.click(`.tabs >> text=${t}`); await w.waitForTimeout(300); await shot(`1${i}-${t.toLowerCase()}`) }
  await w.click('.tabs >> text=Overview'); await w.click('.rows .copy >> nth=0'); assert.match(await app.evaluate(({ clipboard }) => clipboard.readText()), /^[a-f0-9]{64}$/)
  const out = join(data, 'report.html'); await app.evaluate(({ dialog }, f) => { dialog.showSaveDialog = async () => ({ canceled: false, filePath: f }) }, out)
  await w.click('text=Export report'); await w.waitForTimeout(500); assert.match(readFileSync(out, 'utf8'), /AsyncMutex_fixture/)
}
await analyze(process.execPath); await w.waitForTimeout(1300); await shot('04-working')
await w.waitForSelector('.results', { timeout: 120000 }); await w.waitForTimeout(700); assert.match(await w.textContent('.call'), /Unknown/); await shot('20-unknown'); assert.match(await w.textContent('.pane'), /Intact, chains to a trusted root/)
if (existsSync('test/.build/run.ps1')) { await analyze('test/.build/run.ps1'); await w.waitForSelector('.results.v-suspicious', { timeout: 60000 }); await w.waitForTimeout(700); await shot('21-suspicious') }
if (existsSync('test/.build/fixture-discord.exe')) {
  // A genuine operating-system style drop, path included.
  await w.click('.titlebar nav >> text=Analyze'); const cdp = await w.context().newCDPSession(w), at = { x: 600, y: 300, data: { items: [], files: [resolve('test/.build/fixture-discord.exe')], dragOperationsMask: 1 } }
  await cdp.send('Input.dispatchDragEvent', { type: 'dragEnter', ...at }); await cdp.send('Input.dispatchDragEvent', { type: 'dragOver', ...at }); await w.waitForTimeout(400); await shot('23-drag')
  await cdp.send('Input.dispatchDragEvent', { type: 'drop', ...at }); await w.waitForSelector('.results.v-malicious', { timeout: 60000 }); await w.waitForTimeout(700); await shot('24-discord'); assert.match(await w.textContent('.call'), /Discord RAT/); assert.match(await w.textContent('.fields'), /1012345678901234567/)
}
if (existsSync('test/.build/empty.bin')) { await analyze('test/.build/empty.bin'); await w.waitForSelector('[role=alert]'); await w.waitForTimeout(600); await shot('22-failed'); await w.click('text=Back') }

await w.click('.titlebar nav >> text=Settings'); await w.waitForTimeout(300)
await w.fill('#k-otx', 'fixture-key-not-real'); await app.evaluate(({ session }) => { session.fromPartition('intel', { cache: false }).fetch = async () => new Response('{}', { status: 403 }) })
await w.click('.keyrow >> text=Save'); await w.waitForSelector('.keyrow .bad', { timeout: 30000 }); assert.equal(await w.textContent('.keyrow .bad'), 'Key was rejected'); await shot('30-settings')
assert.ok(!readFileSync(join(data, 'keys.json'), 'utf8').includes('fixture-key-not-real'), 'key must not be stored in plain text')
await w.click('.titlebar nav >> text=History'); await w.waitForTimeout(300); await shot('31-history')
const before = await w.locator('.ledger li').count(); await w.click('.ledger .x >> nth=0'); await w.waitForTimeout(300); assert.equal(await w.locator('.ledger li').count(), before - 1); assert.equal(readdirSync(join(data, 'reports')).length, before - 1)

await app.close(); app = await launch(); w = await app.firstWindow(); watch()
await w.waitForSelector('.home'); assert.match(await w.textContent('.prompt h1'), /Mika/); await w.waitForTimeout(700); await shot('40-return')
await app.close()
assert.deepEqual(errors, [])
console.log('e2e passed')
