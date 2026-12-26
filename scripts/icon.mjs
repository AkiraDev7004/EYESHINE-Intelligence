// Renders resources/logo.svg to resources/icon.png. electron-builder derives the .ico from it.
import { readFileSync } from 'node:fs'
import { chromium } from 'playwright-core'
const b = await chromium.launch({ channel: 'msedge' })
const p = await b.newPage({ viewport: { width: 512, height: 512 } })
await p.setContent(`<style>*{margin:0;background:transparent}svg{display:block}</style>${readFileSync('resources/logo.svg', 'utf8')}`)
await p.screenshot({ path: 'resources/icon.png', omitBackground: true })
await b.close()
