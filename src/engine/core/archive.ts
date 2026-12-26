import SevenZip from '7z-wasm'

export interface ArchiveEntry { path: string; size: number; encrypted: boolean; folder: boolean }
export interface ArchiveResult { entries: ArchiveEntry[]; files: Map<string, Buffer>; locked: boolean; skipped?: string; passwordUsed?: string }

const MAX_TOTAL = 384 * 1024 * 1024
const MAX_ENTRIES = 20_000

async function run(data: Buffer, args: (name: string) => string[]) {
  const lines: string[] = []
  const z = await SevenZip({ print: (s: string) => lines.push(s), printErr: (s: string) => lines.push(s) })
  z.FS.mkdir('/w'); z.FS.chdir('/w')
  z.FS.writeFile('/w/sample.bin', data)
  let code = 0
  try { code = (z.callMain(args('/w/sample.bin')) as unknown as number) ?? 0 } catch (e) {
    code = (e as { status?: number }).status ?? 2
  }
  return { z, lines, code, text: lines.join('\n') }
}

/** Lists and unpacks in WebAssembly memory. Nothing from the archive reaches the disk. */
export async function unpack(data: Buffer, passwords: string[]): Promise<ArchiveResult> {
  let entries: ArchiveEntry[] = []
  let headerLocked = true
  let pwds = passwords
  for (const p of passwords) {
    const { lines, text } = await run(data, (f) => ['l', '-slt', '-sccUTF-8', `-p${p}`, f])
    if (/Can(?:no|')t open (?:the file )?as archive|Is not archive/i.test(text)) throw new Error('Not a readable archive')
    // Without a usable password the module either says so or aborts at the prompt before printing a type.
    if (/Cannot open encrypted archive|Wrong password/i.test(text) || !/^Type = /m.test(text)) continue
    headerLocked = false
    entries = parseListing(lines)
    if (/^Type = 7z/m.test(text) && entries.length) pwds = [p, ...passwords.filter((x) => x !== p)]
    break
  }
  if (headerLocked) return { entries: [], files: new Map(), locked: true }
  const total = entries.reduce((a, e) => a + e.size, 0)
  if (entries.length > MAX_ENTRIES || total > MAX_TOTAL)
    return { entries, files: new Map(), locked: false, skipped: `Contents too large to unpack safely (${entries.length} entries, ${Math.round(total / 1048576)} MB)` }

  const encrypted = entries.some((e) => e.encrypted)
  for (const p of encrypted ? pwds : [pwds[0]]) {
    const { z, text, code } = await run(data, (f) => ['x', '-y', '-o/w/out', `-p${p}`, f])
    if (encrypted && (code > 2 || /Wrong password|Data Error in encrypted|CRC Failed in encrypted/i.test(text))) continue
    const files = new Map<string, Buffer>()
    const walk = (dir: string, rel: string) => {
      for (const n of z.FS.readdir(dir) as string[]) {
        if (n === '.' || n === '..') continue
        const p2 = `${dir}/${n}`
        const st = z.FS.lstat(p2)
        if (z.FS.isLink(st.mode)) continue
        if (z.FS.isDir(st.mode)) walk(p2, rel + n + '/')
        else files.set(rel + n, Buffer.from(z.FS.readFile(p2) as Uint8Array))
      }
    }
    try { walk('/w/out', '') } catch { /* nothing was written */ }
    return { entries, files, locked: false, passwordUsed: encrypted ? p : undefined }
  }
  return { entries, files: new Map(), locked: true }
}

function parseListing(lines: string[]): ArchiveEntry[] {
  const from = lines.findIndex((l) => l.startsWith('----------'))
  if (from < 0) return []
  const out: ArchiveEntry[] = []
  let cur: ArchiveEntry | undefined
  for (const l of lines.slice(from + 1)) {
    const i = l.indexOf(' = ')
    if (i < 0) continue
    const k = l.slice(0, i), v = l.slice(i + 3)
    if (k === 'Path') { cur = { path: v.replace(/\\/g, '/'), size: 0, encrypted: false, folder: false }; out.push(cur) }
    else if (cur && k === 'Size') cur.size = Number(v) || 0
    else if (cur && k === 'Encrypted') cur.encrypted = v === '+'
    else if (cur && ((k === 'Folder' && v === '+') || (k === 'Attributes' && v.startsWith('D')))) cur.folder = true
  }
  return out.filter((e) => !e.folder)
}
