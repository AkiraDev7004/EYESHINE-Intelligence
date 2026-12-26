import { basename, extname } from 'node:path'
import { promises as fs } from 'node:fs'
import type { AnalysisEvent, ConfigBlock, ConfigField, ExtractedString, Finding, MetaGroup, NetworkIndicator, Report, RuleMatch, Severity, SignatureInfo } from '../shared/types'
import { attempt, hex } from './core/reader'
import { byteMap, entropy } from './core/entropy'
import { digest, hashFile } from './core/hash'
import { LIMIT as STRING_LIMIT, extractStrings, networkFrom, tagString } from './core/strings'
import { scan, YARA_LIMIT } from './core/yara'
import { unpack } from './core/archive'
import { decodeText, identify, type FileType } from './formats/filetype'
import { parsePe, type Pe } from './formats/pe'
import { authentihash, describeCert, der, kids, useRoots, verifyPeSignature } from './formats/authenticode'
import { parseDotNet, type DotNet } from './formats/dotnet'
import { parseOle, summaryInfo, vbaModules } from './formats/ole'
import { parsePdf } from './formats/pdf'
import { parseElf, parseLnk, parseManifest } from './formats/misc'
import { peel, scriptFindings, type Layer } from './formats/script'
import { dotnetConfigs } from './config/dotnet'
import { beacon, remcos } from './config/native'
import { pyInstaller, scriptConfig } from './config/scripts'
import { credentialsFrom } from './config/tokens'
import { X509Certificate } from 'node:crypto'

export interface Job { id: string; path: string; rules: string; passwords: string[]; roots?: string[] }
export type Emit = (e: AnalysisEvent) => void

const DEEP_LIMIT = 256 * 1024 * 1024
const MAX_CHILDREN = 250
const RISKY = /\.(?:exe|dll|scr|com|pif|cpl|js|jse|vbs|vbe|wsf|hta|bat|cmd|ps1|lnk|jar|py|pyw|msi)$/i

interface Parsed {
  source?: string; buf: Buffer; type: FileType; pe?: Pe; net?: DotNet; text?: string; layers: Layer[]
  metadata: MetaGroup[]; findings: Finding[]; strings: ExtractedString[]; extraConfigs: ConfigBlock[]; pyBlock?: ConfigBlock
  children: { name: string; data: Buffer }[]; signature?: SignatureInfo; warnings: string[]
}
interface Acc { all: Parsed[]; nested: Report['nested']; needsPassword: boolean }

const iso = (t: number) => new Date(t * 1000).toISOString().replace('.000', '')

export async function analyze(job: Job, emit: Emit): Promise<Report> {
  const started = Date.now(), id = job.id
  if (job.roots) useRoots(job.roots)
  const patch = (p: Partial<Report>) => { Object.assign(report, p); emit({ type: 'patch', id, patch: p }) }
  const stage = (n: number, note?: string) => emit({ type: 'stage', id, stage: n, note })
  const report: Report = {
    id, startedAt: new Date(started).toISOString(), file: { name: basename(job.path), path: job.path, size: 0, extension: extname(job.path).slice(1).toLowerCase(), mime: '', typeName: '', extensionMismatch: false },
    hashes: { sha256: '', sha1: '', md5: '' }, entropy: 0, byteMap: [], verdict: 'unknown', reasons: [], metadata: [], sections: [], signature: { status: 'not-applicable', summary: 'Format carries no signature', certificates: [] },
    findings: [], rules: [], configs: [], network: [], strings: [], stringTotal: 0, nested: [], needsPassword: false, intel: [], warnings: []
  }
  const warnings = report.warnings

  stage(0)
  const st = await fs.stat(job.path)
  if (!st.isFile()) throw new Error('Only files can be analyzed')
  if (!st.size) throw new Error('The file is empty')
  const fh = await fs.open(job.path, 'r')
  let buf: Buffer
  try { buf = Buffer.allocUnsafe(Math.min(st.size, DEEP_LIMIT)); let o = 0; while (o < buf.length) { const { bytesRead } = await fh.read(buf, o, Math.min(16 << 20, buf.length - o), o); if (!bytesRead) break; o += bytesRead } buf = buf.subarray(0, o) } finally { await fh.close() }
  if (st.size > DEEP_LIMIT) warnings.push(`Deep analysis covered the first ${DEEP_LIMIT >> 20} MB of ${Math.round(st.size / 1048576)} MB`)
  const type = identify(buf, report.file.name)
  const mismatch = !!type.exts && !type.exts.includes(report.file.extension)
  patch({ file: { ...report.file, size: st.size, mime: type.mime, typeName: type.name, created: st.birthtime.toISOString(), modified: st.mtime.toISOString(), extensionMismatch: mismatch }, byteMap: byteMap(buf), entropy: entropy(buf) })

  stage(1)
  let tick = 0
  const hashes = await hashFile(job.path, st.size, (v) => { if (Date.now() - tick > 80) { tick = Date.now(); emit({ type: 'progress', id, value: v }) } })
  patch({ hashes })

  stage(2)
  const acc: Acc = { all: [], nested: [], needsPassword: false }
  await inspect(buf, report.file.name, type, undefined, 0, job, acc, (note) => stage(2, note))
  const root = acc.all[0]
  if (mismatch) root.findings.push({ id: 'file.mismatch', title: `Extension .${report.file.extension || '(none)'} does not match content`, severity: root.pe && !RISKY.test(report.file.name) ? 'high' : 'low', category: 'masquerading', detail: type.name })
  if (/\.(?:pdf|docx?|xlsx?|jpe?g|png|txt|mp[34])\.(?:exe|scr|com|js|vbs|bat|cmd|lnk|hta)$/i.test(report.file.name) || /[\u202a-\u202e]/.test(report.file.name)) root.findings.push({ id: 'file.double', title: 'Deceptive file name', severity: 'high', category: 'masquerading', evidence: [report.file.name] })
  if (root.pe) {
    const authh = attempt('Authentihash', warnings, () => authentihash(buf, root.pe!, 'sha256').toString('hex'))
    patch({ hashes: { ...hashes, imphash: root.pe.imphash, authentihash: st.size <= DEEP_LIMIT ? authh : undefined }, sections: root.pe.sections.map(({ rva: _r, ...s }) => s) })
  } else if (type.kind === 'elf') attempt('ELF sections', warnings, () => patch({ sections: parseElf(buf).sections }))
  const findings = () => mergeFindings(acc.all)
  const strings = acc.all.flatMap((p) => p.strings)
  patch({ metadata: root.metadata, findings: findings(), nested: acc.nested, needsPassword: acc.needsPassword })
  if (root.signature) patch({ signature: root.signature })
  patch({ network: networkFrom(strings), ...pickStrings(strings) })

  stage(3)
  const rules: RuleMatch[] = [], ruleErrors = new Set<string>()
  if (buf.length > YARA_LIMIT) warnings.push(`YARA covered the first ${YARA_LIMIT >> 20} MB`)
  for (const p of acc.all) {
    try { const r = await scan(p.buf, job.rules, p.source); rules.push(...r.matches); r.errors.forEach((e) => ruleErrors.add(e)) } catch (e) { warnings.push(`YARA on ${p.source ?? report.file.name}: ${String((e as Error)?.message ?? e)}`) }
    for (const l of p.layers.slice(0, 40)) { const r = await scan(Buffer.from(l.text), job.rules, `${p.source ? p.source + ' › ' : ''}${l.method} layer ${l.depth}`); rules.push(...r.matches) }
  }
  for (const e of ruleErrors) warnings.push(`YARA rules, ${e}`)
  patch({ rules })

  stage(4)
  const ruleFamily = rules.find((r) => r.family && r.severity === 'high')?.family
  if (ruleFamily) patch({ family: ruleFamily })

  stage(5)
  const configs: ConfigBlock[] = []
  for (const p of acc.all) {
    const add = (b?: ConfigBlock) => { if (b) configs.push({ ...b, source: p.source }) }
    if (p.net) attempt('.NET configuration', warnings, () => dotnetConfigs(p.net!).forEach(add))
    if (p.pe) attempt('Remcos configuration', warnings, () => add(remcos(p.buf, p.pe!)))
    if (['pe', 'binary'].includes(p.type.kind)) attempt('Beacon configuration', warnings, () => add(beacon(p.buf)))
    if (p.text !== undefined) attempt('Script configuration', warnings, () => add(scriptConfig(p.text!, p.layers)))
    add(p.pyBlock); p.extraConfigs.forEach(add)
    // Credentials outside any parsed structure still belong in the report.
    const known = JSON.stringify(configs.filter((c) => c.source === p.source))
    const loose = credentialsFrom(p.strings)
    const fresh = loose.filter((f, i) => !f.key.includes('→') ? !known.includes(JSON.stringify(f.value).slice(1, -1)) : !known.includes(JSON.stringify(loose.slice(0, i).reverse().find((x) => !x.key.includes('→'))?.value ?? '').slice(1, -1)))
    if (fresh.length) add({ family: 'Embedded credentials', identified: false, type: 'Service credentials in strings', method: 'Pattern match', confidence: 'medium', fields: fresh })
  }
  configs.sort((a, b) => Number(b.identified) - Number(a.identified))
  const lead = configs.find((c) => c.identified)
  patch({ configs, family: lead?.family ?? report.family, network: mergeNetwork(configNetwork(configs), report.network) })

  for (const c of configs) if (c.identified) root.findings.push({ id: 'config.' + c.family, title: `${c.family} configuration recovered`, severity: c.confidence === 'low' ? 'medium' : 'high', category: 'malware', detail: c.method, source: c.source })
  for (const r of rules) root.findings.push({ id: 'yara.' + r.rule, title: r.description ?? r.rule, severity: r.severity, category: 'rule match', detail: r.rule, evidence: r.strings.map((s) => `${hex(s.offset)}  ${s.id}  ${s.data}`), offset: r.source ? undefined : r.strings[0]?.offset, source: r.source })
  for (const p of acc.all) warnings.push(...p.warnings.map((w) => (p.source ? `${p.source}: ${w}` : w)))
  patch({ findings: findings(), warnings })
  report.finishedAt = new Date().toISOString(); report.durationMs = Date.now() - started
  return report
}

const ORDER: Severity[] = ['high', 'medium', 'low', 'info']
function mergeFindings(all: Parsed[]): Finding[] {
  const m = new Map<string, Finding>()
  for (const p of all) for (const f of p.findings) { const k = f.id + (f.source ?? p.source ?? ''); if (!m.has(k)) m.set(k, { ...f, source: f.source ?? p.source }) }
  return [...m.values()].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity))
}
function pickStrings(all: ExtractedString[]) {
  const tagged: ExtractedString[] = [], rest: ExtractedString[] = [], seen = new Set<string>()
  for (const s of all) { if (seen.has(s.value)) continue; seen.add(s.value); const tag = tagString(s.value); if (tag) tagged.push({ ...s, tag }); else if (rest.length < 6000 && s.value.length >= 6) rest.push(s) }
  return { strings: [...tagged.slice(0, 4000), ...rest], stringTotal: all.length }
}
function configNetwork(blocks: ConfigBlock[]): NetworkIndicator[] {
  const out: NetworkIndicator[] = []
  const visit = (f: ConfigField, source?: string) => {
    if (Array.isArray(f.value)) return f.value.forEach((x) => visit({ ...x, role: x.role ?? f.role }, source))
    if (typeof f.value !== 'string') return
    for (const n of networkFrom([{ value: f.value, offset: 0, encoding: 'decoded' }])) out.push({ ...n, offset: undefined, source, fromConfig: true })
    const m = /^([\w.-]+\.[a-z]{2,}):(\d+)$/i.exec(f.value)
    if (m && f.role === 'C2 address' && !out.some((x) => x.value === f.value)) out.push({ kind: 'domain', value: f.value, source, fromConfig: true })
  }
  for (const b of blocks) for (const f of b.fields) if (!/certificate/i.test(f.key)) visit(f, b.source)
  return out
}
function mergeNetwork(a: NetworkIndicator[], b: NetworkIndicator[]) { const m = new Map<string, NetworkIndicator>(); for (const n of [...a, ...b]) if (!m.has(n.kind + n.value)) m.set(n.kind + n.value, n); return [...m.values()] }

async function inspect(buf: Buffer, name: string, type: FileType, source: string | undefined, depth: number, job: Job, acc: Acc, note: (s: string) => void): Promise<void> {
  const p: Parsed = { source, buf, type, layers: [], metadata: [], findings: [], strings: [], extraConfigs: [], children: [], warnings: [] }
  acc.all.push(p)
  const w = p.warnings
  const tryIt = <T>(l: string, f: () => T) => attempt(l, w, f)
  p.strings = extractStrings(buf).map((s) => ({ ...s, source }))
  if (p.strings.length >= STRING_LIMIT) w.push(`String extraction stopped after ${STRING_LIMIT.toLocaleString('en')} per encoding`)
  const textStrings = (t: string, encoding: ExtractedString['encoding'] = 'decoded') => t.split(/\r?\n/).filter((x) => x.length > 4).forEach((value) => p.strings.push({ value: value.slice(0, 16384), offset: 0, encoding, source }))

  if (type.kind === 'pe') { tryIt('PE structure', () => inspectPe(p)); if (p.pe) { tryIt('.NET metadata', () => inspectNet(p)); tryIt('PyInstaller', () => inspectPy(p)) } }
  if (type.kind === 'elf') tryIt('ELF structure', () => { const e = parseElf(buf); p.metadata.push({ title: 'ELF', rows: [['Machine', e.machine], ['Type', e.type], ['Entry point', hex(e.entry)], ['Symbols', e.stripped ? 'Stripped' : 'Present']] }); inspectPy(p) })
  if (type.kind === 'script' || type.kind === 'text') tryIt('Script', () => inspectText(p))
  if (type.kind === 'ole' || type.kind === 'msi') tryIt('OLE structure', () => {
    const s = parseOle(buf), info = summaryInfo(s)
    if (info.length) p.metadata.push({ title: 'Document', rows: info })
    p.metadata.push({ title: 'Streams', rows: s.slice(0, 200).map((x) => [x.path.replace(/[\x00-\x1f]/g, '·') || '(unnamed)', `${x.size} bytes`]) })
    if (s.some((x) => x.path.includes('EncryptedPackage'))) p.findings.push({ id: 'ole.enc', title: 'Password-protected document', severity: 'medium', category: 'evasion' })
    p.signature = type.kind === 'msi' ? s.some((x) => x.path === '\x05DigitalSignature') ? { status: 'present', summary: 'Installer signature present, not verified', certificates: [] } : { status: 'unsigned', summary: 'No embedded signature', certificates: [] } : undefined
    macros(p, vbaModules(s), textStrings)
  })
  if (type.kind === 'pdf') tryIt('PDF structure', () => {
    const d = parsePdf(buf)
    p.metadata.push({ title: 'PDF', rows: [['Version', d.version], ['Objects', String(d.objects)], ['Encrypted', d.encrypted ? 'Yes' : 'No'], ...d.info, ...Object.entries(d.counts).map(([k, v]): [string, string] => ['/' + k, String(v)])] })
    d.text.forEach((t) => p.strings.push(...extractStrings(Buffer.from(t, 'latin1')).slice(0, 4000).map((s) => ({ ...s, offset: 0, encoding: 'decoded' as const, source }))))
    const js = (d.counts.JavaScript ?? 0) + (d.counts.JS ?? 0), auto = d.counts.OpenAction || d.counts.AA
    if (js) p.findings.push({ id: 'pdf.js', title: auto ? 'Runs JavaScript when opened' : 'Contains JavaScript', severity: auto ? 'high' : 'medium', category: 'execution' })
    if (d.counts.Launch) p.findings.push({ id: 'pdf.launch', title: 'Can launch external programs', severity: 'high', category: 'execution' })
    if (d.counts.EmbeddedFile) p.findings.push({ id: 'pdf.embed', title: 'Contains embedded files', severity: 'medium', category: 'payload' })
  })
  if (type.kind === 'lnk') tryIt('Shortcut', () => {
    const l = parseLnk(buf), args = l.fields.Arguments ?? '', cmd = `${l.target ?? l.fields['Relative path'] ?? ''} ${args}`.trim()
    p.metadata.push({ title: 'Shortcut', rows: [['Target', l.target ?? '—'], ...Object.entries(l.fields)] })
    textStrings(cmd)
    if (/powershell|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|certutil/i.test(cmd)) p.findings.push({ id: 'lnk.cmd', title: 'Shortcut runs a command interpreter', severity: 'high', category: 'execution', evidence: [cmd] })
    if (args.length > 260) p.findings.push({ id: 'lnk.long', title: 'Arguments hidden beyond the visible limit', severity: 'medium', category: 'evasion' })
    p.text = cmd; p.layers = peel(cmd).layers; p.findings.push(...scriptFindings([{ text: cmd }, ...p.layers.map((l2) => ({ text: l2.text, where: l2.method }))]))
  })

  if (['archive', 'ooxml', 'apk', 'jar', 'msi'].includes(type.kind)) {
    note(`Unpacking ${name}`)
    try {
      const a = await unpack(buf, job.passwords)
      if (a.locked) { acc.needsPassword = true; p.findings.push({ id: 'arc.locked', title: 'Contents are password protected', severity: 'medium', category: 'evasion' }) }
      if (a.skipped) w.push(a.skipped)
      if (a.passwordUsed) p.metadata.push({ title: 'Archive', rows: [['Password', a.passwordUsed]] })
      const files = [...a.files].map(([path, data]) => ({ path, data, type: identify(data, path) }))
      const wanted = files.filter((f) => f.data.length && (['archive', 'jar', 'apk'].includes(type.kind) || type.kind === 'msi' ? f.type.kind !== 'image' : /vbaProject\.bin$|embeddings\//i.test(f.path)) && !(type.kind === 'jar' && f.type.kind === 'class') && !(type.kind === 'apk' && /^res\/|^META-INF\//.test(f.path)))
        .sort((x, y) => Number(RISKY.test(y.path) || y.type.kind === 'pe') - Number(RISKY.test(x.path) || x.type.kind === 'pe')).slice(0, MAX_CHILDREN)
      const go = depth < 3 ? wanted : []
      if (wanted.length === MAX_CHILDREN) w.push(`Only the ${MAX_CHILDREN} most relevant nested files were analyzed`)
      const join = (x: string) => (source ? `${source} › ${x}` : x)
      const set = new Set(go.map((f) => f.path))
      for (const e of a.entries.slice(0, 2000)) { const f = files.find((x) => x.path === e.path); if (acc.nested.length < 4000) acc.nested.push({ path: join(e.path), size: e.size, encrypted: e.encrypted || undefined, type: f?.type.name, sha256: f && f.data.length < 64 << 20 ? digest('sha256', f.data) : undefined, analyzed: !!f && set.has(f.path) }) }
      packageFacts(p, type, files, textStrings)
      for (const f of go) await inspect(f.data, f.path, f.type, join(f.path), depth + 1, job, acc, note)
      const risky = files.filter((f) => RISKY.test(f.path) || f.type.kind === 'pe')
      if (type.kind === 'archive' && files.length <= 3 && risky.length) p.findings.push({ id: 'arc.exec', title: 'Archive delivers an executable or script', severity: 'low', category: 'payload', evidence: risky.map((f) => f.path) })
    } catch (e) { w.push(`Unpacking: ${(e as Error).message}`) }
  }
  if (depth < 3) for (const c of p.children) { const s = source ? `${source} › ${c.name}` : c.name; const t = identify(c.data, c.name); acc.nested.push({ path: s, size: c.data.length, type: t.name, sha256: digest('sha256', c.data), analyzed: true }); await inspect(c.data, c.name, t, s, depth + 1, job, acc, note) }
}

function macros(p: Parsed, mods: { name: string; code: string }[], text: (t: string) => void) {
  if (!mods.length) return
  const code = mods.map((m) => m.code).join('\n')
  const auto = code.match(/\b(?:Auto_?Open|Auto_?Close|Document_(?:Open|Close)|Workbook_(?:Open|Activate)|AutoExec)\b/gi)
  p.findings.push({ id: 'vba', title: auto ? 'Macro runs automatically' : 'Contains VBA macros', severity: auto ? 'high' : 'medium', category: 'execution', evidence: mods.map((m) => m.name).concat(auto ? [...new Set(auto)] : []) })
  p.text = code; p.layers = peel(code).layers; text(code); p.layers.forEach((l) => text(l.text))
  p.findings.push(...scriptFindings([{ text: code, where: 'VBA' }, ...p.layers.map((l) => ({ text: l.text, where: l.method }))]))
}

function inspectText(p: Parsed) {
  const t = decodeText(p.buf)
  p.text = t
  const { layers, payloads } = peel(t)
  p.layers = layers
  for (const l of layers) l.text.split(/\r?\n/).filter((x) => x.length > 4).forEach((value) => p.strings.push({ value: value.slice(0, 16384), offset: 0, encoding: 'decoded', source: p.source }))
  payloads.slice(0, 8).forEach((x, i) => { p.children.push({ name: `decoded-${i + 1}.bin`, data: x.data }); p.findings.push({ id: `script.payload${i}`, title: 'Carries an encoded executable', severity: 'high', category: 'payload', detail: x.method }) })
  const lines = t.split(/\r?\n/), long = Math.max(...lines.map((l) => l.length))
  p.metadata.push({ title: 'Text', rows: [['Lines', String(lines.length)], ['Longest line', String(long)], ['Decoded layers', String(layers.length)]] })
  if (p.type.kind === 'script' || layers.length) p.findings.push(...scriptFindings([{ text: t }, ...layers.map((l) => ({ text: l.text, where: `${l.method}, layer ${l.depth}` }))]))
  if (p.type.kind === 'script' && layers.some((l) => l.depth >= 2 && l.method !== 'Joined strings')) p.findings.push({ id: 'script.nested', title: 'Nested encoding layers', severity: 'medium', category: 'evasion', evidence: layers.slice(0, 10).map((l) => `${l.depth}  ${l.method}  ${l.text.slice(0, 160)}`) })
}

function inspectPy(p: Parsed) {
  const py = pyInstaller(p.buf); if (!py) return
  p.metadata.push({ title: 'PyInstaller', rows: [['Python', py.python], ['Scripts', py.scripts.join(', ') || '—']] })
  p.findings.push({ id: 'py.bundle', title: 'Bundled Python program', severity: 'info', category: 'packaging', evidence: py.scripts })
  p.strings.push(...py.strings.map((value) => ({ value, offset: 0, encoding: 'decoded' as const, source: p.source })))
  p.pyBlock = py.block; p.warnings.push(...py.warnings)
  p.findings.push(...scriptFindings([{ text: py.strings.join('\n'), where: 'Python bytecode' }]))
}

function inspectNet(p: Parsed) {
  const n = parseDotNet(p.buf, p.pe!); if (!n) return
  p.net = n
  p.strings.push(...n.userStrings.filter((s) => s.value.length > 3).map((s) => ({ ...s, encoding: 'dotnet' as const, source: p.source })))
  p.metadata.push({ title: '.NET', rows: [['Runtime', n.runtime], ['Assembly', n.assembly ?? '—'], ['Version', n.version ?? '—'], ['Types', String(n.typeNames.length)], ['References', n.references.join(', ') || '—'], ...n.resources.slice(0, 60).map((r): [string, string] => [`Resource ${r.name}`, `${r.size} bytes`])] })
  const has = (re: RegExp) => [...n.members, ...n.pinvokes].filter((x) => re.test(x))
  const f = (id: string, title: string, severity: Severity, category: string, ev: string[]) => { if (ev.length) p.findings.push({ id: 'net.' + id, title, severity, category, evidence: [...new Set(ev)].slice(0, 20) }) }
  f('load', 'Loads assemblies from memory', 'medium', 'injection', has(/^Assembly\.Load$/))
  f('inject', 'Calls process injection APIs', 'high', 'injection', has(/!(?:WriteProcessMemory|CreateRemoteThread|VirtualAllocEx|NtUnmapViewOfSection|SetThreadContext)/i))
  f('hook', 'Hooks keyboard input', 'medium', 'collection', has(/!(?:SetWindowsHookEx|GetAsyncKeyState)/i))
  f('crit', 'Can mark itself as a critical process', 'high', 'impact', has(/!(?:RtlSetProcessIsCritical|NtSetInformationProcess)/i))
  f('screen', 'Captures the screen', 'low', 'collection', has(/^Graphics\.CopyFromScreen$/))
  for (const r of n.resources) if (p.buf[r.offset] === 0x4d && p.buf[r.offset + 1] === 0x5a) p.children.push({ name: r.name, data: p.buf.subarray(r.offset, r.offset + r.size) })
}

const APIS: [string, string, Severity, string, RegExp, number][] = [
  ['inject', 'Imports process injection APIs', 'high', 'injection', /^(?:WriteProcessMemory|CreateRemoteThread(?:Ex)?|VirtualAllocEx|NtUnmapViewOfSection|ZwUnmapViewOfSection|QueueUserAPC|SetThreadContext|NtMapViewOfSection)$/, 2],
  ['keys', 'Imports keyboard capture APIs', 'medium', 'collection', /^(?:SetWindowsHookEx[AW]|GetAsyncKeyState|GetKeyboardState|RegisterRawInputDevices)$/, 2],
  ['debug', 'Checks for a debugger', 'low', 'evasion', /^(?:CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString[AW])$/, 1],
  ['net', 'Downloads through system APIs', 'medium', 'network', /^(?:URLDownloadToFile[AW]|InternetOpenUrl[AW]|WinHttpOpenRequest)$/, 1],
  ['service', 'Installs a service', 'medium', 'persistence', /^CreateService[AW]$/, 1],
  ['token', 'Adjusts process privileges', 'low', 'privilege', /^AdjustTokenPrivileges$/, 1],
  ['dpapi', 'Decrypts user-protected data', 'medium', 'collection', /^CryptUnprotectData$/, 1]
]

function inspectPe(p: Parsed) {
  const pe = parsePe(p.buf, p.warnings); p.pe = pe
  const rows: [string, string][] = [['Architecture', pe.machine], ['Subsystem', pe.subsystem], ['Compiled', pe.timestamp ? iso(pe.timestamp) : 'Zeroed'], ['Entry point', hex(pe.entryPoint)], ['Image base', hex(pe.imageBase)], ['Mitigations', pe.mitigations.join(', ') || 'None']]
  if (pe.pdb) rows.push(['Debug path', pe.pdb])
  if (pe.exportName) rows.push(['Export name', pe.exportName])
  if (pe.overlay) rows.push(['Overlay', `${pe.overlay.size} bytes at ${hex(pe.overlay.offset)}`])
  p.metadata.push({ title: 'Portable Executable', rows })
  if (Object.keys(pe.version).length) p.metadata.push({ title: 'Version info', rows: Object.entries(pe.version) })
  if (pe.imports.length) p.metadata.push({ title: 'Imports', rows: pe.imports.map((i) => [i.dll, i.functions.join(', ')]) })
  if (pe.exports.length) p.metadata.push({ title: 'Exports', rows: pe.exports.slice(0, 500).map((e, i) => [String(i + 1), e]) })
  if (pe.resources.length) p.metadata.push({ title: 'Resources', rows: pe.resources.slice(0, 300).map((r) => [`${r.type} / ${r.name}`, `${r.size} bytes at ${hex(r.offset)}`]) })
  p.signature = verifyPeSignature(p.buf, pe)
  const add = (id: string, title: string, severity: Severity, category: string, evidence?: string[], offset?: number) => p.findings.push({ id: 'pe.' + id, title, severity, category, evidence, offset })
  if (p.signature.status === 'invalid') add('sig', p.signature.summary, 'high', 'signature')
  else if (p.signature.status === 'untrusted') add('sig', p.signature.summary, 'low', 'signature', p.signature.signer ? [p.signature.signer] : undefined)
  const fns = pe.imports.flatMap((i) => i.functions)
  for (const [id, t, sev, cat, re, min] of APIS) { const hit = [...new Set(fns.filter((f) => re.test(f)))]; if (hit.length >= min) add('api.' + id, t, p.signature.status === 'valid' && sev !== 'low' ? 'low' : sev, cat, hit) }
  const dense = pe.sections.filter((s) => s.entropy > 7.2 && s.size > 4096 && s.name !== '.rsrc' && s.name !== '.reloc')
  if (dense.length) add('packed', 'Compressed or encrypted sections', dense.some((s) => s.flags?.includes('X')) ? 'medium' : 'low', 'packing', dense.map((s) => `${s.name}  entropy ${s.entropy.toFixed(2)}`), dense[0].offset)
  const wx = pe.sections.filter((s) => s.flags?.includes('W') && s.flags.includes('X'))
  if (wx.length) add('wx', 'Sections both writable and executable', 'medium', 'packing', wx.map((s) => s.name), wx[0].offset)
  if (pe.overlay && pe.overlay.size > 1024) add('overlay', 'Data appended after the program', 'info', 'packaging', [`${pe.overlay.size} bytes, entropy ${pe.overlay.entropy.toFixed(2)}`], pe.overlay.offset)
  if (pe.timestamp > Date.now() / 1000 + 86400) add('time', 'Compile time lies in the future', 'info', 'metadata', [iso(pe.timestamp)])
  for (const r of pe.resources) if (r.size > 1024 && p.buf[r.offset] === 0x4d && p.buf[r.offset + 1] === 0x5a && p.children.length < 8) { p.children.push({ name: `${r.type}-${r.name}.bin`, data: p.buf.subarray(r.offset, r.offset + r.size) }); add('embedded', 'Executable stored in resources', p.signature.status === 'valid' ? 'low' : 'medium', 'payload', [`${r.type} / ${r.name}`], r.offset) }
}

function packageFacts(p: Parsed, type: FileType, files: { path: string; data: Buffer; type: FileType }[], text: (t: string) => void) {
  const get = (re: RegExp) => files.find((f) => re.test(f.path))?.data
  const add = (id: string, title: string, severity: Severity, category: string, evidence?: string[]) => p.findings.push({ id, title, severity, category, evidence })
  if (type.kind === 'ooxml') {
    const core = get(/^docProps\/core\.xml$/)?.toString('utf8') ?? '', app = get(/^docProps\/app\.xml$/)?.toString('utf8') ?? ''
    const rows = [...(core + app).matchAll(/<(?:dc|cp|dcterms):?(\w+)[^>]*>([^<]+)</g), ...app.matchAll(/<(Application|Company|AppVersion|Template)>([^<]+)</g)].map((m): [string, string] => [m[1], m[2]])
    if (rows.length) p.metadata.push({ title: 'Document', rows })
    const ext: string[] = []
    for (const f of files) if (/\.rels$/.test(f.path)) for (const m of f.data.toString('utf8').matchAll(/<Relationship\b[^>]*>/g)) if (/TargetMode="External"/.test(m[0]) && !/\/hyperlink"/.test(m[0])) ext.push(/Target="([^"]*)"/.exec(m[0])?.[1] ?? '')
      else { const t = /Target="(https?:[^"]*)"/.exec(m[0])?.[1]; if (t) text(t) }
    if (ext.length) { ext.forEach(text); add('doc.remote', 'Loads remote content when opened', ext.some((x) => /^https?:|^\\\\|^mhtml/i.test(x)) ? 'high' : 'low', 'network', ext) }
    for (const f of files) if (/\.xml$/.test(f.path)) { const m = f.data.toString('utf8').match(/\bDDE(?:AUTO)?\b[^<]{4,200}/); if (m) add('doc.dde', 'Contains a DDE command', 'high', 'execution', [m[0]]) }
    const vba = get(/vbaProject\.bin$/); if (vba) attempt('VBA', p.warnings, () => macros(p, vbaModules(parseOle(vba)), text))
  }
  if (type.kind === 'jar') { const m = get(/^META-INF\/MANIFEST\.MF$/)?.toString('utf8'); if (m) p.metadata.push({ title: 'Manifest', rows: m.split(/\r?\n/).filter((l) => l.includes(': ')).slice(0, 40).map((l) => { const i = l.indexOf(': '); return [l.slice(0, i), l.slice(i + 2)] }) }) ; for (const f of files) if (f.type.kind === 'class') p.strings.push(...extractStrings(f.data).map((s) => ({ ...s, source: p.source ? `${p.source} › ${f.path}` : f.path }))) }
  if (type.kind === 'apk') {
    const mf = get(/^AndroidManifest\.xml$/)
    if (mf) attempt('Android manifest', p.warnings, () => {
      const a = parseManifest(mf)
      p.metadata.push({ title: 'Android', rows: [['Package', a.manifest.package ?? '—'], ['Version', a.manifest.versionName ?? '—'], ['Minimum SDK', a.sdk.minSdkVersion ?? '—'], ['Target SDK', a.sdk.targetSdkVersion ?? '—'], ['Activities', String(a.activities.length)], ['Services', String(a.services.length)], ['Receivers', String(a.receivers.length)]] })
      p.metadata.push({ title: 'Permissions', rows: a.permissions.map((x) => [x.replace('android.permission.', ''), x]) })
      const bad = a.permissions.filter((x) => /READ_SMS|RECEIVE_SMS|SEND_SMS|BIND_ACCESSIBILITY|SYSTEM_ALERT_WINDOW|REQUEST_INSTALL_PACKAGES|READ_CALL_LOG|RECORD_AUDIO|BIND_DEVICE_ADMIN|READ_CONTACTS/.test(x))
      if (bad.length) add('apk.perm', 'Requests sensitive permissions', bad.length >= 4 ? 'medium' : 'low', 'privilege', bad)
    })
  }
  if (type.kind === 'apk' || type.kind === 'jar') {
    const sig = files.find((f) => /^META-INF\/[^/]+\.(?:RSA|DSA|EC)$/i.test(f.path))
    p.signature = { status: 'unsigned', summary: type.kind === 'apk' ? 'No v1 signature. Newer schemes are not checked' : 'No signature', certificates: [] }
    if (sig) attempt('Package signature', p.warnings, () => { const sd = kids(kids(kids(der(sig.data))[1])[0]); const cs = sd.find((x) => x.tag === 0xa0); const certificates = cs ? kids(cs).map((c) => describeCert(new X509Certificate(sig.data.subarray(c.start, c.end)))) : []; p.signature = { status: 'present', summary: 'Signature present, not verified', signer: certificates[0]?.subject, certificates } })
  }
}
