export type Kind = 'pe' | 'elf' | 'macho' | 'ole' | 'msi' | 'pdf' | 'lnk' | 'ooxml' | 'apk' | 'jar' | 'archive' | 'class' | 'dex' | 'pyc' | 'script' | 'text' | 'image' | 'binary'
export interface FileType { kind: Kind; mime: string; name: string; lang?: string; exts?: string[] }

const SCRIPT: Record<string, [string, string]> = {
  js: ['JavaScript', 'text/javascript'], jse: ['Encoded JScript', 'text/javascript'], mjs: ['JavaScript', 'text/javascript'], cjs: ['JavaScript', 'text/javascript'], ts: ['TypeScript', 'text/typescript'],
  py: ['Python script', 'text/x-python'], pyw: ['Python script', 'text/x-python'], bat: ['Batch script', 'application/x-bat'], cmd: ['Batch script', 'application/x-bat'],
  ps1: ['PowerShell script', 'application/x-powershell'], psm1: ['PowerShell module', 'application/x-powershell'], vbs: ['VBScript', 'text/vbscript'], vbe: ['Encoded VBScript', 'text/vbscript'],
  wsf: ['Windows Script File', 'text/xml'], hta: ['HTML Application', 'application/hta'], sh: ['Shell script', 'application/x-sh'], php: ['PHP script', 'application/x-php'], rb: ['Ruby script', 'text/x-ruby'],
  lua: ['Lua script', 'text/x-lua'], au3: ['AutoIt script', 'text/plain'], ahk: ['AutoHotkey script', 'text/plain'], html: ['HTML document', 'text/html'], htm: ['HTML document', 'text/html'], svg: ['SVG image', 'image/svg+xml']
}
const TEXT: Record<string, [string, string]> = {
  txt: ['Plain text', 'text/plain'], json: ['JSON', 'application/json'], xml: ['XML', 'application/xml'], yml: ['YAML', 'application/yaml'], yaml: ['YAML', 'application/yaml'], ini: ['INI configuration', 'text/plain'],
  csv: ['CSV', 'text/csv'], md: ['Markdown', 'text/markdown'], reg: ['Registry script', 'text/plain'], url: ['Internet shortcut', 'text/plain'], eml: ['Email message', 'message/rfc822'], rtf: ['Rich Text', 'application/rtf'], cfg: ['Configuration', 'text/plain'], log: ['Log', 'text/plain'], css: ['CSS', 'text/css']
}

export function identify(b: Buffer, name: string): FileType {
  const ext = (/\.([^.\\/]+)$/.exec(name)?.[1] ?? '').toLowerCase()
  const at = (o: number, h: string) => b.length >= o + h.length / 2 && b.toString('hex', o, o + h.length / 2) === h
  const asc = (o: number, s: string) => b.length >= o + s.length && b.toString('latin1', o, o + s.length) === s

  if (asc(0, 'MZ')) {
    const pe = b.length > 0x40 ? b.readUInt32LE(0x3c) : 0
    if (pe && pe + 24 < b.length && at(pe, '50450000')) {
      const ch = b.readUInt16LE(pe + 22), magic = b.readUInt16LE(pe + 24)
      const sub = pe + 94 < b.length ? b.readUInt16LE(pe + 92) : 0
      const bits = magic === 0x20b ? '64-bit' : '32-bit'
      const what = ch & 0x2000 ? 'DLL' : sub === 1 ? 'driver' : sub === 3 ? 'console executable' : 'executable'
      return { kind: 'pe', mime: 'application/vnd.microsoft.portable-executable', name: `Windows ${bits} ${what}`, exts: ch & 0x2000 ? ['dll', 'ocx', 'cpl', 'sys', 'drv', 'ax', 'mui', 'pyd', 'node', 'efi', 'xll'] : ['exe', 'scr', 'com', 'sys', 'mui', 'efi', 'tmp'] }
    }
    return { kind: 'binary', mime: 'application/x-dosexec', name: 'DOS executable', exts: ['exe', 'com'] }
  }
  if (at(0, '7f454c46')) return { kind: 'elf', mime: 'application/x-elf', name: `ELF ${b[4] === 2 ? '64' : '32'}-bit binary`, exts: ['', 'so', 'elf', 'bin', 'o', 'ko'] }
  if (['cffaedfe', 'cefaedfe', 'feedface', 'feedfacf'].some((m) => at(0, m))) return { kind: 'macho', mime: 'application/x-mach-binary', name: 'Mach-O binary', exts: ['', 'dylib', 'o', 'bin', 'macho'] }
  if (at(0, 'cafebabe')) return b.length > 8 && b.readUInt32BE(4) < 32 ? { kind: 'macho', mime: 'application/x-mach-binary', name: 'Mach-O universal binary', exts: ['', 'dylib'] } : { kind: 'class', mime: 'application/java-vm', name: 'Java class', exts: ['class'] }
  if (at(0, 'd0cf11e0a1b11ae1')) {
    if (['msi', 'msp', 'mst'].includes(ext)) return { kind: 'msi', mime: 'application/x-msi', name: 'Windows Installer package', exts: ['msi', 'msp', 'mst'] }
    return { kind: 'ole', mime: 'application/x-ole-storage', name: 'OLE compound document', exts: ['doc', 'xls', 'ppt', 'msg', 'dot', 'xla', 'xlt', 'pps', 'vsd', 'pub', 'bin', 'db'] }
  }
  if (b.subarray(0, 1024).includes('%PDF-')) return { kind: 'pdf', mime: 'application/pdf', name: 'PDF document', exts: ['pdf', 'ai'] }
  if (at(0, '4c0000000114020000000000c000000000000046')) return { kind: 'lnk', mime: 'application/x-ms-shortcut', name: 'Windows shortcut', exts: ['lnk'] }
  if (asc(0, 'dex\n')) return { kind: 'dex', mime: 'application/vnd.android.dex', name: 'Dalvik bytecode', exts: ['dex'] }
  if (asc(0, 'PK\x03\x04') || asc(0, 'PK\x05\x06')) return zipKind(b)
  const arch: [string, string, string, string[]][] = [
    ['526172211a07', 'application/vnd.rar', 'RAR archive', ['rar']], ['377abcaf271c', 'application/x-7z-compressed', '7-Zip archive', ['7z']],
    ['1f8b', 'application/gzip', 'Gzip archive', ['gz', 'tgz']], ['425a68', 'application/x-bzip2', 'Bzip2 archive', ['bz2']], ['fd377a585a00', 'application/x-xz', 'XZ archive', ['xz']],
    ['4d534346', 'application/vnd.ms-cab-compressed', 'Cabinet archive', ['cab']], ['28b52ffd', 'application/zstd', 'Zstandard archive', ['zst']]
  ]
  for (const [m, mime, n, exts] of arch) if (at(0, m)) return { kind: 'archive', mime, name: n, exts }
  if (asc(257, 'ustar')) return { kind: 'archive', mime: 'application/x-tar', name: 'Tar archive', exts: ['tar'] }
  if (asc(0x8001, 'CD001')) return { kind: 'archive', mime: 'application/x-iso9660-image', name: 'ISO disk image', exts: ['iso', 'img'] }
  const img: [string, string, string, string[]][] = [['89504e47', 'image/png', 'PNG image', ['png']], ['ffd8ff', 'image/jpeg', 'JPEG image', ['jpg', 'jpeg', 'jfif']], ['47494638', 'image/gif', 'GIF image', ['gif']], ['00000100', 'image/x-icon', 'Icon', ['ico']], ['424d', 'image/bmp', 'Bitmap image', ['bmp']]]
  for (const [m, mime, n, exts] of img) if (at(0, m)) return { kind: 'image', mime, name: n, exts }
  if (asc(0, '{\\rtf')) return { kind: 'text', mime: 'application/rtf', name: 'Rich Text document', exts: ['rtf', 'doc'] }
  if (b.length > 16 && b[2] === 0x0d && b[3] === 0x0a && (ext === 'pyc' || b[16] === 0xe3)) return { kind: 'pyc', mime: 'application/x-python-code', name: 'Python bytecode', exts: ['pyc'] }

  if (looksText(b)) {
    if (SCRIPT[ext]) return { kind: 'script', name: SCRIPT[ext][0], mime: SCRIPT[ext][1], lang: ext }
    if (TEXT[ext]) return { kind: 'text', name: TEXT[ext][0], mime: TEXT[ext][1] }
    const head = decodeText(b.subarray(0, 8192))
    const guess = /^#!.*python/.test(head) || /^(?:import \w+|from \w+ import )/m.test(head) ? 'py' : /^#!.*sh\b/.test(head) ? 'sh' : /^\s*@echo off/im.test(head) ? 'bat'
      : /\$\w+\s*=|(?:New-Object|Invoke-Expression|Write-Host)\b/.test(head) ? 'ps1' : /\b(?:function\s*\w*\(|require\(|const \w+ =|var \w+ ?=)/.test(head) ? 'js' : ''
    if (guess) return { kind: 'script', name: SCRIPT[guess][0], mime: SCRIPT[guess][1], lang: guess }
    return { kind: 'text', mime: 'text/plain', name: 'Plain text' }
  }
  return { kind: 'binary', mime: 'application/octet-stream', name: 'Unrecognized binary' }
}

function zipKind(b: Buffer): FileType {
  // Entry names sit uncompressed in the central directory at the end.
  const s = b.subarray(Math.max(0, b.length - (1 << 20))).toString('latin1') + b.subarray(0, 4096).toString('latin1')
  if (s.includes('AndroidManifest.xml')) return { kind: 'apk', mime: 'application/vnd.android.package-archive', name: 'Android package', exts: ['apk', 'aab', 'xapk'] }
  if (s.includes('[Content_Types].xml')) {
    const [n, m, e] = s.includes('word/') ? ['Word document', 'wordprocessingml.document', ['docx', 'docm', 'dotx', 'dotm']] as const : s.includes('xl/') ? ['Excel workbook', 'spreadsheetml.sheet', ['xlsx', 'xlsm', 'xlsb', 'xlam']] as const
      : s.includes('ppt/') ? ['PowerPoint presentation', 'presentationml.presentation', ['pptx', 'pptm', 'ppsx']] as const : ['Office Open XML package', 'package', ['nupkg', 'vsix', 'appx', 'msix']] as const
    return { kind: 'ooxml', mime: `application/vnd.openxmlformats-officedocument.${m}`, name: n, exts: [...e] }
  }
  if (s.includes('META-INF/MANIFEST.MF')) return { kind: 'jar', mime: 'application/java-archive', name: 'Java archive', exts: ['jar', 'war', 'ear'] }
  return { kind: 'archive', mime: 'application/zip', name: 'ZIP archive', exts: ['zip', 'xpi', 'crx', 'epub', 'whl'] }
}

function looksText(b: Buffer) {
  if (!b.length) return true
  if ((b[0] === 0xff && b[1] === 0xfe) || (b[0] === 0xfe && b[1] === 0xff)) return true
  const s = b.subarray(0, 65536)
  let ctl = 0
  for (const c of s) if (c === 0) return false; else if (c < 32 && c !== 9 && c !== 10 && c !== 13 && c !== 27 && c !== 12) ctl++
  return ctl / s.length < 0.02
}

export function decodeText(b: Buffer): string {
  if (b[0] === 0xff && b[1] === 0xfe) return b.toString('utf16le', 2)
  if (b[0] === 0xfe && b[1] === 0xff) return Buffer.from(b.subarray(2, b.length - (b.length % 2))).swap16().toString('utf16le')
  return b.toString('utf8', b[0] === 0xef && b[1] === 0xbb ? 3 : 0)
}
