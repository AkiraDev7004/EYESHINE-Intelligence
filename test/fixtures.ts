/**
 * Builds harmless stand-ins at test time. The assemblies contain one settings class and an
 * empty Main; every value is invented. No real sample is stored in this repository.
 */
import { createCipheriv, createHash, createHmac, pbkdf2Sync, randomBytes } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { deflateSync } from 'node:zlib'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

export const CSC = 'C:/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe'
export const canCompile = existsSync(CSC)
export const DIR = join(__dirname, '.build')
mkdirSync(DIR, { recursive: true })

const b64 = (s: string | Buffer) => Buffer.from(s as string).toString('base64')
// Assembled at run time so secret scanners do not mistake these for live credentials.
export const GUILD = '1012345678901234567'
export const FAKE_TOKEN = [Buffer.from('1098765432109876543').toString('base64url'), 'GaBcDe', 'x'.repeat(10) + 'Fixture'.repeat(4)].join('.')
export const FAKE_HOOK = ['https://discord.com/api', 'webhooks', '1087654321098765432', 'fixture_'.repeat(8) + 'abcd'].join('/')

export function hmacAes(master: string, salt: Buffer, keyLen = 32) {
  const d = pbkdf2Sync(master, salt, 50000, 96, 'sha1'), k = d.subarray(0, keyLen), a = d.subarray(keyLen, keyLen + 64)
  return (v: string) => { const iv = randomBytes(16), c = createCipheriv(`aes-${keyLen * 8}-cbc` as 'aes-256-cbc', k, iv); const rest = Buffer.concat([iv, c.update(v, 'utf8'), c.final()]); return Buffer.concat([createHmac('sha256', a).update(rest).digest(), rest]).toString('base64') }
}
function ecb(secret: string) { const h = createHash('md5').update(secret).digest(), k = Buffer.alloc(32); h.copy(k); h.copy(k, 15); return (v: string) => { const c = createCipheriv('aes-256-ecb', k, null); return Buffer.concat([c.update(v), c.final()]).toString('base64') } }

const lit = (v: unknown) => (typeof v === 'string' ? JSON.stringify(v) : String(v))
const type = (v: unknown) => (typeof v === 'string' ? 'string' : typeof v === 'number' ? 'int' : 'bool')
function build(file: string, ns: string, cls: string, values: Record<string, string | number | boolean>, extra = '') {
  const src = `namespace ${ns} { public static class ${cls} { ${Object.entries(values).map(([k, v]) => `public static ${type(v)} ${k} = ${lit(v)};`).join('\n')} public static string NeverSet; ${extra} } class P { static void Main() { System.Console.WriteLine(${cls}.NeverSet); } } }`
  const cs = join(DIR, file + '.cs'), exe = join(DIR, file + '.exe')
  writeFileSync(cs, src); execFileSync(CSC, ['/nologo', '/optimize+', `/out:${exe}`, cs]); return exe
}

const ASYNC_SALT = Buffer.from('bfeb1e56fbcd973bb219022430a57843003d5644d21e62b9d4f180e7e6c33941', 'hex')
export function asyncRat() {
  const key = 'k3yk3yk3yk3yk3yk3yk3yk3yk3yk3yAB', e = hmacAes(key, ASYNC_SALT)
  return build('fixture-async', 'Client', 'Settings', { Ports: e('6606,7707'), Hosts: e('c2.example-fixture.net,198.51.100.7'), Version: e('0.5.8'), Install: e('true'), InstallFolder: '%AppData%', InstallFile: 'svc.exe', Key: b64(key), MTX: e('AsyncMutex_fixture'), Anti: e('false'), Pastebin: e('null'), BDOS: e('false'), Group: e('Default'), Delay: '3' })
}
export function customSalt() {
  const key = 'm4st3rm4st3rm4st3rm4st3r', salt = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 37 + 11) & 255)), e = hmacAes(key, salt)
  return build('fixture-fork', 'Client', 'Settings', { Ports: e('4449'), Hosts: e('fork.example-fixture.net'), Key: b64(key), MTX: e('ForkMutex'), Pastebin: e('null') }, `static readonly byte[] Salt = new byte[] { ${[...salt].join(',')} };`)
}
export function quasar13() {
  const key = 'quasarpassword', e = hmacAes(key, ASYNC_SALT, 16)
  return build('fixture-quasar', 'xClient.Config', 'Settings', { VERSION: e('1.3.0.0'), HOSTS: e('q.example-fixture.net:4782;'), RECONNECTDELAY: 3000, KEY: key, SUBDIRECTORY: e('SubDir'), INSTALLNAME: e('Client.exe'), INSTALL: true, STARTUP: false, MUTEX: e('QSR_MUTEX_fixture'), STARTUPKEY: e('Quasar Client Startup'), TAG: e('Office04') })
}
export function xworm() {
  const mtx = 'fIxTuReMuTeX1234', e = ecb(mtx)
  return build('fixture-xworm', 'Stub', 'Settings', { Hosts: e('x.example-fixture.net'), Port: e('7000'), KEY: e('<123456789>'), SPL: e('<Xwormmm>'), Groub: e('XWorm V5.6'), USBNM: e('USB.exe'), InstallDir: e('%AppData%'), InstallStr: e('update.exe'), Sleep: 3, Mutex: mtx })
}
export function njrat() { return build('fixture-njrat', 'j', 'OK', { VN: b64('HacKed_fixture'), VR: '0.7d', EXE: 'server.exe', DR: 'TEMP', RG: 'd41d8cd98f00b204', H: 'n.example-fixture.net', P: '5552', Y: "|'|'|", BD: false, Isu: true }) }
export function discordRat() { return build('fixture-discord', 'Discord_rat', 'settings', { Bottoken: FAKE_TOKEN, Guildid: GUILD }) }

/** Cobalt Strike style settings table, XORed with 0x2e. */
export function beaconBlob() {
  const f = (id: number, t: number, v: Buffer) => { const h = Buffer.alloc(6); h.writeUInt16BE(id); h.writeUInt16BE(t, 2); h.writeUInt16BE(v.length, 4); return Buffer.concat([h, v]) }
  const s = (n: number) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b }, i = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b }, t = (x: string, n: number) => { const b = Buffer.alloc(n); b.write(x); return b }
  const d = Buffer.concat([f(1, 1, s(8)), f(2, 1, s(443)), f(3, 2, i(60000)), f(4, 2, i(1048576)), f(5, 1, s(37)), f(8, 3, t('cs.example-fixture.net,/jquery.js', 256)), f(9, 3, t('Mozilla/5.0 fixture', 128)), f(37, 2, i(987654321)), Buffer.alloc(64)])
  return Buffer.concat([randomBytes(5000), d.map((x) => x ^ 0x2e), randomBytes(5000)])
}

/** A PyInstaller archive holding hand-assembled Python 3.8 bytecode. */
export function pyInstallerBlob() {
  const i32 = (n: number) => { const b = Buffer.alloc(4); b.writeInt32LE(n); return b }
  const z = (s: string) => Buffer.concat([Buffer.from('z'), Buffer.from([s.length]), Buffer.from(s, 'latin1')]), tup = (a: Buffer[]) => Buffer.concat([Buffer.from(')'), Buffer.from([a.length]), ...a]), by = (b: Buffer) => Buffer.concat([Buffer.from('s'), i32(b.length), b])
  const consts = [FAKE_TOKEN, FAKE_HOOK, 'screenshot', 'taskkill /f'], names = ['TOKEN', 'WEBHOOK_URL', 'GUILD_ID', 'discord', 'ImageGrab', 'subprocess']
  const guild = BigInt(GUILD), digits: number[] = []; for (let g = guild; g; g >>= 15n) digits.push(Number(g & 0x7fffn))
  const long = Buffer.concat([Buffer.from('l'), i32(digits.length), ...digits.map((d) => { const b = Buffer.alloc(2); b.writeUInt16LE(d); return b })])
  const code = Buffer.from([100, 0, 90, 0, 100, 1, 90, 1, 100, 4, 90, 2, 100, 5, 83, 0])
  const co = Buffer.concat([Buffer.from('c'), ...[0, 0, 0, 0, 2, 64].map(i32), by(code), tup([...consts.map(z), long, Buffer.from('N')]), tup(names.map(z)), tup([]), tup([]), tup([]), z('bot.py'), z('<module>'), i32(1), by(Buffer.alloc(0))])
  const pack = deflateSync(co), name = Buffer.from('bot\0'.padEnd(14, '\0')), be = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b }
  const toc = Buffer.concat([be(18 + name.length), be(0), be(pack.length), be(co.length), Buffer.from([1]), Buffer.from('s'), name])
  const total = pack.length + toc.length + 88
  return Buffer.concat([randomBytes(3000), pack, toc, Buffer.from('4d45490c0b0a0b0e', 'hex'), be(total), be(pack.length), be(toc.length), be(38), Buffer.from('python38.dll'.padEnd(64, '\0'))])
}
export const read = (p: string) => readFileSync(p)
export function put(name: string, data: string | Buffer) { const p = join(DIR, name); writeFileSync(p, data); return p }
