<p align="center"><img src="resources/icon.png" width="120" alt="EYESHINE Intelligence logo: the face of Tap the aye-aye"></p>
<h1 align="center">EYESHINE Intelligence</h1>
<p align="center">Static malware analysis, configuration extraction and threat intelligence for the desktop.</p>

![Home screen](docs/home.jpg)

EYESHINE takes a suspicious file apart without ever running it. It reads the structure, matches YARA rules, recovers the configuration of known RATs and checks the hash against threat intelligence services. Everything except the hash lookup happens on your computer.

*Eyeshine* is the glow that gives away an animal in the dark. **Tap**, the mascot, is an aye-aye: a nocturnal lemur that finds hidden bugs by tapping.

## Malware Config

![Recovered AsyncRAT configuration](docs/config.jpg)

Values are shown in full, under their original names, with the method and confidence behind each one. Every field is marked as extracted, partial, encrypted, unknown or not recovered. Nothing is guessed.

| Family | How the configuration is recovered |
| --- | --- |
| AsyncRAT, DcRat, VenomRAT and forks | .NET initializer, PBKDF2 + AES-CBC, confirmed by HMAC. Custom salts are read from the sample |
| Quasar RAT | Same scheme, AES-128 and AES-256 variants |
| XWorm | AES-256-ECB, key derived from the mutex |
| njRAT | Settings layout and Base64 |
| Remcos | RC4 `SETTINGS` resource |
| Cobalt Strike | XORed beacon settings table |
| Discord RATs and webhook stealers | .NET fields, Python source, PyInstaller bytecode, other scripts |
| Anything else | Settings classes, script assignments, embedded Discord and Telegram credentials |

YARA rules also recognize Agent Tesla, RedLine, NanoCore and LokiBot, without configuration extraction.

## Supported files

EXE, DLL, SYS, MSI, ZIP, RAR, 7Z, CAB, ISO, TAR, GZ, PDF, DOCX, XLSX, PPTX, DOC, XLS, JS, PY, BAT, CMD, PS1, VBS, HTA, LNK, APK, JAR, ELF. Any other file still gets hashes, entropy, strings, network indicators and YARA. Archives are opened up to three levels deep, and the usual sample password `infected` is tried automatically.

## Install

Requires Windows 10 or 11, 64-bit. Take the setup or the portable build from this repository's Releases page once one is published, or build it yourself:

```
git clone https://github.com/AkiraDev7004/EYESHINE-Intelligence.git
cd EYESHINE-Intelligence
npm ci
npm start
```

Building needs [Node.js](https://nodejs.org) 22.12 or newer. `npm run dist` writes the installer and the portable build to `release/`. Use a short folder path for that, because the installer compiler cannot handle paths over 260 characters.

The builds are not code signed, so SmartScreen will warn on first start. Antivirus software may quarantine samples before EYESHINE can read them. Work with real samples in an isolated machine.

## Threat intelligence

Add your own keys under Settings. They are encrypted with Windows data protection (DPAPI) and never leave the computer except to the service they belong to.

| Service | Key |
| --- | --- |
| VirusTotal | [Free account](https://www.virustotal.com/gui/my-apikey) |
| MalwareBazaar, ThreatFox, URLhaus | [One free abuse.ch key](https://auth.abuse.ch/) |
| LevelBlue OTX | [Free account](https://otx.alienvault.com/api) |
| CIRCL hashlookup | None, off by default |

The free VirusTotal API allows 4 requests a minute and is not licensed for commercial use. EYESHINE spaces its requests to stay within the limit.

## Privacy and safety

- Samples are never executed, loaded or written back to disk.
- Lookups send the SHA-256 hash and nothing else. Turn them off for fully offline use.
- Uploading a file to VirusTotal is a separate button with its own confirmation every time.
- Recovered tokens, webhooks and C2 addresses are only displayed. The app has no code that contacts them.
- No account, no telemetry. History, settings and reports are in `%APPDATA%\EYESHINE Intelligence`. Reports are stored unencrypted.

## Verdicts

| | |
| --- | --- |
| **Malicious** | A family was identified locally, or a service reports it as malicious |
| **Suspicious** | Strong static findings, or a few engines disagree with the rest |
| **Undetected** | Known to a service, with no detections |
| **Unknown** | No service knows it and nothing stood out. This does not mean safe |

## Limits

- Extractors were tested with synthetic files built to the documented formats, not with live samples. Modified builders may need adjustments.
- Values that only exist while the malware runs cannot be recovered. Heavily obfuscated or packed samples usually need unpacking first.
- PyInstaller name and value pairs are recovered for Python 3.6 to 3.12. Later versions yield strings only.
- Remcos field names are assigned by position, so unknown positions are labeled as such.
- Signature checks do not query certificate revocation. MSI, JAR and APK signatures are listed but not verified.
- Deep analysis covers the first 256 MB of a file, YARA the first 64 MB. Hashes always cover the whole file.

## Architecture

```
src/renderer   Interface. Sandboxed, no network, no Node access
src/preload    The narrow bridge between interface and main process
src/main       Windows, storage, key vault, export
src/intel      One small module per intelligence service. Receives hashes only
src/engine     Parsers and extractors, run in a disposable process per analysis
src/shared     Types and verdict logic
rules          Built-in YARA rules
```

Electron was chosen because the interface, engine and tests share one memory-safe language, and because it can isolate the parser from everything else. A malformed file can crash the analysis process, but not the app. YARA and 7-Zip run as WebAssembly.

To add your own YARA rules, put `.yar` files in the folder opened from Settings. `meta: family` and `meta: severity` (`high`, `medium`, `low`, `info`) are understood. A new service is one module in `src/intel` plus an entry in `PROVIDERS`.

## Development

| Command | |
| --- | --- |
| `npm run dev` | Start with live reload |
| `npm test` | Unit and engine tests |
| `node test/e2e.mjs` | Drive the built app, after `npm test` and `npm run build` |
| `npm run typecheck` | TypeScript |
| `npm run dist` | Installer and portable build |

## License

[MIT](LICENSE). Bundled components are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
