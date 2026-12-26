# Dependencies

## Shipped with the app

| Package | Used for | License |
| --- | --- | --- |
| [Electron](https://www.electronjs.org) | Desktop runtime | MIT |
| [7z-wasm](https://www.npmjs.com/package/7z-wasm) | Unpacking ZIP, RAR, 7Z, CAB, MSI, ISO and more in memory | LGPL-2.1+ with the unRAR restriction |
| [libyara-wasm](https://www.npmjs.com/package/libyara-wasm) | YARA rule matching | BSD-3-Clause (YARA) |
| [React](https://react.dev) | Interface | MIT |
| [Instrument Sans](https://github.com/Instrument/instrument-sans) | Interface typeface | OFL-1.1 |
| [Commit Mono](https://commitmono.com) | Typeface for hashes and code | OFL-1.1 |

The unRAR restriction means the RAR code may not be used to build a RAR-compatible archiver.
Full license texts are in each package folder under `node_modules`.

## Build and test only

electron-vite, Vite, electron-builder, TypeScript, Vitest, playwright-core.

The PE, .NET, Authenticode, OLE, VBA, PDF, ELF, LNK, Android and PyInstaller parsers are part of this repository.
