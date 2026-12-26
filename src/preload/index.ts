import { contextBridge, ipcRenderer, webUtils } from 'electron'
import type { AnalysisEvent, EyeshineApi } from '../shared/types'

const call = (ch: string) => async (...a: unknown[]) => {
  try { return await ipcRenderer.invoke(ch, ...a) } catch (e) { throw new Error((e as Error).message.replace(/^Error invoking remote method '[^']+': (?:\w*Error: )?/, '')) }
}
const listen = <T>(ch: string) => (cb: (v: T) => void) => { const f = (_: unknown, v: T) => cb(v); ipcRenderer.on(ch, f); return () => { ipcRenderer.off(ch, f) } }

const api = {
  state: call('state'), saveSettings: call('settings'), setKey: call('key:set'), removeKey: call('key:remove'), testProvider: call('provider:test'), pickFile: call('pick'),
  pathFor: (f: File) => webUtils.getPathForFile(f),
  analyze: call('analyze'), cancel: call('cancel'), onAnalysis: listen<AnalysisEvent>('analysis'),
  history: call('history'), report: call('report'), deleteReport: call('report:delete'), clearHistory: call('history:clear'),
  refreshIntel: call('intel:refresh'), uploadToVirusTotal: call('vt:upload'), onUpload: listen<string>('upload'), exportReport: call('export'),
  copy: call('copy'), openLink: call('link'), openRulesFolder: call('rules')
} as unknown as EyeshineApi
contextBridge.exposeInMainWorld('eyeshine', api)
