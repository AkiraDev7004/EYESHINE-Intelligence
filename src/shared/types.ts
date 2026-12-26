export type Verdict = 'malicious' | 'suspicious' | 'undetected' | 'unknown'
export type Severity = 'high' | 'medium' | 'low' | 'info'
export type Confidence = 'high' | 'medium' | 'low'

export const STAGES = [
  'File Inspection',
  'Hash Calculation',
  'Static Analysis',
  'Signature Detection',
  'Malware Family Identification',
  'Configuration Extraction',
  'Threat Intelligence Lookup',
  'Final Report'
] as const

export interface Finding {
  id: string
  title: string
  severity: Severity
  category: string
  detail?: string
  evidence?: string[]
  offset?: number
  /** Path inside a container, when the finding came from a nested file. */
  source?: string
}

/** How much of a configuration value was recovered. */
export type FieldState = 'extracted' | 'partial' | 'encrypted' | 'unknown' | 'unrecovered'

export interface ConfigField {
  /** Original name from the sample, or the positional name for nameless formats. */
  key: string
  /** Analyst-facing meaning, when known. */
  role?: string
  value: string | number | boolean | null | ConfigField[]
  state: FieldState
  method: string
  confidence: Confidence
  /** Value as stored in the sample, when it differs from `value`. */
  raw?: string
}

export interface ConfigBlock {
  family: string
  /** False when the values are real but no malware family was established. */
  identified: boolean
  type: string
  method: string
  confidence: Confidence
  source?: string
  fields: ConfigField[]
}

export interface RuleMatch {
  rule: string
  family?: string
  description?: string
  severity: Severity
  strings: { id: string; offset: number; data: string }[]
  source?: string
}

export interface NetworkIndicator {
  kind: 'url' | 'domain' | 'ip' | 'email'
  value: string
  offset?: number
  source?: string
  /** Widely used infrastructure (schemas, CAs, vendors). */
  common?: boolean
  /** Recovered from a parsed configuration rather than from raw strings. */
  fromConfig?: boolean
}

export interface ExtractedString {
  value: string
  offset: number
  encoding: 'ascii' | 'utf16' | 'dotnet' | 'decoded'
  tag?: string
  source?: string
}

export type SignatureStatus = 'valid' | 'untrusted' | 'invalid' | 'present' | 'unsigned' | 'not-applicable'

export interface CertificateInfo {
  subject: string
  issuer: string
  serial: string
  validFrom: string
  validTo: string
  thumbprint: string
}

export interface SignatureInfo {
  status: SignatureStatus
  summary: string
  signer?: string
  digestAlgorithm?: string
  timestamp?: string
  certificates: CertificateInfo[]
}

export interface MetaGroup {
  title: string
  rows: [string, string][]
}

export interface SectionInfo {
  name: string
  offset: number
  size: number
  virtualSize?: number
  entropy: number
  flags?: string
}

export interface NestedFile {
  path: string
  size: number
  type?: string
  sha256?: string
  encrypted?: boolean
  analyzed: boolean
}

/** One cell of the byte map: entropy 0..8 and the dominant byte class. */
export interface ByteCell {
  e: number
  c: 'zero' | 'text' | 'code' | 'high'
}

export interface FileFacts {
  name: string
  path: string
  size: number
  extension: string
  mime: string
  typeName: string
  created?: string
  modified?: string
  extensionMismatch: boolean
}

export interface Detection {
  engine: string
  result: string | null
  category: 'malicious' | 'suspicious' | 'undetected' | 'other'
}

export type IntelStatus = 'found' | 'not-found' | 'error' | 'rate-limited' | 'no-key' | 'disabled' | 'offline'

export interface IntelResult {
  provider: string
  name: string
  status: IntelStatus
  message?: string
  verdict?: 'malicious' | 'suspicious' | 'clean'
  ratio?: { hits: number; total: number }
  family?: string
  detections?: Detection[]
  facts?: [string, string][]
  tags?: string[]
  link?: string
  checkedAt: string
}

export interface Report {
  id: string
  startedAt: string
  finishedAt?: string
  durationMs?: number
  file: FileFacts
  hashes: { sha256: string; sha1: string; md5: string; imphash?: string; authentihash?: string }
  entropy: number
  byteMap: ByteCell[]
  verdict: Verdict
  reasons: string[]
  family?: string
  metadata: MetaGroup[]
  sections: SectionInfo[]
  signature: SignatureInfo
  findings: Finding[]
  rules: RuleMatch[]
  configs: ConfigBlock[]
  network: NetworkIndicator[]
  strings: ExtractedString[]
  stringTotal: number
  nested: NestedFile[]
  needsPassword: boolean
  intel: IntelResult[]
  /** Steps that could not complete. Never silently dropped. */
  warnings: string[]
}

export interface HistoryEntry {
  id: string
  name: string
  size: number
  sha256: string
  typeName: string
  verdict: Verdict
  family?: string
  ratio?: { hits: number; total: number }
  analyzedAt: string
}

export interface ProviderInfo {
  id: string
  name: string
  needsKey: boolean
  keyId?: string
  keyUrl?: string
  enabled: boolean
  hasKey: boolean
}

export interface Settings {
  username: string | null
  lookups: boolean
  providers: Record<string, boolean>
  reduceMotion: boolean
}

export interface AppState {
  settings: Settings
  providers: ProviderInfo[]
  vaultAvailable: boolean
  version: string
}

export type AnalysisEvent =
  | { type: 'stage'; id: string; stage: number; note?: string }
  | { type: 'progress'; id: string; value: number }
  | { type: 'patch'; id: string; patch: Partial<Report> }
  | { type: 'done'; id: string; report: Report }
  | { type: 'failed'; id: string; message: string }

/** Everything the renderer can ask for. Implemented in preload. */
export interface EyeshineApi {
  state(): Promise<AppState>
  saveSettings(patch: Partial<Settings>): Promise<AppState>
  setKey(keyId: string, value: string): Promise<AppState>
  removeKey(keyId: string): Promise<AppState>
  testProvider(id: string): Promise<{ ok: boolean; message: string }>
  pickFile(): Promise<string | null>
  pathFor(file: File): string
  analyze(path: string, password?: string): Promise<string>
  cancel(id: string): Promise<void>
  onAnalysis(cb: (e: AnalysisEvent) => void): () => void
  history(): Promise<HistoryEntry[]>
  report(id: string): Promise<Report | null>
  deleteReport(id: string): Promise<HistoryEntry[]>
  clearHistory(): Promise<HistoryEntry[]>
  refreshIntel(id: string): Promise<Report>
  uploadToVirusTotal(id: string): Promise<Report>
  onUpload(cb: (message: string) => void): () => void
  exportReport(id: string, format: 'html' | 'json'): Promise<string | null>
  copy(text: string): Promise<void>
  openLink(url: string): Promise<void>
  openRulesFolder(): Promise<void>
}
