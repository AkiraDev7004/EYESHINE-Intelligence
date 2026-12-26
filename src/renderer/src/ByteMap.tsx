import { useState } from 'react'
import type { ByteCell, Report } from '../../shared/types'
import { bytes, hex } from './ui'

const KIND = { zero: 'empty', text: 'text', code: 'data', high: 'dense' } as const

/** The whole file at a glance: height is entropy, tone is the kind of bytes. */
export function ByteMap({ report, reveal = 1 }: { report: Pick<Report, 'byteMap' | 'file' | 'sections' | 'findings'>; reveal?: number }) {
  const [at, setAt] = useState<number | null>(null)
  const cells: ByteCell[] = report.byteMap, n = cells.length || 1, size = report.file.size
  const cell = at === null ? undefined : cells[at], off = at === null ? 0 : Math.floor((at / n) * size)
  const section = report.sections.find((s) => off >= s.offset && off < s.offset + s.size)
  const marks = report.findings.filter((f) => f.offset !== undefined && !f.source && (f.severity === 'high' || f.severity === 'medium'))
  return (
    <div className="bytemap">
      <svg viewBox={`0 0 ${n} 40`} preserveAspectRatio="none" role="img" aria-label="Entropy across the file" onMouseLeave={() => setAt(null)} onMouseMove={(e) => { const b = e.currentTarget.getBoundingClientRect(); setAt(Math.min(n - 1, Math.max(0, Math.floor(((e.clientX - b.left) / b.width) * n)))) }}>
        {cells.map((c, i) => { const h = Math.max(1.5, (c.e / 8) * 36); return <rect key={i} x={i + 0.12} y={40 - h} width={0.76} height={h} className={`c-${c.c}${i / n <= reveal ? '' : ' off'}${i === at ? ' on' : ''}`} /> })}
      </svg>
      <div className="marks">{marks.map((f, i) => <i key={i} title={f.title} className={`sev-${f.severity}`} style={{ left: `${(f.offset! / size) * 100}%` }} />)}</div>
      <div className="axis">{cell ? <><b>{hex(off)}</b><span>{KIND[cell.c]}</span><span>entropy {cell.e.toFixed(2)}</span>{section && <span>{section.name}</span>}</> : <><b>{hex(0)}</b><b className="end">{bytes(size)}</b></>}</div>
    </div>
  )
}
