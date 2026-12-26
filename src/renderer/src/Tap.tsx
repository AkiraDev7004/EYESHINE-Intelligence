import { useEffect, useId, useRef } from 'react'
import './tap.css'

export type Mood = 'idle' | 'greet' | 'work' | 'alert' | 'clear' | 'unknown' | 'suspicious' | 'malicious' | 'failed'

/**
 * Tap, an aye-aye: a nocturnal lemur that finds hidden bugs by tapping with one long finger.
 * Drawn by hand as a single SVG so every part can move on its own.
 */
export function Tap({ mood = 'idle', size = 320, follow = true, label }: { mood?: Mood; size?: number; follow?: boolean; label?: string }) {
  const ref = useRef<SVGSVGElement>(null), id = useId().replace(/[^\w]/g, '')
  useEffect(() => {
    if (!follow) return
    let raf = 0
    const move = (e: PointerEvent | DragEvent) => {
      cancelAnimationFrame(raf)
      raf = requestAnimationFrame(() => {
        const s = ref.current; if (!s) return
        const b = s.getBoundingClientRect(), dx = e.clientX - (b.left + b.width / 2), dy = e.clientY - (b.top + b.height * 0.42), d = Math.hypot(dx, dy) || 1, k = Math.min(1, d / 260)
        s.style.setProperty('--lx', `${((dx / d) * 6 * k).toFixed(2)}px`); s.style.setProperty('--ly', `${((dy / d) * 5 * k).toFixed(2)}px`)
      })
    }
    window.addEventListener('pointermove', move); window.addEventListener('dragover', move)
    return () => { cancelAnimationFrame(raf); window.removeEventListener('pointermove', move); window.removeEventListener('dragover', move) }
  }, [follow])

  const Eye = ({ x, side }: { x: number; side: 'l' | 'r' }) => (
    <g className={`eye eye-${side}`}>
      <circle cx={x} cy="132" r="28" className="socket" />
      <g clipPath={`url(#${id}${side})`}>
        <circle cx={x} cy="132" r="23.5" className="iris" />
        <circle cx={x} cy="132" r="23.5" className="iris-rim" />
        <g className="look"><ellipse cx={x} cy="132" rx="11" ry="12.5" className="pupil" /><circle cx={x - 5.5} cy="125" r="4.6" className="glint" /><circle cx={x + 5} cy="138" r="2" className="glint soft" /></g>
        <rect x={x - 27} y="80" width="54" height="26" className="lid lid-top" />
        <rect x={x - 27} y="158" width="54" height="26" className="lid lid-low" />
      </g>
      <path d={`M${x - 17} 138 Q${x} 116 ${x + 17} 138`} className="smile-eye" />
    </g>
  )

  const Hand = ({ side }: { side: 'l' | 'r' }) => (
    <g className={`hand hand-${side}`}>
      <g className={side === 'r' ? 'flip' : undefined}>
        <path d="M112 196 C98 206 96 222 106 232 C116 240 130 236 133 226 C136 214 128 200 112 196Z" className="fur" />
        <path d="M108 229 q-3 10 0 15" className="finger" /><path d="M115 232 q-1 11 1 15" className="finger" />
        <path d="M122 231 q3 14 3 23" className="finger long" /><path d="M129 226 q5 9 5 14" className="finger" />
      </g>
    </g>
  )

  return (
    <svg ref={ref} className={`tap tap-${mood}`} width={size} height={size * 0.8} viewBox="0 0 360 288" role="img" aria-label={label ?? `Tap the aye-aye, ${mood}`}>
      <defs>
        <clipPath id={id + 'l'}><circle cx="149" cy="132" r="23.5" /></clipPath>
        <clipPath id={id + 'r'}><circle cx="211" cy="132" r="23.5" /></clipPath>
        <clipPath id={id + 'desk'}><rect x="-40" y="-40" width="440" height="326" /></clipPath>
      </defs>
      <g clipPath={`url(#${id}desk)`}>
        <g className="tail">
          <path d="M226 280 C286 292 338 262 332 208 C328 172 298 158 280 172 C300 180 306 204 292 222 C276 242 248 244 222 246Z" className="fur-dark" />
          <path d="M326 186 L344 180 L332 198 L350 202 L334 214 L350 226 L330 228 L340 244 L320 242 L324 260 L306 254 L304 272 L288 262 L274 280 L262 262 Z M316 172 L322 156 L304 164 L300 150 L290 166 L276 158 L280 174 Z" className="fur-dark" />
        </g>
        <g className="torso">
          <path d="M126 178 C108 206 104 244 108 290 L252 290 C256 244 252 206 234 178Z" className="fur-dark" />
          <path d="M154 188 C148 212 148 246 152 290 L208 290 C212 246 212 212 206 188Z" className="chest" />
        </g>
        <g className="head">
          <g className="ear ear-l">
            <path d="M126 104 C108 88 84 38 52 34 C30 32 26 62 38 90 C52 122 88 142 118 138Z" className="ear-skin" />
            <path d="M112 106 C96 92 78 56 58 52 C46 52 46 72 54 90 C66 112 90 124 110 124Z" className="ear-in" />
            <path d="M104 108 C88 98 72 80 62 66 M102 117 C84 112 68 98 58 84" className="ear-vein" />
          </g>
          <g className="ear ear-r">
            <path d="M234 104 C252 88 276 38 308 34 C330 32 334 62 322 90 C308 122 272 142 242 138Z" className="ear-skin" />
            <path d="M248 106 C264 92 282 56 302 52 C314 52 314 72 306 90 C294 112 270 124 250 124Z" className="ear-in" />
            <path d="M256 108 C272 98 288 80 298 66 M258 117 C276 112 292 98 302 84" className="ear-vein" />
          </g>
          <path d="M180 66 C214 64 246 84 252 118 L264 124 L253 131 L263 143 L250 144 L256 158 L242 156 C230 184 206 196 180 196 C154 196 130 184 118 156 L104 158 L110 144 L97 143 L107 131 L96 124 L108 118 C114 84 146 64 180 66Z" className="fur" />
          <path d="M158 70 C160 54 168 48 172 44 C172 52 175 55 178 58 C180 48 186 42 192 40 C190 50 194 54 196 58 C200 54 204 52 208 52 C204 58 204 66 202 72Z" className="fur" />
          <path d="M180 104 C196 92 238 96 240 130 C242 158 222 164 210 166 C204 182 194 188 180 188 C166 188 156 182 150 166 C138 164 118 158 120 130 C122 96 164 92 180 104Z" className="mask" />
          <path d="M180 78 C176 92 176 98 180 110 C184 98 184 92 180 78Z" className="blaze" />
          <Eye x={149} side="l" /><Eye x={211} side="r" />
          <path d="M126 98 Q142 88 160 97" className="brow brow-l" /><path d="M200 97 Q218 88 234 98" className="brow brow-r" />
          <path d="M171 158 Q180 153 189 158 Q188 168 180 170 Q172 168 171 158Z" className="nose" /><path d="M175 159.500 Q179 157 183 159" className="nose-shine" />
          <g className="mouth">
            <path d="M166 174 Q173 180 180 174 Q187 180 194 174" className="m m-calm" />
            <g className="m-open"><path d="M166 173 Q180 178 194 173 Q192 189 180 189 Q168 189 166 173Z" className="gape" /><path d="M175 175.500 L175 181 Q177.500 182.500 179.700 181 L179.700 176 M180.300 176 L180.300 181 Q182.500 182.500 185 181 L185 175.500" className="teeth" /></g>
            <path d="M168 180 Q180 171 192 180" className="m m-sad" /><path d="M170 178 L190 175" className="m m-flat" /><ellipse cx="180" cy="180" rx="5" ry="6" className="gape m-oh" />
          </g>
          <path d="M124 158 l-24 -4 M125 164 l-22 5 M236 158 l24 -4 M235 164 l22 5" className="whisker" />
        </g>
        <g className="paw">
          <path d="M240 222 Q262 220 286 194" className="arm" />
          <path d="M279 184 L264 165 M285 180 L280 154 M292 180 L297 154 M298 185 L313 167 M278 193 L261 188" className="finger" />
          <circle cx="288" cy="191" r="14" className="fur" />
        </g>
        <g className="laptop">
          <path d="M100 216 Q100 208 108 208 L252 208 Q260 208 260 216 L264 286 L96 286Z" className="lid-back" />
          <path d="M104 210.500 L256 210.500" className="lid-edge" />
          <g className="badge"><circle cx="171" cy="248" r="6.500" /><circle cx="189" cy="248" r="6.500" /><path d="M160 240 Q154 230 160 229 Q167 231 168 238 M200 240 Q206 230 200 229 Q193 231 192 238" /></g>
        </g>
        <Hand side="l" /><Hand side="r" />
        <g className="bug">
          <path d="M306 128 l-9 -5 M305 136 l-11 1 M307 143 l-8 7 M328 128 l9 -5 M329 136 l11 1 M327 143 l8 7" className="legs" /><ellipse cx="317" cy="136" rx="11" ry="14" className="shell" /><path d="M317 124 V150" className="seam" /><path d="M308 125 Q317 115 326 125Z" className="bug-head" /><path d="M312 118 q-3 -6 -7 -6 M322 118 q3 -6 7 -6" className="legs" /><circle cx="312" cy="133" r="1.800" /><circle cx="322" cy="139" r="1.800" />
        </g>
        <path d="M256 92 q-7 11 0 15 q7 -4 0 -15Z" className="sweat" />
        <text x="262" y="66" className="query">?</text>
      </g>
    </svg>
  )
}
