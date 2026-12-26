import { createRoot } from 'react-dom/client'
import '@fontsource-variable/instrument-sans'
import '@fontsource/commit-mono/400.css'
import '@fontsource/commit-mono/600.css'
import './app.css'
import { App } from './App'

createRoot(document.getElementById('root')!).render(<App />)
