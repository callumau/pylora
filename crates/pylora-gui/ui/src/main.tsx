import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import './index.css'

// With Tauri's native dragDropEnabled disabled (so HTML5 folder DnD works on
// macOS/Windows), prevent OS file drops from navigating the webview.
for (const eventName of ['dragover', 'drop'] as const) {
  window.addEventListener(eventName, event => {
    if (event.dataTransfer?.types.includes('Files')) {
      event.preventDefault()
    }
  })
}

const container = document.getElementById('root')
if (!container) throw new Error('missing #root element')

createRoot(container).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
