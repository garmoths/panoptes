import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { MotionConfig } from 'framer-motion'
import RuntimeApp from './RuntimeApp'
import AppErrorBoundary from './components/AppErrorBoundary'
import './index.css'
import './console.css'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <AppErrorBoundary>
      <MotionConfig reducedMotion="user">
        <RuntimeApp/>
      </MotionConfig>
    </AppErrorBoundary>
  </StrictMode>
)
