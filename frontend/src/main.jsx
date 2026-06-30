import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import './index.css'
import { AuthProvider } from './contexts/AuthContext'
import { AIFeatureProvider } from './contexts/AIFeatureContext'

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <AuthProvider>
      <AIFeatureProvider>
        <App />
      </AIFeatureProvider>
    </AuthProvider>
  </React.StrictMode>,
)
