import { createContext, useContext, useState, useEffect, useCallback } from 'react'
import { getAIEnabled, setAIEnabled as setAIEnabledAPI } from '../api/client'

const AIFeatureContext = createContext(null)

export function AIFeatureProvider({ children }) {
  const [aiEnabled, setAiEnabled] = useState(true) // optimistic default
  const [loading, setLoading] = useState(true)

  // Fetch the global AI enabled status
  const fetchStatus = useCallback(async () => {
    try {
      const data = await getAIEnabled()
      setAiEnabled(data.ai_enabled)
    } catch {
      // If endpoint fails (e.g. not authenticated yet), default to true
      setAiEnabled(true)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchStatus()
  }, [fetchStatus])

  // Listen for auth events to re-fetch
  useEffect(() => {
    const handleAuth = () => fetchStatus()
    window.addEventListener('auth:login', handleAuth)
    return () => window.removeEventListener('auth:login', handleAuth)
  }, [fetchStatus])

  // Admin toggle function 
  const toggleAIEnabled = useCallback(async (enabled) => {
    const result = await setAIEnabledAPI(enabled)
    setAiEnabled(result.ai_enabled)
    return result
  }, [])

  return (
    <AIFeatureContext.Provider value={{ aiEnabled, loading, toggleAIEnabled, refetch: fetchStatus }}>
      {children}
    </AIFeatureContext.Provider>
  )
}

export function useAIFeature() {
  const ctx = useContext(AIFeatureContext)
  if (!ctx) {
    // Fallback for components rendered outside the provider
    return { aiEnabled: true, loading: false, toggleAIEnabled: async () => {}, refetch: () => {} }
  }
  return ctx
}

export default AIFeatureContext
