import { createContext, useContext, useState, useEffect, useCallback } from 'react'
import { getAIEnabled, setAIEnabled as setAIEnabledAPI } from '../api/client'

const AIFeatureContext = createContext(null)

// How often an open session re-reads the setting, so an administrator's
// change reaches other users without a reload.
const REFRESH_MS = 2 * 60 * 1000

export const AI_READINESS_MESSAGES = {
  off: 'AI features are turned off by an administrator.',
  no_provider: 'AI is on, but no provider is configured.',
  no_model: 'AI is on, but no model is configured.',
  unreachable: 'AI is on, but the provider is not reachable right now.',
  unknown: 'AI status could not be checked.',
  ready: 'AI is ready.',
}

export function AIFeatureProvider({ children }) {
  // Until the server answers, AI is treated as off: a control that looks
  // usable and then fails is worse than one that appears a moment later.
  const [aiEnabled, setAiEnabled] = useState(false)
  const [readiness, setReadiness] = useState('unknown')
  const [loading, setLoading] = useState(true)

  const fetchStatus = useCallback(async () => {
    try {
      const data = await getAIEnabled()
      setAiEnabled(!!data.ai_enabled)
      setReadiness(data.readiness || (data.ai_enabled ? 'ready' : 'off'))
    } catch {
      setAiEnabled(false)
      setReadiness('unknown')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchStatus()
    const timer = setInterval(fetchStatus, REFRESH_MS)
    const onFocus = () => fetchStatus()
    window.addEventListener('focus', onFocus)
    window.addEventListener('auth:login', onFocus)
    return () => {
      clearInterval(timer)
      window.removeEventListener('focus', onFocus)
      window.removeEventListener('auth:login', onFocus)
    }
  }, [fetchStatus])

  // Admin toggle function
  const toggleAIEnabled = useCallback(async (enabled) => {
    const result = await setAIEnabledAPI(enabled)
    setAiEnabled(!!result.ai_enabled)
    fetchStatus()
    return result
  }, [fetchStatus])

  const value = {
    aiEnabled,
    readiness,
    aiReady: aiEnabled && readiness === 'ready',
    statusMessage: AI_READINESS_MESSAGES[readiness] || AI_READINESS_MESSAGES.unknown,
    loading,
    toggleAIEnabled,
    refetch: fetchStatus,
  }

  return (
    <AIFeatureContext.Provider value={value}>
      {children}
    </AIFeatureContext.Provider>
  )
}

export function useAIFeature() {
  const ctx = useContext(AIFeatureContext)
  if (!ctx) {
    // Rendered outside the provider: the setting is unknown, so treat AI as off.
    return {
      aiEnabled: false, readiness: 'unknown', aiReady: false,
      statusMessage: AI_READINESS_MESSAGES.unknown, loading: false,
      toggleAIEnabled: async () => {}, refetch: () => {},
    }
  }
  return ctx
}

export default AIFeatureContext
