import { useState, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  FiCpu, FiDownload, FiCheck, FiAlertCircle, FiLoader,
  FiServer, FiHardDrive, FiZap, FiRefreshCw, FiBox,
  FiGlobe, FiKey, FiPlay, FiLink, FiPower, FiFileText
} from 'react-icons/fi'
import toast from 'react-hot-toast'
import { getAIHealth, getAIModels, pullAIModel, getAIProviderConfig, switchAIProvider, testAIProvider, getExecutiveSummaryDigestSchedule, setExecutiveSummaryDigestSchedule } from '../../api/client'
import { useTheme } from '../../contexts/ThemeContext'
import { useAIFeature } from '../../contexts/AIFeatureContext'

// ─── Format bytes human-readable ───
function formatBytes(bytes) {
  if (!bytes || bytes === 0) return '—'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const i = Math.floor(Math.log(bytes) / Math.log(1024))
  return (bytes / Math.pow(1024, i)).toFixed(1) + ' ' + units[i]
}

// Provider display config
const PROVIDERS = {
  ollama: {
    label: 'Ollama',
    description: 'Open-source LLM inference server (self-hosted)',
    icon: FiServer,
    color: 'emerald',
    fields: ['baseUrl', 'model'],
    defaults: { baseUrl: 'http://localhost:11434', model: 'qwen3:14b' },
    supportsModelPull: true,
  },
  openai: {
    label: 'OpenAI / Compatible',
    description: 'OpenAI, Azure OpenAI, vLLM, LiteLLM, or any OpenAI-compatible API',
    icon: FiGlobe,
    color: 'blue',
    fields: ['apiKey', 'baseUrl', 'model'],
    defaults: { baseUrl: 'https://api.openai.com/v1', model: 'gpt-4o-mini' },
    supportsModelPull: false,
  },
  anthropic: {
    label: 'Anthropic Claude',
    description: 'Anthropic Claude API',
    icon: FiGlobe,
    color: 'purple',
    fields: ['apiKey', 'model'],
    defaults: { baseUrl: '', model: 'claude-sonnet-4-20250514' },
    supportsModelPull: false,
  },
}

export default function AISettings() {
  const { isDarkMode } = useTheme()
  const { aiEnabled, toggleAIEnabled, refetch: refetchAIFeature } = useAIFeature()
  const queryClient = useQueryClient()
  const [modelName, setModelName] = useState('')
  const [pullProgress, setPullProgress] = useState(null)
  const [togglingAI, setTogglingAI] = useState(false)

  // ─── Provider management state ───
  const [providerForm, setProviderForm] = useState({
    provider: 'ollama',
    apiKey: '',
    baseUrl: '',
    model: '',
  })
  const [testResult, setTestResult] = useState(null)

  // ─── B4: Executive summary recurring digest schedule ───
  const [digestForm, setDigestForm] = useState({ enabled: false, frequency: 'daily', days: 1 })

  const { data: digestSchedule } = useQuery({
    queryKey: ['ai-digest-schedule'],
    queryFn: getExecutiveSummaryDigestSchedule,
    staleTime: 30000,
  })

  useEffect(() => {
    if (digestSchedule) setDigestForm(digestSchedule)
  }, [digestSchedule])

  const digestMutation = useMutation({
    mutationFn: setExecutiveSummaryDigestSchedule,
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['ai-digest-schedule'] })
      toast.success(result.enabled ? 'Recurring digest enabled' : 'Recurring digest disabled')
    },
    onError: (err) => {
      toast.error(err.response?.data?.detail || 'Failed to update digest schedule')
    },
  })

  // ─── Health check ───
  const {
    data: health,
    isLoading: healthLoading,
    isError: healthError,
    refetch: refetchHealth,
  } = useQuery({
    queryKey: ['ai-health'],
    queryFn: getAIHealth,
    staleTime: 30000,
    retry: 1,
  })

  // ─── Models list ───
  const {
    data: modelsData,
    isLoading: modelsLoading,
    refetch: refetchModels,
  } = useQuery({
    queryKey: ['ai-models'],
    queryFn: getAIModels,
    staleTime: 30000,
    retry: 1,
    enabled: health?.status === 'connected',
  })

  // ─── Provider config ───
  const { data: providerConfig } = useQuery({
    queryKey: ['ai-provider'],
    queryFn: getAIProviderConfig,
    staleTime: 30000,
    retry: 1,
  })

  // Sync form with active provider config on load
  useEffect(() => {
    if (providerConfig) {
      setProviderForm(f => ({
        ...f,
        provider: providerConfig.provider || 'ollama',
        baseUrl: providerConfig.base_url || providerConfig.ollama_url || '',
        model: providerConfig.default_model || '',
      }))
    }
  }, [providerConfig])

  // ─── Pull model mutation ───
  const pullMutation = useMutation({
    mutationFn: (name) => pullAIModel(name),
    onMutate: () => {
      setPullProgress('Starting download...')
    },
    onSuccess: (result) => {
      setPullProgress(null)
      setModelName('')
      toast.success(result.message || 'Model pulled successfully')
      queryClient.invalidateQueries({ queryKey: ['ai-models'] })
      queryClient.invalidateQueries({ queryKey: ['ai-health'] })
    },
    onError: (err) => {
      setPullProgress(null)
      const detail = err.response?.data?.detail || err.message
      toast.error(`Failed to pull model: ${detail}`)
    },
  })

  // ─── Switch provider mutation ───
  const switchMutation = useMutation({
    mutationFn: switchAIProvider,
    onSuccess: (result) => {
      if (result.status === 'connected') {
        toast.success(`Connected to ${PROVIDERS[providerForm.provider]?.label || providerForm.provider}`)
      } else {
        toast.error(`Provider switch failed: ${result.error || 'Unknown error'}`)
      }
      queryClient.invalidateQueries({ queryKey: ['ai-health'] })
      queryClient.invalidateQueries({ queryKey: ['ai-models'] })
      queryClient.invalidateQueries({ queryKey: ['ai-provider'] })
    },
    onError: (err) => {
      toast.error(`Provider switch failed: ${err.response?.data?.detail || err.message}`)
    },
  })

  // ─── Test provider mutation ───
  const testMutation = useMutation({
    mutationFn: testAIProvider,
    onSuccess: (result) => {
      setTestResult(result)
      if (result.status === 'connected') {
        toast.success('Connection test successful')
      } else {
        toast.error(`Test failed: ${result.error || 'Unknown error'}`)
      }
    },
    onError: (err) => {
      setTestResult({ status: 'error', error: err.response?.data?.detail || err.message })
      toast.error(`Test failed: ${err.response?.data?.detail || err.message}`)
    },
  })

  const handlePullModel = (e) => {
    e.preventDefault()
    const name = modelName.trim()
    if (!name) return
    pullMutation.mutate(name)
  }

  // ─── Styles ───
  const card = isDarkMode
    ? 'bg-[#111] border border-[#2a2a2a] rounded-lg'
    : 'bg-white border border-gray-200 rounded-lg shadow-sm'
  const muted = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const heading = isDarkMode ? 'text-white' : 'text-gray-900'
  const subheading = isDarkMode ? 'text-gray-300' : 'text-gray-700'
  const inputCls = `w-full text-sm px-3 py-2 rounded-lg border outline-none transition-colors ${
    isDarkMode
      ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white placeholder-gray-600 focus:border-teal-500/50'
      : 'bg-gray-50 border-gray-200 text-gray-900 placeholder-gray-400 focus:border-teal-500'
  }`

  const isConnected = health?.status === 'connected'
  const models = modelsData?.models || []
  const activeProvider = providerConfig?.provider || health?.provider_config?.provider || 'ollama'
  const activeProviderInfo = PROVIDERS[activeProvider] || PROVIDERS.ollama
  const selectedProviderInfo = PROVIDERS[providerForm.provider] || PROVIDERS.ollama

  // Whether the selected provider supports model pulling (Ollama only)
  const canPullModels = activeProvider === 'ollama' && isConnected

  const handleToggleAI = async () => {
    setTogglingAI(true)
    try {
      const result = await toggleAIEnabled(!aiEnabled)
      refetchAIFeature()
      toast.success(result.message || (result.ai_enabled ? 'AI features enabled' : 'AI features disabled'))
    } catch (err) {
      toast.error(err.response?.data?.detail || 'Failed to update AI status')
    } finally {
      setTogglingAI(false)
    }
  }

  return (
    <div className="space-y-6">
      {/* ── AI Features Global Toggle ── */}
      <div className={`${card} ${!aiEnabled ? (isDarkMode ? 'border-amber-500/30' : 'border-amber-300') : ''}`}>
        <div className="p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className={`p-2.5 rounded-lg ${aiEnabled ? 'bg-teal-500/10' : 'bg-amber-500/10'}`}>
                <FiPower className={aiEnabled ? 'text-teal-500' : 'text-amber-500'} size={22} />
              </div>
              <div>
                <h3 className={`font-semibold ${heading}`}>AI Features</h3>
                <p className={`text-sm ${muted}`}>
                  {aiEnabled
                    ? 'AI assistant, intelligence briefings, field drafts, and rule AI tools are available to all users.'
                    : 'AI features are disabled. All AI tools, buttons, and panels will be greyed out and inaccessible.'}
                </p>
              </div>
            </div>
            <div className="flex items-center gap-3">
              <span className={`text-sm font-medium ${aiEnabled ? 'text-teal-400' : (isDarkMode ? 'text-amber-400' : 'text-amber-600')}`}>
                {aiEnabled ? 'Enabled' : 'Disabled'}
              </span>
              <button
                onClick={handleToggleAI}
                disabled={togglingAI}
                className={`relative inline-flex h-7 w-12 items-center rounded-full transition-colors duration-200 focus:outline-none focus:ring-2 focus:ring-teal-500/50 ${
                  togglingAI ? 'opacity-50 cursor-wait' : 'cursor-pointer'
                } ${aiEnabled ? 'bg-teal-500' : (isDarkMode ? 'bg-[#3a3a3a]' : 'bg-gray-300')}`}
                aria-label={aiEnabled ? 'Disable AI features' : 'Enable AI features'}
              >
                <span
                  className={`inline-block h-5 w-5 transform rounded-full bg-white shadow-md transition-transform duration-200 ${
                    aiEnabled ? 'translate-x-6' : 'translate-x-1'
                  }`}
                />
              </button>
            </div>
          </div>
          {!aiEnabled && (
            <div className={`mt-3 p-3 rounded-lg text-sm flex items-start gap-2 ${isDarkMode ? 'bg-amber-500/10 text-amber-300' : 'bg-amber-50 text-amber-700'}`}>
              <FiAlertCircle className="mt-0.5 flex-shrink-0" size={16} />
              <span>
                When disabled, AI chat panels, intelligence briefings, field draft buttons, executive summary,
                rule AI tools (explain, generate, validate, auto-MITRE, chat), and image analysis will all appear
                greyed out with a "AI Unavailable" indicator.
              </span>
            </div>
          )}
        </div>
      </div>

      {aiEnabled && (<>
      {/* ── Executive Summary Recurring Digest ── */}
      <div className={card}>
        <div className="p-5">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-lg bg-teal-500/10">
                <FiFileText className="text-teal-500" size={22} />
              </div>
              <div>
                <h3 className={`font-semibold ${heading}`}>Executive Summary Digest</h3>
                <p className={`text-sm ${muted}`}>
                  Automatically generate and store an executive summary on a schedule.
                  View past digests from the Executive Summary panel (no email is sent).
                </p>
              </div>
            </div>
            <button
              onClick={() => setDigestForm((f) => ({ ...f, enabled: !f.enabled }))}
              className={`relative inline-flex h-7 w-12 items-center rounded-full transition-colors duration-200 flex-shrink-0 ${
                digestForm.enabled ? 'bg-teal-500' : (isDarkMode ? 'bg-[#3a3a3a]' : 'bg-gray-300')
              }`}
              aria-label={digestForm.enabled ? 'Disable recurring digest' : 'Enable recurring digest'}
            >
              <span
                className={`inline-block h-5 w-5 transform rounded-full bg-white shadow-md transition-transform duration-200 ${
                  digestForm.enabled ? 'translate-x-6' : 'translate-x-1'
                }`}
              />
            </button>
          </div>
          <div className={`grid grid-cols-2 gap-3 ${!digestForm.enabled ? 'opacity-50 pointer-events-none' : ''}`}>
            <div>
              <label className={`block text-xs font-medium mb-1 ${muted}`}>Frequency</label>
              <select
                value={digestForm.frequency}
                onChange={(e) => setDigestForm((f) => ({ ...f, frequency: e.target.value }))}
                className={inputCls}
              >
                <option value="daily">Daily</option>
                <option value="weekly">Weekly</option>
              </select>
            </div>
            <div>
              <label className={`block text-xs font-medium mb-1 ${muted}`}>Report window</label>
              <select
                value={digestForm.days}
                onChange={(e) => setDigestForm((f) => ({ ...f, days: Number(e.target.value) }))}
                className={inputCls}
              >
                <option value={1}>Last 24 Hours</option>
                <option value={7}>Last 7 Days</option>
                <option value={30}>Last 30 Days</option>
              </select>
            </div>
          </div>
          <button
            onClick={() => digestMutation.mutate(digestForm)}
            disabled={digestMutation.isPending}
            className="mt-4 flex items-center gap-2 px-4 py-2 bg-teal-600 hover:bg-teal-700 disabled:opacity-50 text-white text-sm font-medium rounded-lg transition-colors"
          >
            {digestMutation.isPending ? <FiLoader className="animate-spin" size={14} /> : <FiCheck size={14} />}
            Save Schedule
          </button>
        </div>
      </div>

      {/* ── Connection Status Card ── */}
      <div className={card}>
        <div className="p-5">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-3">
              <div className={`p-2.5 rounded-lg ${isConnected ? 'bg-emerald-500/10' : 'bg-red-500/10'}`}>
                <FiServer className={isConnected ? 'text-emerald-500' : 'text-red-500'} size={22} />
              </div>
              <div>
                <h3 className={`font-semibold ${heading}`}>
                  {activeProviderInfo.label} Connection
                </h3>
                <p className={`text-sm ${muted}`}>
                  {activeProviderInfo.description}
                </p>
              </div>
            </div>
            <div className="flex items-center gap-3">
              {healthLoading ? (
                <div className="flex items-center gap-2">
                  <FiLoader className="animate-spin text-teal-500" size={16} />
                  <span className={`text-sm ${muted}`}>Checking...</span>
                </div>
              ) : isConnected ? (
                <span className="flex items-center gap-1.5 text-sm text-emerald-400 font-medium">
                  <FiCheck size={16} />
                  Connected
                </span>
              ) : (
                <span className="flex items-center gap-1.5 text-sm text-red-400 font-medium">
                  <FiAlertCircle size={16} />
                  {healthError ? 'Unreachable' : 'Disconnected'}
                </span>
              )}
              <button
                onClick={() => { refetchHealth(); refetchModels(); }}
                className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a] text-gray-500 hover:text-gray-300' : 'hover:bg-gray-100 text-gray-400 hover:text-gray-600'}`}
                title="Refresh"
              >
                <FiRefreshCw size={16} />
              </button>
            </div>
          </div>

          {/* Connection Details */}
          {isConnected && (
            <div className={`grid grid-cols-3 gap-4 p-3 rounded-lg ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
              <div>
                <p className={`text-xs ${muted} mb-0.5`}>Provider</p>
                <p className={`text-sm font-medium ${subheading}`}>{activeProviderInfo.label}</p>
              </div>
              <div>
                <p className={`text-xs ${muted} mb-0.5`}>Models Available</p>
                <p className={`text-sm font-semibold ${subheading}`}>{health?.model_count || models.length || 0}</p>
              </div>
              <div>
                <p className={`text-xs ${muted} mb-0.5`}>Default Model</p>
                <p className={`text-sm font-mono ${subheading}`}>{modelsData?.default_model || providerConfig?.default_model || '—'}</p>
              </div>
            </div>
          )}

          {!isConnected && !healthLoading && (
            <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-red-500/5 border border-red-500/20' : 'bg-red-50 border border-red-200'}`}>
              <p className={`text-sm ${isDarkMode ? 'text-red-300' : 'text-red-700'}`}>
                Cannot connect to the LLM provider. Verify the connection settings below and ensure the service is accessible from this network.
              </p>
            </div>
          )}
        </div>
      </div>

      {/* ── LLM Provider Configuration Card ── */}
      <div className={card}>
        <div className="p-5">
          <div className="flex items-center gap-3 mb-4">
            <div className="p-2.5 bg-indigo-500/10 rounded-lg">
              <FiGlobe className="text-indigo-500" size={22} />
            </div>
            <div>
              <h3 className={`font-semibold ${heading}`}>LLM Provider Configuration</h3>
              <p className={`text-sm ${muted}`}>
                Configure the external LLM service that powers METIS AI
              </p>
            </div>
          </div>

          {/* Provider selection tabs */}
          <div className="flex gap-2 mb-4">
            {Object.entries(PROVIDERS).map(([key, info]) => {
              const Icon = info.icon
              const isActive = providerForm.provider === key
              const colorMap = {
                emerald: isActive ? 'border-emerald-500 bg-emerald-500/10 text-emerald-400' : '',
                blue: isActive ? 'border-blue-500 bg-blue-500/10 text-blue-400' : '',
                purple: isActive ? 'border-purple-500 bg-purple-500/10 text-purple-400' : '',
              }
              return (
                <button
                  key={key}
                  onClick={() => {
                    setProviderForm(f => ({
                      ...f,
                      provider: key,
                      apiKey: '',
                      baseUrl: info.defaults.baseUrl,
                      model: info.defaults.model,
                    }))
                    setTestResult(null)
                  }}
                  className={`flex items-center gap-2 px-4 py-2.5 rounded-lg border text-sm font-medium transition-all ${
                    isActive
                      ? colorMap[info.color]
                      : isDarkMode
                        ? 'border-[#2a2a2a] text-gray-500 hover:text-gray-300 hover:border-gray-600'
                        : 'border-gray-200 text-gray-500 hover:text-gray-700 hover:border-gray-300'
                  }`}
                >
                  <Icon size={16} />
                  {info.label}
                </button>
              )
            })}
          </div>

          {/* Provider-specific fields */}
          <div className="space-y-3">
            {/* Base URL — shown for Ollama and OpenAI */}
            {selectedProviderInfo.fields.includes('baseUrl') && (
              <div>
                <label className={`text-xs font-medium ${muted} block mb-1.5`}>
                  <FiLink className="inline mr-1" size={12} />
                  {providerForm.provider === 'ollama' ? 'Ollama Server URL' : 'API Base URL'}
                  {providerForm.provider === 'openai' && (
                    <span className={`font-normal ml-1 ${muted}`}>(for vLLM/Azure/LiteLLM, change from default)</span>
                  )}
                </label>
                <input
                  type="text"
                  value={providerForm.baseUrl}
                  onChange={(e) => setProviderForm(f => ({ ...f, baseUrl: e.target.value }))}
                  placeholder={selectedProviderInfo.defaults.baseUrl}
                  className={inputCls}
                />
              </div>
            )}

            {/* API Key — shown for OpenAI and Anthropic */}
            {selectedProviderInfo.fields.includes('apiKey') && (
              <div>
                <label className={`text-xs font-medium ${muted} block mb-1.5`}>
                  <FiKey className="inline mr-1" size={12} />
                  API Key
                </label>
                <input
                  type="password"
                  value={providerForm.apiKey}
                  onChange={(e) => setProviderForm(f => ({ ...f, apiKey: e.target.value }))}
                  placeholder={providerForm.provider === 'openai' ? 'sk-...' : 'sk-ant-...'}
                  className={inputCls}
                />
              </div>
            )}

            {/* Model */}
            <div>
              <label className={`text-xs font-medium ${muted} block mb-1.5`}>
                Default Model
              </label>
              <input
                type="text"
                value={providerForm.model}
                onChange={(e) => setProviderForm(f => ({ ...f, model: e.target.value }))}
                placeholder={selectedProviderInfo.defaults.model}
                className={inputCls}
              />
            </div>

            {/* Test result */}
            {testResult && (
              <div className={`p-3 rounded-lg text-sm ${
                testResult.status === 'connected'
                  ? isDarkMode ? 'bg-emerald-500/5 border border-emerald-500/20 text-emerald-300' : 'bg-emerald-50 border border-emerald-200 text-emerald-700'
                  : isDarkMode ? 'bg-red-500/5 border border-red-500/20 text-red-300' : 'bg-red-50 border border-red-200 text-red-700'
              }`}>
                {testResult.status === 'connected' ? (
                  <span className="flex items-center gap-1.5"><FiCheck size={14} /> Connected — {testResult.model_count || 0} models available</span>
                ) : (
                  <span className="flex items-center gap-1.5"><FiAlertCircle size={14} /> {testResult.error || 'Connection failed'}</span>
                )}
              </div>
            )}

            {/* Action buttons */}
            <div className="flex gap-2 pt-1">
              <button
                onClick={() => {
                  setTestResult(null)
                  testMutation.mutate(providerForm)
                }}
                disabled={testMutation.isPending || (providerForm.provider !== 'ollama' && !providerForm.apiKey)}
                className={`flex items-center gap-1.5 px-4 py-2 text-sm font-medium rounded-lg transition-colors border ${
                  isDarkMode
                    ? 'border-[#2a2a2a] text-gray-300 hover:bg-[#1a1a1a] disabled:text-gray-600'
                    : 'border-gray-200 text-gray-700 hover:bg-gray-50 disabled:text-gray-400'
                } disabled:cursor-not-allowed`}
              >
                {testMutation.isPending ? <FiLoader className="animate-spin" size={14} /> : <FiPlay size={14} />}
                Test Connection
              </button>
              <button
                onClick={() => switchMutation.mutate(providerForm)}
                disabled={switchMutation.isPending || (providerForm.provider !== 'ollama' && !providerForm.apiKey)}
                className="flex items-center gap-1.5 px-4 py-2 bg-teal-500 hover:bg-teal-600 disabled:bg-gray-600 disabled:cursor-not-allowed text-white text-sm font-medium rounded-lg transition-colors"
              >
                {switchMutation.isPending ? <FiLoader className="animate-spin" size={14} /> : <FiGlobe size={14} />}
                Save & Connect
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* ── Available Models Card ── */}
      <div className={card}>
        <div className="p-5">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-3">
              <div className="p-2.5 bg-purple-500/10 rounded-lg">
                <FiBox className="text-purple-500" size={22} />
              </div>
              <div>
                <h3 className={`font-semibold ${heading}`}>Available Models</h3>
                <p className={`text-sm ${muted}`}>
                  {models.length} model{models.length !== 1 ? 's' : ''} on the connected provider
                </p>
              </div>
            </div>
            {isConnected && (
              <button
                onClick={() => refetchModels()}
                className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a] text-gray-500 hover:text-gray-300' : 'hover:bg-gray-100 text-gray-400 hover:text-gray-600'}`}
                title="Refresh models"
              >
                <FiRefreshCw size={16} />
              </button>
            )}
          </div>

          {modelsLoading ? (
            <div className="flex items-center justify-center py-8">
              <FiLoader className="animate-spin text-teal-500" size={24} />
            </div>
          ) : models.length === 0 ? (
            <div className={`text-center py-8 rounded-lg ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
              <FiCpu className={`mx-auto mb-2 ${muted}`} size={32} />
              <p className={`text-sm ${muted}`}>
                {isConnected ? 'No models found on the provider' : 'Connect to a provider to see available models'}
              </p>
            </div>
          ) : (
            <div className="space-y-2">
              {models.map((model) => (
                <div
                  key={model.name || model.model || model.id}
                  className={`flex items-center justify-between p-3 rounded-lg border ${
                    isDarkMode ? 'border-[#2a2a2a] bg-[#0a0a0a]' : 'border-gray-200 bg-gray-50'
                  }`}
                >
                  <div className="flex items-center gap-3">
                    <FiCpu className="text-teal-500 flex-shrink-0" size={18} />
                    <div>
                      <p className={`text-sm font-mono font-medium ${subheading}`}>
                        {model.name || model.model || model.id}
                      </p>
                      <div className={`flex items-center gap-3 text-xs ${muted} mt-0.5`}>
                        {model.size && (
                          <span className="flex items-center gap-1">
                            <FiHardDrive size={10} />
                            {formatBytes(model.size)}
                          </span>
                        )}
                        {model.details?.parameter_size && (
                          <span>{model.details.parameter_size}</span>
                        )}
                        {model.details?.quantization_level && (
                          <span className={`px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-100'}`}>
                            {model.details.quantization_level}
                          </span>
                        )}
                        {model.details?.family && (
                          <span>{model.details.family}</span>
                        )}
                      </div>
                    </div>
                  </div>
                  {(model.name || model.model) === (modelsData?.default_model || providerConfig?.default_model) && (
                    <span className="text-[10px] px-2 py-0.5 rounded-full bg-teal-500/10 text-teal-400 font-medium border border-teal-500/20">
                      Default
                    </span>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* ── Pull Model Card (Ollama provider only) ── */}
      {canPullModels && (
        <div className={card}>
          <div className="p-5">
            <div className="flex items-center gap-3 mb-4">
              <div className="p-2.5 bg-teal-500/10 rounded-lg">
                <FiDownload className="text-teal-500" size={22} />
              </div>
              <div>
                <h3 className={`font-semibold ${heading}`}>Pull Model</h3>
                <p className={`text-sm ${muted}`}>
                  Download a model from the Ollama registry to your Ollama instance
                </p>
              </div>
            </div>

            <form onSubmit={handlePullModel} className="flex gap-3">
              <input
                type="text"
                value={modelName}
                onChange={(e) => setModelName(e.target.value)}
                placeholder="e.g. qwen3:14b, llama3.3:70b, mistral-small"
                disabled={pullMutation.isPending}
                className={`flex-1 text-sm px-4 py-2.5 rounded-lg border outline-none transition-colors ${
                  isDarkMode
                    ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white placeholder-gray-600 focus:border-teal-500/50'
                    : 'bg-gray-50 border-gray-200 text-gray-900 placeholder-gray-400 focus:border-teal-500'
                } disabled:opacity-50`}
              />
              <button
                type="submit"
                disabled={!modelName.trim() || pullMutation.isPending}
                className="flex items-center gap-2 px-5 py-2.5 bg-teal-500 hover:bg-teal-600 disabled:bg-gray-600 disabled:cursor-not-allowed text-white text-sm font-medium rounded-lg transition-colors"
              >
                {pullMutation.isPending ? (
                  <>
                    <FiLoader className="animate-spin" size={16} />
                    Pulling...
                  </>
                ) : (
                  <>
                    <FiDownload size={16} />
                    Pull
                  </>
                )}
              </button>
            </form>

            {pullMutation.isPending && pullProgress && (
              <div className={`mt-3 p-3 rounded-lg ${isDarkMode ? 'bg-teal-500/5 border border-teal-500/20' : 'bg-teal-50 border border-teal-200'}`}>
                <div className="flex items-center gap-2">
                  <FiLoader className="animate-spin text-teal-500" size={14} />
                  <span className={`text-sm ${isDarkMode ? 'text-teal-300' : 'text-teal-700'}`}>{pullProgress}</span>
                </div>
                <p className={`text-xs mt-1 ${muted}`}>
                  This may take several minutes depending on model size and connection speed.
                </p>
              </div>
            )}

            {/* Recommended models */}
            <div className="mt-4">
              <p className={`text-xs font-medium mb-2 ${muted}`}>Recommended Models</p>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                {[
                  { name: 'qwen3:14b', desc: 'Strong tool-calling & reasoning', size: '~9.0GB' },
                  { name: 'qwen3:32b', desc: 'Best accuracy for complex analysis', size: '~20GB' },
                  { name: 'llama3.2-vision:latest', desc: 'Vision model — image analysis', size: '~7.9GB' },
                  { name: 'mistral-small', desc: 'Fast, efficient, good tool-calling', size: '~12GB' },
                  { name: 'llama3.3:70b', desc: 'Highest quality (needs 48GB+ RAM)', size: '~40GB' },
                  { name: 'qwen3:8b', desc: 'Lightweight, decent tool-calling', size: '~5.2GB' },
                ].map((m) => (
                  <button
                    key={m.name}
                    onClick={() => setModelName(m.name)}
                    disabled={pullMutation.isPending}
                    className={`text-left p-3 rounded-lg border text-xs transition-colors ${
                      isDarkMode
                        ? 'border-[#2a2a2a] hover:border-teal-500/30 bg-[#0a0a0a] hover:bg-teal-500/5'
                        : 'border-gray-200 hover:border-teal-300 bg-gray-50 hover:bg-teal-50'
                    } disabled:opacity-50 disabled:cursor-not-allowed`}
                  >
                    <p className={`font-mono font-medium mb-0.5 ${subheading}`}>{m.name}</p>
                    <p className={muted}>{m.desc}</p>
                    <p className={`mt-0.5 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>{m.size}</p>
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      </>)}

      {/* ── About Card ── */}
      <div className={card}>
        <div className="p-5">
          <div className="flex items-center gap-3 mb-3">
            <div className="p-2.5 bg-blue-500/10 rounded-lg">
              <FiZap className="text-blue-500" size={22} />
            </div>
            <div>
              <h3 className={`font-semibold ${heading}`}>About METIS AI</h3>
              <p className={`text-sm ${muted}`}>How the AI assistant works</p>
            </div>
          </div>
          <div className={`space-y-2 text-sm ${muted}`}>
            <p>
              METIS AI connects to an external LLM provider to deliver investigation assistance
              powered by a <strong className={subheading}>tool-calling agent</strong> architecture.
            </p>
            <p>
              When you ask the AI a question, it autonomously decides which METIS data sources
              to query — investigations, IPAM, detection rules, Elasticsearch logs, comments, timelines,
              and MITRE ATT&CK data — to build a grounded, evidence-based answer.
            </p>
            <div className="mt-3">
              <p className={`text-xs font-medium mb-2 ${subheading}`}>Supported Providers</p>
              <ul className={`list-disc ml-5 space-y-1 text-xs ${muted}`}>
                <li><strong className={subheading}>Ollama</strong> — Self-hosted open-source inference (recommended for air-gapped / on-premise deployments)</li>
                <li><strong className={subheading}>OpenAI / Compatible</strong> — GPT-4o, GPT-4o-mini, or any OpenAI-compatible API (vLLM, Azure, LiteLLM)</li>
                <li><strong className={subheading}>Anthropic</strong> — Claude Sonnet, Claude Opus, and other Claude models</li>
              </ul>
            </div>
            <div className="mt-3">
              <p className={`text-xs font-medium mb-2 ${subheading}`}>Capabilities</p>
              <ul className={`list-disc ml-5 space-y-1 text-xs ${muted}`}>
                <li>Multi-tool agent with up to 6 rounds of autonomous data gathering per request</li>
                <li>Vision model support for image/screenshot analysis (Ollama with vision model)</li>
                <li>Intelligence briefings, field drafting, and executive summaries</li>
                <li>Detection rule explain, generate, validate, and MITRE mapping</li>
                <li>Models with tool-calling support (qwen3, llama3.x, gpt-4o, claude) work best</li>
                <li>Provider configuration is persisted and restored across restarts</li>
              </ul>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
