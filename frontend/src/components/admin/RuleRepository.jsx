import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiGlobe, FiKey, FiCopy, FiTrash2, FiPlus, FiToggleLeft, FiToggleRight, FiShield, FiClock, FiActivity, FiAlertTriangle, FiCheck, FiEye, FiEyeOff, FiExternalLink, FiDownload, FiFilter, FiX } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import api from '../../api/client'
import toast from 'react-hot-toast'
import { format, formatDistanceToNow } from 'date-fns'

export default function RuleRepository() {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const [newKeyLabel, setNewKeyLabel] = useState('')
  const [showNewKey, setShowNewKey] = useState(null)
  const [showKeyModal, setShowKeyModal] = useState(false)
  const [deleteConfirm, setDeleteConfirm] = useState(null)
  const [logHours, setLogHours] = useState(24)

  // Queries
  const { data: config, isLoading: configLoading } = useQuery({
    queryKey: ['repo-config'],
    queryFn: async () => {
      const res = await api.get('/admin/repo/config')
      return res.data
    },
  })

  const { data: apiKeys = [], isLoading: keysLoading } = useQuery({
    queryKey: ['repo-api-keys'],
    queryFn: async () => {
      const res = await api.get('/admin/repo/api-keys')
      return res.data
    },
  })

  const { data: stats } = useQuery({
    queryKey: ['repo-stats', logHours],
    queryFn: async () => {
      const res = await api.get(`/admin/repo/stats?hours=${logHours}`)
      return res.data
    },
    refetchInterval: 30000,
  })

  const { data: accessLog = [] } = useQuery({
    queryKey: ['repo-access-log', logHours],
    queryFn: async () => {
      const res = await api.get(`/admin/repo/access-log?hours=${logHours}&limit=50`)
      return res.data
    },
    refetchInterval: 30000,
  })

  // Mutations
  const updateConfigMutation = useMutation({
    mutationFn: async (updates) => {
      const res = await api.put('/admin/repo/config', updates)
      return res.data
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['repo-config'] })
      toast.success('Repository configuration updated')
    },
    onError: (err) => {
      toast.error(err.response?.data?.detail || 'Failed to update config')
    },
  })

  const createKeyMutation = useMutation({
    mutationFn: async (label) => {
      const res = await api.post('/admin/repo/api-keys', { label })
      return res.data
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['repo-api-keys'] })
      setShowNewKey(data)
      setNewKeyLabel('')
      toast.success('API key created - copy it now, it won\'t be shown again!')
    },
    onError: (err) => {
      toast.error(err.response?.data?.detail || 'Failed to create API key')
    },
  })

  const deleteKeyMutation = useMutation({
    mutationFn: async (keyId) => {
      const res = await api.delete(`/admin/repo/api-keys/${keyId}`)
      return res.data
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['repo-api-keys'] })
      setDeleteConfirm(null)
      toast.success('API key revoked')
    },
    onError: (err) => {
      toast.error(err.response?.data?.detail || 'Failed to revoke API key')
    },
  })

  const copyToClipboard = (text, label = 'Copied') => {
    navigator.clipboard.writeText(text)
    toast.success(`${label} to clipboard`)
  }

  const toggleEnabled = () => {
    updateConfigMutation.mutate({ enabled: !config?.enabled })
  }

  const toggleFormat = (fmt) => {
    const formats = { ...(config?.formats || {}) }
    formats[fmt] = !formats[fmt]
    updateConfigMutation.mutate({ formats })
  }

  const updateAuthMode = (mode) => {
    updateConfigMutation.mutate({ auth_mode: mode })
  }

  const updateFilters = (updates) => {
    const filters = { ...(config?.filters || {}), ...updates }
    updateConfigMutation.mutate({ filters })
  }

  const handleCreateKey = () => {
    if (!newKeyLabel.trim()) {
      toast.error('Please enter a label for the API key')
      return
    }
    createKeyMutation.mutate(newKeyLabel.trim())
  }

  // Derive base URLs — HTTPS (default) and HTTP (for external rule consumers)
  const httpsBaseUrl = typeof window !== 'undefined' ? `${window.location.origin}/repo` : '/repo'
  const httpBaseUrl = typeof window !== 'undefined'
    ? (() => {
        const port = window.location.port
        // Map known HTTPS→HTTP port pairs, otherwise fall back to port 80
        const httpPort = port === '3000' ? '3080' : (port || '80')
        return `http://${window.location.hostname}${httpPort === '80' ? '' : ':' + httpPort}/repo`
      })()
    : '/repo'

  const formatInfo = {
    suricata: { label: 'Suricata', ext: '.rules', path: '/suricata/all.rules', desc: 'IDS/IPS rules for Suricata/Snort', color: 'red' },
    elastic: { label: 'Elastic', ext: '.ndjson', path: '/elastic/rules.ndjson', desc: 'Detection rules for Elastic Security', color: 'blue' },
    sigma: { label: 'Sigma', ext: '.zip', path: '/sigma/rules.zip', desc: 'Generic detection rules (YAML)', color: 'purple' },
    yara: { label: 'YARA', ext: '.yar', path: '/yara/all.yar', desc: 'Pattern matching rules', color: 'green' },
    splunk: { label: 'Splunk', ext: '.conf', path: '/splunk/savedsearches.conf', desc: 'Saved searches for Splunk', color: 'teal' },
  }

  const severities = ['low', 'medium', 'high', 'critical']
  const statuses = ['active', 'testing', 'deprecated', 'disabled']

  if (configLoading) {
    return (
      <div className="text-center py-12">
        <div className="spinner mx-auto mb-4"></div>
        <p className={isDarkMode ? 'text-gray-300' : 'text-gray-600'}>Loading repository settings...</p>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      {/* Repository Status */}
      <div className={`rounded-lg border p-6 ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-teal-500/10 rounded-lg">
              <FiGlobe className="text-teal-500" size={24} />
            </div>
            <div>
              <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Rule Repository
              </h3>
              <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                Serve detection rules to Security Onion, Elastic, and other tools via HTTP
              </p>
            </div>
          </div>
          <button
            onClick={toggleEnabled}
            disabled={updateConfigMutation.isPending}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg font-medium text-sm transition-all ${
              config?.enabled
                ? 'bg-green-500/10 text-green-500 hover:bg-green-500/20 border border-green-500/30'
                : isDarkMode
                  ? 'bg-[#1a1a1a] text-gray-400 hover:text-gray-300 border border-[#2a2a2a]'
                  : 'bg-gray-100 text-gray-500 hover:text-gray-700 border border-gray-200'
            }`}
          >
            {config?.enabled ? <FiToggleRight size={20} /> : <FiToggleLeft size={20} />}
            {config?.enabled ? 'Enabled' : 'Disabled'}
          </button>
        </div>

        {config?.enabled && (
          <div className={`mt-4 space-y-2`}>
            <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
              <div className="flex items-center justify-between">
                <div>
                  <p className={`text-xs font-medium uppercase ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>HTTPS URL</p>
                  <code className={`text-sm font-mono ${isDarkMode ? 'text-amber-400' : 'text-amber-600'}`}>{httpsBaseUrl}</code>
                </div>
                <button
                  onClick={() => copyToClipboard(httpsBaseUrl, 'HTTPS URL copied')}
                  className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-200 text-gray-500'}`}
                >
                  <FiCopy size={16} />
                </button>
              </div>
            </div>
            <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
              <div className="flex items-center justify-between">
                <div>
                  <p className={`text-xs font-medium uppercase ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>HTTP URL <span className={`normal-case font-normal ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>(external consumers)</span></p>
                  <code className={`text-sm font-mono ${isDarkMode ? 'text-green-400' : 'text-green-600'}`}>{httpBaseUrl}</code>
                </div>
                <button
                  onClick={() => copyToClipboard(httpBaseUrl, 'HTTP URL copied')}
                  className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-200 text-gray-500'}`}
                >
                  <FiCopy size={16} />
                </button>
              </div>
            </div>
          </div>
        )}
      </div>

      {config?.enabled && (
        <>
          {/* Authentication */}
          <div className={`rounded-lg border p-6 ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
            <div className="flex items-center gap-3 mb-4">
              <FiShield className={`${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`} size={20} />
              <h3 className={`text-base font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Authentication
              </h3>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mb-6">
              <button
                onClick={() => updateAuthMode('open')}
                className={`p-4 rounded-lg border-2 text-left transition-all ${
                  config?.auth_mode === 'open'
                    ? 'border-teal-500 bg-teal-500/5'
                    : isDarkMode
                      ? 'border-[#2a2a2a] hover:border-[#3a3a3a] bg-[#1a1a1a]'
                      : 'border-gray-200 hover:border-gray-300 bg-gray-50'
                }`}
              >
                <div className="flex items-center gap-2 mb-1">
                  <FiGlobe size={16} className={config?.auth_mode === 'open' ? 'text-teal-500' : isDarkMode ? 'text-gray-400' : 'text-gray-500'} />
                  <span className={`font-medium text-sm ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Open Access</span>
                </div>
                <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                  No authentication required. Ideal for internal networks.
                </p>
              </button>
              <button
                onClick={() => updateAuthMode('api_key')}
                className={`p-4 rounded-lg border-2 text-left transition-all ${
                  config?.auth_mode === 'api_key'
                    ? 'border-teal-500 bg-teal-500/5'
                    : isDarkMode
                      ? 'border-[#2a2a2a] hover:border-[#3a3a3a] bg-[#1a1a1a]'
                      : 'border-gray-200 hover:border-gray-300 bg-gray-50'
                }`}
              >
                <div className="flex items-center gap-2 mb-1">
                  <FiKey size={16} className={config?.auth_mode === 'api_key' ? 'text-teal-500' : isDarkMode ? 'text-gray-400' : 'text-gray-500'} />
                  <span className={`font-medium text-sm ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>API Key</span>
                </div>
                <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                  Require X-API-Key header or ?api_key= parameter.
                </p>
              </button>
            </div>

            {/* API Key Management */}
            {config?.auth_mode === 'api_key' && (
              <div className={`mt-4 pt-4 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                <div className="flex items-center justify-between mb-3">
                  <h4 className={`text-sm font-semibold ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>API Keys</h4>
                  <button
                    onClick={() => setShowKeyModal(true)}
                    className="flex items-center gap-1.5 px-3 py-1.5 bg-teal-500 hover:bg-teal-600 text-white rounded-lg text-xs font-medium transition-colors"
                  >
                    <FiPlus size={14} />
                    Generate Key
                  </button>
                </div>

                {/* New Key Display */}
                {showNewKey && (
                  <div className="mb-4 p-4 rounded-lg border-2 border-amber-500/50 bg-amber-500/5">
                    <div className="flex items-start gap-2 mb-2">
                      <FiAlertTriangle className="text-amber-500 flex-shrink-0 mt-0.5" size={16} />
                      <div className="flex-1">
                        <p className={`text-sm font-medium ${isDarkMode ? 'text-amber-400' : 'text-amber-600'}`}>
                          New API Key Created - Copy Now!
                        </p>
                        <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                          This key will only be shown once. Store it securely.
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2 mt-3">
                      <code className={`flex-1 p-2 rounded text-xs font-mono break-all ${isDarkMode ? 'bg-[#1a1a1a] text-green-400' : 'bg-white text-green-700 border border-gray-200'}`}>
                        {showNewKey.key}
                      </code>
                      <button
                        onClick={() => copyToClipboard(showNewKey.key, 'API key copied')}
                        className="flex-shrink-0 p-2 bg-teal-500 hover:bg-teal-600 text-white rounded-lg transition-colors"
                      >
                        <FiCopy size={14} />
                      </button>
                    </div>
                    <button
                      onClick={() => setShowNewKey(null)}
                      className={`mt-2 text-xs ${isDarkMode ? 'text-gray-500 hover:text-gray-400' : 'text-gray-400 hover:text-gray-500'}`}
                    >
                      Dismiss
                    </button>
                  </div>
                )}

                {/* Key Modal */}
                {showKeyModal && (
                  <div className={`mb-4 p-4 rounded-lg border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                    <div className="flex items-center gap-2 mb-3">
                      <FiKey className={isDarkMode ? 'text-gray-400' : 'text-gray-500'} size={16} />
                      <span className={`text-sm font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>New API Key</span>
                    </div>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={newKeyLabel}
                        onChange={(e) => setNewKeyLabel(e.target.value)}
                        placeholder="Consumer label (e.g., Security Onion, Elastic)"
                        className={`flex-1 px-3 py-2 rounded-lg border text-sm ${
                          isDarkMode
                            ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white placeholder-gray-600'
                            : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                        }`}
                        onKeyDown={(e) => e.key === 'Enter' && handleCreateKey()}
                        autoFocus
                      />
                      <button
                        onClick={handleCreateKey}
                        disabled={createKeyMutation.isPending || !newKeyLabel.trim()}
                        className="px-4 py-2 bg-teal-500 hover:bg-teal-600 disabled:opacity-50 text-white rounded-lg text-sm font-medium transition-colors"
                      >
                        {createKeyMutation.isPending ? 'Creating...' : 'Create'}
                      </button>
                      <button
                        onClick={() => { setShowKeyModal(false); setNewKeyLabel('') }}
                        className={`px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-200 text-gray-500'}`}
                      >
                        <FiX size={16} />
                      </button>
                    </div>
                  </div>
                )}

                {/* Keys Table */}
                {keysLoading ? (
                  <div className="text-center py-4">
                    <div className="spinner mx-auto mb-2"></div>
                  </div>
                ) : apiKeys.length === 0 ? (
                  <div className={`text-center py-6 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                    <FiKey className={`mx-auto mb-2 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`} size={24} />
                    <p className={`text-sm ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No API keys created yet</p>
                  </div>
                ) : (
                  <div className="space-y-2">
                    {apiKeys.map((key) => (
                      <div
                        key={key.id}
                        className={`flex items-center justify-between p-3 rounded-lg ${
                          isDarkMode ? 'bg-[#1a1a1a] hover:bg-[#1e1e1e]' : 'bg-gray-50 hover:bg-gray-100'
                        } transition-colors`}
                      >
                        <div className="flex items-center gap-3">
                          <div className={`w-2 h-2 rounded-full ${key.is_active ? 'bg-green-500' : 'bg-red-500'}`} />
                          <div>
                            <p className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{key.label}</p>
                            <div className="flex items-center gap-3 mt-0.5">
                              <span className={`text-xs font-mono ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{key.key_prefix}...</span>
                              {key.last_used_at ? (
                                <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                                  Last used {formatDistanceToNow(new Date(key.last_used_at), { addSuffix: true })}
                                </span>
                              ) : (
                                <span className={`text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-300'}`}>Never used</span>
                              )}
                            </div>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          {deleteConfirm === key.id ? (
                            <div className="flex items-center gap-1">
                              <button
                                onClick={() => deleteKeyMutation.mutate(key.id)}
                                className="px-2 py-1 bg-red-500 hover:bg-red-600 text-white rounded text-xs font-medium"
                              >
                                Confirm
                              </button>
                              <button
                                onClick={() => setDeleteConfirm(null)}
                                className={`px-2 py-1 rounded text-xs ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-200 text-gray-500'}`}
                              >
                                Cancel
                              </button>
                            </div>
                          ) : (
                            <button
                              onClick={() => setDeleteConfirm(key.id)}
                              className={`p-1.5 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-red-500/10 text-gray-500 hover:text-red-400' : 'hover:bg-red-50 text-gray-400 hover:text-red-500'}`}
                              title="Revoke key"
                            >
                              <FiTrash2 size={14} />
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Published Formats */}
          <div className={`rounded-lg border p-6 ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
            <div className="flex items-center gap-3 mb-4">
              <FiDownload className={`${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`} size={20} />
              <h3 className={`text-base font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Published Formats
              </h3>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {Object.entries(formatInfo).map(([key, info]) => {
                const enabled = config?.formats?.[key] ?? false
                const ruleCount = stats?.rule_counts?.[key] ?? 0
                const formatStats = stats?.by_format?.[key]
                const colorMap = {
                  red: 'border-red-500/30 bg-red-500/5',
                  blue: 'border-blue-500/30 bg-blue-500/5',
                  purple: 'border-purple-500/30 bg-purple-500/5',
                  green: 'border-green-500/30 bg-green-500/5',
                  teal: 'border-teal-500/30 bg-teal-500/5',
                }
                const colorTextMap = {
                  red: 'text-red-500',
                  blue: 'text-blue-500',
                  purple: 'text-purple-500',
                  green: 'text-green-500',
                  teal: 'text-teal-500',
                }

                return (
                  <div
                    key={key}
                    className={`relative p-4 rounded-lg border transition-all ${
                      enabled
                        ? colorMap[info.color]
                        : isDarkMode
                          ? 'border-[#2a2a2a] bg-[#1a1a1a] opacity-60'
                          : 'border-gray-200 bg-gray-50 opacity-60'
                    }`}
                  >
                    <div className="flex items-start justify-between mb-2">
                      <div>
                        <h4 className={`text-sm font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{info.label}</h4>
                        <p className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{info.desc}</p>
                      </div>
                      <button
                        onClick={() => toggleFormat(key)}
                        className={`flex-shrink-0 ${enabled ? colorTextMap[info.color] : isDarkMode ? 'text-gray-600' : 'text-gray-300'}`}
                      >
                        {enabled ? <FiToggleRight size={22} /> : <FiToggleLeft size={22} />}
                      </button>
                    </div>

                    {enabled && (
                      <div className="mt-3 space-y-2">
                        <div className="flex items-center justify-between">
                          <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{ruleCount} rules</span>
                          {formatStats && (
                            <span className={`text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-300'}`}>
                              {formatStats.total_requests || 0} requests
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-1">
                          <code className={`flex-1 text-xs font-mono truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                            {info.path}
                          </code>
                          <button
                            onClick={() => copyToClipboard(`${httpBaseUrl}${info.path}`, 'URL copied')}
                            className={`p-1 rounded transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-500' : 'hover:bg-gray-200 text-gray-400'}`}
                            title="Copy HTTP URL"
                          >
                            <FiCopy size={12} />
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          </div>

          {/* Publish Filters */}
          <div className={`rounded-lg border p-6 ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
            <div className="flex items-center gap-3 mb-4">
              <FiFilter className={`${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`} size={20} />
              <div>
                <h3 className={`text-base font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  Publish Filters
                </h3>
                <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                  Control which rules are included in repository output
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              {/* Status Filter */}
              <div>
                <label className={`block text-xs font-semibold uppercase mb-2 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                  Include Statuses
                </label>
                <div className="flex flex-wrap gap-2">
                  {statuses.map((status) => {
                    const active = (config?.filters?.statuses || ['active']).includes(status)
                    return (
                      <button
                        key={status}
                        onClick={() => {
                          const current = config?.filters?.statuses || ['active']
                          const next = active
                            ? current.filter(s => s !== status)
                            : [...current, status]
                          if (next.length > 0) updateFilters({ statuses: next })
                        }}
                        className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all ${
                          active
                            ? 'bg-teal-500/10 text-teal-500 border border-teal-500/30'
                            : isDarkMode
                              ? 'bg-[#1a1a1a] text-gray-500 border border-[#2a2a2a] hover:border-[#3a3a3a]'
                              : 'bg-gray-100 text-gray-400 border border-gray-200 hover:border-gray-300'
                        }`}
                      >
                        {status}
                      </button>
                    )
                  })}
                </div>
              </div>

              {/* Minimum Severity */}
              <div>
                <label className={`block text-xs font-semibold uppercase mb-2 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                  Minimum Severity
                </label>
                <div className="flex flex-wrap gap-2">
                  <button
                    onClick={() => updateFilters({ min_severity: null })}
                    className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all ${
                      !config?.filters?.min_severity
                        ? 'bg-teal-500/10 text-teal-500 border border-teal-500/30'
                        : isDarkMode
                          ? 'bg-[#1a1a1a] text-gray-500 border border-[#2a2a2a] hover:border-[#3a3a3a]'
                          : 'bg-gray-100 text-gray-400 border border-gray-200 hover:border-gray-300'
                    }`}
                  >
                    Any
                  </button>
                  {severities.map((sev) => {
                    const active = config?.filters?.min_severity === sev
                    const sevColorMap = {
                      low: 'bg-blue-500/10 text-blue-500 border-blue-500/30',
                      medium: 'bg-yellow-500/10 text-yellow-500 border-yellow-500/30',
                      high: 'bg-teal-500/10 text-teal-500 border-teal-500/30',
                      critical: 'bg-red-500/10 text-red-500 border-red-500/30',
                    }
                    return (
                      <button
                        key={sev}
                        onClick={() => updateFilters({ min_severity: sev })}
                        className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all border ${
                          active
                            ? sevColorMap[sev]
                            : isDarkMode
                              ? 'bg-[#1a1a1a] text-gray-500 border-[#2a2a2a] hover:border-[#3a3a3a]'
                              : 'bg-gray-100 text-gray-400 border-gray-200 hover:border-gray-300'
                        }`}
                      >
                        {sev}
                      </button>
                    )
                  })}
                </div>
              </div>
            </div>
          </div>

          {/* Access Statistics */}
          {stats && (
            <div className={`rounded-lg border p-6 ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-3">
                  <FiActivity className={`${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`} size={20} />
                  <h3 className={`text-base font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    Access Statistics
                  </h3>
                </div>
                <select
                  value={logHours}
                  onChange={(e) => setLogHours(Number(e.target.value))}
                  className={`px-3 py-1.5 rounded-lg text-xs border ${
                    isDarkMode
                      ? 'bg-[#1a1a1a] border-[#2a2a2a] text-gray-300'
                      : 'bg-white border-gray-200 text-gray-700'
                  }`}
                >
                  <option value={1}>Last Hour</option>
                  <option value={6}>Last 6 Hours</option>
                  <option value={24}>Last 24 Hours</option>
                  <option value={72}>Last 3 Days</option>
                  <option value={168}>Last 7 Days</option>
                </select>
              </div>

              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                <StatCard isDarkMode={isDarkMode} label="Total Requests" value={stats.total_requests || 0} color="blue" />
                <StatCard isDarkMode={isDarkMode} label="Unique Consumers" value={stats.unique_consumers || 0} color="green" />
                <StatCard isDarkMode={isDarkMode} label="Errors" value={stats.errors || 0} color={stats.errors > 0 ? 'red' : 'gray'} />
                <StatCard isDarkMode={isDarkMode} label="Published Rules" value={Object.values(stats.rule_counts || {}).reduce((a, b) => a + b, 0)} color="teal" />
              </div>

              {/* Access Log */}
              {accessLog.length > 0 && (
                <div>
                  <h4 className={`text-sm font-semibold mb-3 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Recent Access</h4>
                  <div className={`rounded-lg border overflow-hidden ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                    <div className="overflow-x-auto max-h-64 overflow-y-auto">
                      <table className="w-full text-xs">
                        <thead className={`sticky top-0 ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
                          <tr>
                            <th className={`px-3 py-2 text-left font-semibold ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Time</th>
                            <th className={`px-3 py-2 text-left font-semibold ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Consumer</th>
                            <th className={`px-3 py-2 text-left font-semibold ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Format</th>
                            <th className={`px-3 py-2 text-left font-semibold ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>IP</th>
                            <th className={`px-3 py-2 text-left font-semibold ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Status</th>
                            <th className={`px-3 py-2 text-left font-semibold ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Rules</th>
                          </tr>
                        </thead>
                        <tbody className={`divide-y ${isDarkMode ? 'divide-[#1e1e1e]' : 'divide-gray-100'}`}>
                          {accessLog.map((entry, idx) => (
                            <tr key={idx} className={isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'}>
                              <td className={`px-3 py-2 whitespace-nowrap ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                                {entry.timestamp ? formatDistanceToNow(new Date(entry.timestamp), { addSuffix: true }) : '-'}
                              </td>
                              <td className={`px-3 py-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                                {entry.consumer_label || 'Anonymous'}
                              </td>
                              <td className="px-3 py-2">
                                <span className={`px-1.5 py-0.5 rounded text-xs font-medium ${
                                  isDarkMode ? 'bg-blue-500/10 text-blue-400' : 'bg-blue-50 text-blue-600'
                                }`}>
                                  {entry.format || '-'}
                                </span>
                              </td>
                              <td className={`px-3 py-2 font-mono ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                                {entry.ip_address || '-'}
                              </td>
                              <td className="px-3 py-2">
                                <span className={`${entry.status_code === 200 ? 'text-green-500' : 'text-red-500'}`}>
                                  {entry.status_code || '-'}
                                </span>
                              </td>
                              <td className={`px-3 py-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                                {entry.rule_count ?? '-'}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Integration Guide */}
          <div className={`rounded-lg border p-6 ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
            <div className="flex items-center gap-3 mb-4">
              <FiExternalLink className={`${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`} size={20} />
              <h3 className={`text-base font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Integration Guide
              </h3>
            </div>

            <div className="space-y-4">
              <IntegrationExample
                isDarkMode={isDarkMode}
                title="Security Onion / suricata-update"
                code={`# Add to /etc/suricata-update/update.yaml sources:\n#   metis:\n#     url: ${httpBaseUrl}/suricata/all.rules${config?.auth_mode === 'api_key' ? '?api_key=YOUR_KEY' : ''}`}
                onCopy={copyToClipboard}
              />
              <IntegrationExample
                isDarkMode={isDarkMode}
                title="Elastic Security"
                code={`# Import detection rules:\ncurl ${config?.auth_mode === 'api_key' ? '-H "X-API-Key: YOUR_KEY" ' : ''}${httpBaseUrl}/elastic/rules.ndjson | \\\n  curl -X POST "https://elastic:9200/_security/detection_engine/rules/_import" \\\n    -H "Content-Type: application/x-ndjson" --data-binary @-`}
                onCopy={copyToClipboard}
              />
              <IntegrationExample
                isDarkMode={isDarkMode}
                title="Sigma CLI"
                code={`# Download all Sigma rules:\ncurl ${config?.auth_mode === 'api_key' ? '-H "X-API-Key: YOUR_KEY" ' : ''}-o sigma-rules.zip ${httpBaseUrl}/sigma/rules.zip\nunzip sigma-rules.zip -d ./sigma-rules/`}
                onCopy={copyToClipboard}
              />
              <IntegrationExample
                isDarkMode={isDarkMode}
                title="YARA Scanner"
                code={`# Use rules directly with YARA:\nyara <(curl -s ${config?.auth_mode === 'api_key' ? '-H "X-API-Key: YOUR_KEY" ' : ''}${httpBaseUrl}/yara/all.yar) /path/to/scan`}
                onCopy={copyToClipboard}
              />
            </div>
          </div>
        </>
      )}
    </div>
  )
}

function StatCard({ isDarkMode, label, value, color }) {
  const colorMap = {
    blue: 'text-blue-500',
    green: 'text-green-500',
    red: 'text-red-500',
    teal: 'text-teal-500',
    gray: isDarkMode ? 'text-gray-500' : 'text-gray-400',
  }

  return (
    <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`}>
      <p className={`text-xs font-medium uppercase ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{label}</p>
      <p className={`text-2xl font-bold mt-1 ${colorMap[color]}`}>{value}</p>
    </div>
  )
}

function IntegrationExample({ isDarkMode, title, code, onCopy }) {
  return (
    <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
      <div className="flex items-center justify-between mb-2">
        <h4 className={`text-sm font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{title}</h4>
        <button
          onClick={() => onCopy(code, 'Example copied')}
          className={`p-1.5 rounded transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a] text-gray-500' : 'hover:bg-gray-200 text-gray-400'}`}
          title="Copy"
        >
          <FiCopy size={14} />
        </button>
      </div>
      <pre className={`text-xs font-mono whitespace-pre-wrap break-all ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
        {code}
      </pre>
    </div>
  )
}
