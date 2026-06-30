import { useState, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiDatabase, FiCheck, FiX, FiRefreshCw, FiSave, FiTrash2, FiEye, FiEyeOff, FiAlertTriangle, FiZap, FiSettings } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import {
  getElasticsearchConfig,
  saveElasticsearchConfig,
  deleteElasticsearchConfig,
  testElasticsearchConnection,
} from '../../api/client'
import toast from 'react-hot-toast'
import { useConfirm } from '../../hooks/useConfirm'

const PRESET_MAPPINGS = {
  'security_onion': {
    label: 'Security Onion',
    mapping: {
      ip_fields: ['source.ip', 'destination.ip'],
      title_field: 'rule.name',
      description_field: 'message',
      timestamp_field: '@timestamp',
      severity_field: 'event.severity',
      mitre_field: 'threat.technique.id',
      cve_field: 'vulnerability.id',
      source_ip_field: 'source.ip',
      dest_ip_field: 'destination.ip',
    },
    index_pattern: 'so-*',
  },
  'elastic_siem': {
    label: 'Elastic SIEM (ECS)',
    mapping: {
      ip_fields: ['source.ip', 'destination.ip'],
      title_field: 'signal.rule.name',
      description_field: 'signal.rule.description',
      timestamp_field: '@timestamp',
      severity_field: 'signal.rule.severity',
      mitre_field: 'signal.rule.threat.technique.id',
      cve_field: 'vulnerability.id',
      source_ip_field: 'source.ip',
      dest_ip_field: 'destination.ip',
    },
    index_pattern: '.siem-signals-*',
  },
  'wazuh': {
    label: 'Wazuh',
    mapping: {
      ip_fields: ['data.srcip', 'data.dstip'],
      title_field: 'rule.description',
      description_field: 'full_log',
      timestamp_field: '@timestamp',
      severity_field: 'rule.level',
      mitre_field: 'rule.mitre.id',
      cve_field: 'data.vulnerability.cve',
      source_ip_field: 'data.srcip',
      dest_ip_field: 'data.dstip',
    },
    index_pattern: 'wazuh-alerts-*',
  },
  'custom': {
    label: 'Custom',
    mapping: null,
    index_pattern: '*',
  },
}

const DEFAULT_MAPPING = PRESET_MAPPINGS.security_onion.mapping

export default function ElasticsearchSettings() {
  const { isDarkMode } = useTheme()
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  // Form state
  const [form, setForm] = useState({
    display_name: 'Elasticsearch',
    url: '',
    index_pattern: '*',
    auth_type: 'none',
    username: '',
    password: '',
    api_key: '',
    verify_ssl: true,
    enabled: false,
    timeout_seconds: 5,
    max_results: 10,
    field_mapping: { ...DEFAULT_MAPPING },
  })
  const [selectedPreset, setSelectedPreset] = useState('security_onion')
  const [showPassword, setShowPassword] = useState(false)
  const [showApiKey, setShowApiKey] = useState(false)
  const [showMapping, setShowMapping] = useState(false)
  const [testResult, setTestResult] = useState(null)
  const [isTesting, setIsTesting] = useState(false)

  // Load existing config
  const { data, isLoading } = useQuery({
    queryKey: ['elasticsearch-config'],
    queryFn: getElasticsearchConfig,
  })

  useEffect(() => {
    if (data?.configured && data.config) {
      const cfg = data.config
      setForm(prev => ({
        ...prev,
        display_name: cfg.display_name || 'Elasticsearch',
        url: cfg.url || '',
        index_pattern: cfg.index_pattern || '*',
        auth_type: cfg.auth_type || 'none',
        username: cfg.username || '',
        password: '',
        api_key: '',
        verify_ssl: cfg.verify_ssl !== false,
        enabled: cfg.enabled || false,
        timeout_seconds: cfg.timeout_seconds || 5,
        max_results: cfg.max_results || 10,
        field_mapping: cfg.field_mapping || { ...DEFAULT_MAPPING },
      }))
      // Detect preset from mapping
      const detected = Object.entries(PRESET_MAPPINGS).find(([key, preset]) => {
        if (!preset.mapping) return false
        return JSON.stringify(preset.mapping) === JSON.stringify(cfg.field_mapping)
      })
      setSelectedPreset(detected ? detected[0] : 'custom')
    }
  }, [data])

  // Save mutation
  const saveMutation = useMutation({
    mutationFn: saveElasticsearchConfig,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['elasticsearch-config'] })
      toast.success('Elasticsearch configuration saved')
    },
    onError: (err) => {
      toast.error(err.response?.data?.detail || 'Failed to save configuration')
    },
  })

  // Delete mutation
  const deleteMutation = useMutation({
    mutationFn: deleteElasticsearchConfig,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['elasticsearch-config'] })
      setForm({
        display_name: 'Elasticsearch',
        url: '',
        index_pattern: '*',
        auth_type: 'none',
        username: '',
        password: '',
        api_key: '',
        verify_ssl: true,
        enabled: false,
        timeout_seconds: 5,
        max_results: 10,
        field_mapping: { ...DEFAULT_MAPPING },
      })
      setTestResult(null)
      toast.success('Elasticsearch configuration deleted')
    },
    onError: (err) => {
      toast.error(err.response?.data?.detail || 'Failed to delete configuration')
    },
  })

  const handlePresetChange = (presetKey) => {
    setSelectedPreset(presetKey)
    const preset = PRESET_MAPPINGS[presetKey]
    if (preset && preset.mapping) {
      setForm(prev => ({
        ...prev,
        field_mapping: { ...preset.mapping },
        index_pattern: preset.index_pattern || prev.index_pattern,
      }))
    }
  }

  const handleFieldMappingChange = (key, value) => {
    setForm(prev => ({
      ...prev,
      field_mapping: {
        ...prev.field_mapping,
        [key]: key === 'ip_fields'
          ? value.split(',').map(s => s.trim()).filter(Boolean)
          : value,
      },
    }))
    setSelectedPreset('custom')
  }

  const handleTest = async () => {
    if (!form.url) {
      toast.error('Enter an Elasticsearch URL first')
      return
    }
    setIsTesting(true)
    setTestResult(null)
    try {
      const result = await testElasticsearchConnection({
        url: form.url,
        auth_type: form.auth_type,
        username: form.username,
        password: form.password || undefined,
        api_key: form.api_key || undefined,
        verify_ssl: form.verify_ssl,
        timeout_seconds: form.timeout_seconds,
      })
      setTestResult(result)
      if (result.ok) {
        toast.success(`Connected to ${result.cluster_name} (v${result.version})`)
      } else {
        toast.error(`Connection failed: ${result.error}`)
      }
    } catch (err) {
      setTestResult({ ok: false, error: err.message || 'Connection test failed' })
      toast.error('Connection test failed')
    } finally {
      setIsTesting(false)
    }
  }

  const handleSave = () => {
    if (!form.url) {
      toast.error('Elasticsearch URL is required')
      return
    }
    saveMutation.mutate(form)
  }

  const handleDelete = async () => {
    if (await confirm({ title: 'Remove Configuration', message: 'Are you sure you want to remove the Elasticsearch configuration?', severity: 'warning', confirmLabel: 'Remove' })) {
      deleteMutation.mutate()
    }
  }

  const inputCls = `w-full px-3 py-2 rounded-lg border text-sm transition-colors ${
    isDarkMode
      ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white focus:border-teal-500'
      : 'bg-white border-gray-300 text-gray-900 focus:border-teal-500'
  } focus:outline-none focus:ring-1 focus:ring-teal-500/30`

  const labelCls = `block text-sm font-medium mb-1.5 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`

  if (isLoading) {
    return (
      <div className="flex items-center justify-center py-12">
        <FiRefreshCw className="animate-spin text-teal-500" size={24} />
        <span className={`ml-3 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Loading configuration...</span>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div className="flex items-center gap-3">
          <div className="p-2.5 bg-yellow-500/10 rounded-lg">
            <FiDatabase className="text-yellow-500" size={22} />
          </div>
          <div>
            <h2 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Elasticsearch Integration
            </h2>
            <p className={`text-sm mt-0.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
              Connect an external Elasticsearch instance to enrich investigation suggestions with alert data
            </p>
          </div>
        </div>
        {data?.configured && (
          <button
            onClick={handleDelete}
            className="flex items-center gap-1.5 px-3 py-1.5 text-sm text-red-400 hover:text-red-300 hover:bg-red-500/10 rounded-lg transition-colors"
          >
            <FiTrash2 size={14} />
            Remove
          </button>
        )}
      </div>

      {/* Enable toggle */}
      <div className={`p-4 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
        <label className="flex items-center justify-between cursor-pointer">
          <div>
            <span className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Enable Elasticsearch Suggestions
            </span>
            <p className={`text-sm mt-0.5 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
              When enabled, investigation form suggestions will include results from this Elasticsearch instance
            </p>
          </div>
          <div className={`relative w-11 h-6 rounded-full transition-colors ${form.enabled ? 'bg-teal-500' : isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-300'}`}>
            <input
              type="checkbox"
              className="sr-only"
              checked={form.enabled}
              onChange={e => setForm(prev => ({ ...prev, enabled: e.target.checked }))}
            />
            <div className={`absolute top-0.5 left-0.5 w-5 h-5 bg-white rounded-full shadow transition-transform ${form.enabled ? 'translate-x-5' : ''}`} />
          </div>
        </label>
      </div>

      {/* Connection Settings */}
      <div className={`p-5 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
        <h3 className={`text-sm font-semibold uppercase tracking-wider mb-4 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
          Connection
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className={labelCls}>Display Name</label>
            <input
              type="text"
              value={form.display_name}
              onChange={e => setForm(prev => ({ ...prev, display_name: e.target.value }))}
              className={inputCls}
              placeholder="e.g. Security Onion"
            />
          </div>
          <div>
            <label className={labelCls}>Elasticsearch URL *</label>
            <input
              type="text"
              value={form.url}
              onChange={e => setForm(prev => ({ ...prev, url: e.target.value }))}
              className={inputCls}
              placeholder="https://elasticsearch:9200"
            />
            {form.url && form.url.startsWith('http://') && (
              <p className="text-xs text-amber-400 mt-1">⚠ Using unencrypted HTTP. Consider HTTPS for production.</p>
            )}
          </div>
          <div>
            <label className={labelCls}>Index Pattern</label>
            <input
              type="text"
              value={form.index_pattern}
              onChange={e => setForm(prev => ({ ...prev, index_pattern: e.target.value }))}
              className={inputCls}
              placeholder="so-*, filebeat-*, logs-*"
            />
          </div>
          <div>
            <label className={labelCls}>Authentication</label>
            <select
              value={form.auth_type}
              onChange={e => setForm(prev => ({ ...prev, auth_type: e.target.value }))}
              className={inputCls}
            >
              <option value="none">None</option>
              <option value="basic">Basic (Username/Password)</option>
              <option value="api_key">API Key</option>
            </select>
          </div>

          {form.auth_type === 'basic' && (
            <>
              <div>
                <label className={labelCls}>Username</label>
                <input
                  type="text"
                  value={form.username}
                  onChange={e => setForm(prev => ({ ...prev, username: e.target.value }))}
                  className={inputCls}
                  placeholder="elastic"
                />
              </div>
              <div>
                <label className={labelCls}>Password</label>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={form.password}
                    onChange={e => setForm(prev => ({ ...prev, password: e.target.value }))}
                    className={inputCls}
                    placeholder={data?.config?.has_password ? '••••••••  (saved)' : 'Enter password'}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    className={`absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded ${isDarkMode ? 'text-gray-400 hover:text-gray-300' : 'text-gray-500 hover:text-gray-700'}`}
                  >
                    {showPassword ? <FiEyeOff size={14} /> : <FiEye size={14} />}
                  </button>
                </div>
              </div>
            </>
          )}

          {form.auth_type === 'api_key' && (
            <div className="md:col-span-2">
              <label className={labelCls}>API Key</label>
              <div className="relative">
                <input
                  type={showApiKey ? 'text' : 'password'}
                  value={form.api_key}
                  onChange={e => setForm(prev => ({ ...prev, api_key: e.target.value }))}
                  className={inputCls}
                  placeholder={data?.config?.has_api_key ? '••••••••  (saved)' : 'Enter API key'}
                />
                <button
                  type="button"
                  onClick={() => setShowApiKey(!showApiKey)}
                  className={`absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded ${isDarkMode ? 'text-gray-400 hover:text-gray-300' : 'text-gray-500 hover:text-gray-700'}`}
                >
                  {showApiKey ? <FiEyeOff size={14} /> : <FiEye size={14} />}
                </button>
              </div>
            </div>
          )}

          <div className="flex items-center gap-4">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={form.verify_ssl}
                onChange={e => setForm(prev => ({ ...prev, verify_ssl: e.target.checked }))}
                className="w-4 h-4 text-teal-500 rounded border-gray-300 focus:ring-teal-500"
              />
              <span className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Verify SSL</span>
            </label>
          </div>

          <div className="flex items-center gap-4">
            <div className="flex-1">
              <label className={labelCls}>Timeout (seconds)</label>
              <input
                type="number"
                min={1}
                max={30}
                value={form.timeout_seconds}
                onChange={e => setForm(prev => ({ ...prev, timeout_seconds: parseInt(e.target.value) || 5 }))}
                className={inputCls}
              />
            </div>
            <div className="flex-1">
              <label className={labelCls}>Max Results</label>
              <input
                type="number"
                min={1}
                max={50}
                value={form.max_results}
                onChange={e => setForm(prev => ({ ...prev, max_results: parseInt(e.target.value) || 10 }))}
                className={inputCls}
              />
            </div>
          </div>
        </div>

        {/* Test Connection Button */}
        <div className="mt-4 flex items-center gap-3">
          <button
            onClick={handleTest}
            disabled={isTesting || !form.url}
            className={`flex items-center gap-2 px-4 py-2 text-sm font-medium rounded-lg transition-colors ${
              isTesting || !form.url
                ? 'bg-gray-600 text-gray-400 cursor-not-allowed'
                : 'bg-blue-600 hover:bg-blue-500 text-white'
            }`}
          >
            {isTesting ? <FiRefreshCw className="animate-spin" size={14} /> : <FiZap size={14} />}
            {isTesting ? 'Testing...' : 'Test Connection'}
          </button>
          {testResult && (
            <div className={`flex items-center gap-2 text-sm ${testResult.ok ? 'text-green-400' : 'text-red-400'}`}>
              {testResult.ok ? <FiCheck size={16} /> : <FiX size={16} />}
              {testResult.ok
                ? `Connected — ${testResult.cluster_name} v${testResult.version}`
                : testResult.error}
            </div>
          )}
        </div>
      </div>

      {/* Field Mapping */}
      <div className={`p-5 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className={`text-sm font-semibold uppercase tracking-wider ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
              Field Mapping
            </h3>
            <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
              Maps Elasticsearch document fields to the contextual suggestions display
            </p>
          </div>
          <button
            onClick={() => setShowMapping(!showMapping)}
            className={`flex items-center gap-1.5 px-3 py-1.5 text-sm rounded-lg transition-colors ${
              isDarkMode ? 'text-gray-400 hover:text-gray-300 hover:bg-[#1a1a1a]' : 'text-gray-600 hover:text-gray-800 hover:bg-gray-100'
            }`}
          >
            <FiSettings size={14} />
            {showMapping ? 'Hide' : 'Configure'}
          </button>
        </div>

        {/* Preset selector */}
        <div className="flex gap-2 flex-wrap mb-4">
          {Object.entries(PRESET_MAPPINGS).map(([key, preset]) => (
            <button
              key={key}
              onClick={() => handlePresetChange(key)}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors ${
                selectedPreset === key
                  ? 'bg-teal-500 text-white'
                  : isDarkMode
                    ? 'bg-[#1a1a1a] text-gray-400 hover:text-gray-300 border border-[#2a2a2a]'
                    : 'bg-gray-100 text-gray-600 hover:text-gray-800 border border-gray-200'
              }`}
            >
              {preset.label}
            </button>
          ))}
        </div>

        {showMapping && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mt-3">
            {[
              { key: 'ip_fields', label: 'IP Fields (comma-sep)', isArray: true },
              { key: 'title_field', label: 'Title / Rule Name Field' },
              { key: 'description_field', label: 'Description / Message Field' },
              { key: 'timestamp_field', label: 'Timestamp Field' },
              { key: 'severity_field', label: 'Severity Field' },
              { key: 'mitre_field', label: 'MITRE Technique Field' },
              { key: 'cve_field', label: 'CVE Field' },
              { key: 'source_ip_field', label: 'Source IP Field' },
              { key: 'dest_ip_field', label: 'Destination IP Field' },
            ].map(({ key, label, isArray }) => (
              <div key={key}>
                <label className={`text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{label}</label>
                <input
                  type="text"
                  value={isArray ? (form.field_mapping[key] || []).join(', ') : (form.field_mapping[key] || '')}
                  onChange={e => handleFieldMappingChange(key, e.target.value)}
                  className={`mt-1 ${inputCls}`}
                  placeholder={key}
                />
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Info banner */}
      {!form.enabled && form.url && (
        <div className={`flex items-start gap-3 p-4 rounded-lg border ${isDarkMode ? 'bg-yellow-900/10 border-yellow-500/30' : 'bg-yellow-50 border-yellow-200'}`}>
          <FiAlertTriangle className="text-yellow-500 flex-shrink-0 mt-0.5" size={18} />
          <div>
            <p className={`text-sm font-medium ${isDarkMode ? 'text-yellow-300' : 'text-yellow-800'}`}>
              Integration is configured but disabled
            </p>
            <p className={`text-sm mt-0.5 ${isDarkMode ? 'text-yellow-400/70' : 'text-yellow-700'}`}>
              Toggle "Enable Elasticsearch Suggestions" above to start receiving results from this source in investigation forms.
            </p>
          </div>
        </div>
      )}

      {/* Save button */}
      <div className="flex items-center gap-3 pt-2">
        <button
          onClick={handleSave}
          disabled={saveMutation.isPending || !form.url}
          className={`flex items-center gap-2 px-5 py-2.5 text-sm font-semibold rounded-lg transition-colors ${
            saveMutation.isPending || !form.url
              ? 'bg-gray-600 text-gray-400 cursor-not-allowed'
              : 'bg-teal-600 hover:bg-teal-500 text-white'
          }`}
        >
          {saveMutation.isPending ? <FiRefreshCw className="animate-spin" size={14} /> : <FiSave size={14} />}
          {saveMutation.isPending ? 'Saving...' : 'Save Configuration'}
        </button>
      </div>
    </div>
  )
}
