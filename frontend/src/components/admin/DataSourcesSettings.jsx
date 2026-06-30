import { useState, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  FiDatabase, FiPlus, FiEdit2, FiTrash2, FiCheck, FiX, FiRefreshCw,
  FiZap, FiServer, FiEye, FiEyeOff, FiAlertTriangle, FiSave, FiChevronDown,
  FiChevronUp, FiLayers, FiActivity, FiSearch, FiInfo,
} from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import {
  listDataSources,
  createDataSource,
  updateDataSource,
  deleteDataSource,
  testDataSourceAdhoc,
  testDataSource,
  discoverDataSourceSchema,
  testAllDataSources,
} from '../../api/client'
import toast from 'react-hot-toast'
import { useConfirm } from '../../hooks/useConfirm'

// ---------- Preset configs for quick setup ----------

const ES_PRESETS = {
  security_onion: {
    label: 'Security Onion',
    query_config: {
      index_pattern: 'so-*',
      field_mapping: {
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
    },
  },
  elastic_siem: {
    label: 'Elastic SIEM (ECS)',
    query_config: {
      index_pattern: '.siem-signals-*',
      field_mapping: {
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
    },
  },
  wazuh: {
    label: 'Wazuh',
    query_config: {
      index_pattern: 'wazuh-alerts-*',
      field_mapping: {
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
    },
  },
  custom: {
    label: 'Custom',
    query_config: {
      index_pattern: '*',
      field_mapping: {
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
    },
  },
}

const DEFAULT_ES_FORM = {
  name: '',
  source_type: 'elasticsearch',
  enabled: false,
  priority: 100,
  connection_config: {
    url: '',
    auth_type: 'none',
    username: '',
    password: '',
    api_key: '',
    verify_ssl: true,
    timeout_seconds: 5,
  },
  query_config: { ...ES_PRESETS.security_onion.query_config },
  capabilities: ['search', 'contextual_suggestions', 'ai_tools'],
}

const DEFAULT_PG_FORM = {
  name: '',
  source_type: 'postgresql',
  enabled: false,
  priority: 100,
  connection_config: {
    host: '',
    port: 5432,
    database: 'postgres',
    username: 'postgres',
    password: '',
    ssl_mode: 'prefer',
    timeout_seconds: 5,
  },
  query_config: {
    schemas: ['public'],
    search_tables: [],
  },
  capabilities: ['search', 'contextual_suggestions', 'ai_tools'],
}


// ---------- Main component ----------

export default function DataSourcesSettings() {
  const { isDarkMode } = useTheme()
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  const [editingId, setEditingId] = useState(null)
  const [form, setForm] = useState(null)
  const [showPassword, setShowPassword] = useState(false)
  const [testResult, setTestResult] = useState(null)
  const [testLoading, setTestLoading] = useState(false)
  const [schemaData, setSchemaData] = useState(null)
  const [expandedSource, setExpandedSource] = useState(null)
  const [discoverLoading, setDiscoverLoading] = useState(null)
  const [testAllLoading, setTestAllLoading] = useState(false)
  const [presetKey, setPresetKey] = useState('')

  // ---------- Queries ----------

  const { data: sourcesData, isLoading } = useQuery({
    queryKey: ['data-sources'],
    queryFn: () => listDataSources(),
  })

  const sources = sourcesData?.sources || []

  // ---------- Mutations ----------

  const createMut = useMutation({
    mutationFn: (data) => createDataSource(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['data-sources'] })
      toast.success('Data source created')
      resetForm()
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to create data source'),
  })

  const updateMut = useMutation({
    mutationFn: ({ id, data }) => updateDataSource(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['data-sources'] })
      toast.success('Data source updated')
      resetForm()
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to update data source'),
  })

  const deleteMut = useMutation({
    mutationFn: (id) => deleteDataSource(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['data-sources'] })
      toast.success('Data source deleted')
    },
    onError: (err) => toast.error(err?.response?.data?.detail || 'Failed to delete'),
  })

  // ---------- Helpers ----------

  const resetForm = () => {
    setEditingId(null)
    setForm(null)
    setTestResult(null)
    setSchemaData(null)
    setShowPassword(false)
  }

  const startAdd = (type) => {
    const base = type === 'postgresql' ? { ...DEFAULT_PG_FORM } : { ...DEFAULT_ES_FORM }
    base.connection_config = { ...base.connection_config }
    base.query_config = JSON.parse(JSON.stringify(base.query_config))
    base.capabilities = [...base.capabilities]
    setForm(base)
    setEditingId('new')
    setTestResult(null)
    setSchemaData(null)
  }

  const startEdit = (source) => {
    const cc = { ...(source.connection_config || {}) }
    const qc = JSON.parse(JSON.stringify(source.query_config || {}))
    setForm({
      name: source.name,
      source_type: source.source_type,
      enabled: source.enabled,
      priority: source.priority,
      connection_config: cc,
      query_config: qc,
      capabilities: [...(source.capabilities || ['search', 'contextual_suggestions', 'ai_tools'])],
    })
    setEditingId(source.id)
    setTestResult(null)
    setSchemaData(null)
  }

  const handleSave = () => {
    if (!form.name.trim()) {
      toast.error('Name is required')
      return
    }
    if (form.source_type === 'elasticsearch' && !form.connection_config?.url?.trim()) {
      toast.error('URL is required for Elasticsearch sources')
      return
    }
    if (form.source_type === 'postgresql' && !form.connection_config?.host?.trim()) {
      toast.error('Host is required for PostgreSQL sources')
      return
    }
    if (editingId === 'new') {
      createMut.mutate(form)
    } else {
      updateMut.mutate({ id: editingId, data: form })
    }
  }

  const handleDelete = async (id) => {
    if (await confirm({ title: 'Delete Data Source', message: 'Delete this data source? This cannot be undone.', severity: 'danger', confirmLabel: 'Delete' })) {
      deleteMut.mutate(id)
    }
  }

  const handleTest = async () => {
    setTestLoading(true)
    setTestResult(null)
    try {
      let result
      if (editingId === 'new') {
        result = await testDataSourceAdhoc({
          connection_config: form.connection_config,
          source_type: form.source_type,
          query_config: form.query_config,
        })
      } else {
        result = await testDataSource(editingId, {
          connection_config: form.connection_config,
          source_type: form.source_type,
          query_config: form.query_config,
        })
      }
      setTestResult(result)
      if (result.ok) {
        toast.success('Connection successful!')
      } else {
        toast.error(result.error || 'Connection failed')
      }
    } catch (err) {
      setTestResult({ ok: false, error: err?.response?.data?.detail || err.message })
      toast.error('Connection test failed')
    } finally {
      setTestLoading(false)
    }
  }

  const handleDiscover = async (sourceId) => {
    setDiscoverLoading(sourceId)
    try {
      const result = await discoverDataSourceSchema(sourceId)
      setSchemaData(result)
      toast.success(`Discovered ${result.total} items`)
    } catch (err) {
      toast.error(err?.response?.data?.detail || 'Schema discovery failed')
    } finally {
      setDiscoverLoading(null)
    }
  }

  const handleTestAll = async () => {
    setTestAllLoading(true)
    try {
      const result = await testAllDataSources()
      queryClient.invalidateQueries({ queryKey: ['data-sources'] })
      toast.success(`Tested ${result.total} sources: ${result.ok_count} connected, ${result.total - result.ok_count} failed`)
    } catch (err) {
      toast.error(err?.response?.data?.detail || 'Bulk test failed')
    } finally {
      setTestAllLoading(false)
    }
  }

  const setFormField = (path, value) => {
    setForm((prev) => {
      const next = { ...prev }
      const keys = path.split('.')
      let obj = next
      for (let i = 0; i < keys.length - 1; i++) {
        obj[keys[i]] = { ...obj[keys[i]] }
        obj = obj[keys[i]]
      }
      obj[keys[keys.length - 1]] = value
      return next
    })
  }

  const applyPreset = (key) => {
    const preset = ES_PRESETS[key]
    if (preset) {
      setFormField('query_config', JSON.parse(JSON.stringify(preset.query_config)))
      setPresetKey('')
    }
  }

  // ---------- Styles ----------

  const card = isDarkMode
    ? 'bg-[#1a1a1a] border border-[#2a2a2a] rounded-lg'
    : 'bg-white border border-gray-200 rounded-lg shadow-sm'
  const inputCls = `w-full px-3 py-2 rounded-md text-sm ${
    isDarkMode
      ? 'bg-[#1a1a1a] border-[#333] text-white placeholder-gray-500 border'
      : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400 border'
  } focus:ring-2 focus:ring-teal-500 focus:border-teal-500`
  const labelCls = `block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`
  const btnPrimary = 'px-4 py-2 bg-teal-600 hover:bg-teal-700 text-white rounded-md text-sm font-medium transition-colors'
  const btnSecondary = `px-4 py-2 rounded-md text-sm font-medium transition-colors ${
    isDarkMode
      ? 'bg-[#1a1a1a] text-gray-300 hover:bg-[#2a2a2a] border border-[#333]'
      : 'bg-gray-100 text-gray-700 hover:bg-gray-200 border border-gray-300'
  }`
  const btnDanger = 'px-3 py-2 bg-red-600 hover:bg-red-700 text-white rounded-md text-sm transition-colors'

  // ---------- Sub-forms ----------

  const renderEsConnectionForm = () => (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        <div className="col-span-2">
          <label className={labelCls}>URL *</label>
          <input className={inputCls} placeholder="https://elasticsearch:9200"
            value={form.connection_config.url || ''}
            onChange={(e) => setFormField('connection_config.url', e.target.value)} />
        </div>
        <div>
          <label className={labelCls}>Authentication</label>
          <select className={inputCls}
            value={form.connection_config.auth_type || 'none'}
            onChange={(e) => setFormField('connection_config.auth_type', e.target.value)}>
            <option value="none">None</option>
            <option value="basic">Basic Auth</option>
            <option value="api_key">API Key</option>
          </select>
        </div>
        <div>
          <label className={labelCls}>Timeout (s)</label>
          <input className={inputCls} type="number" min={1} max={60}
            value={form.connection_config.timeout_seconds || 5}
            onChange={(e) => setFormField('connection_config.timeout_seconds', parseInt(e.target.value) || 5)} />
        </div>
      </div>
      {form.connection_config.auth_type === 'basic' && (
        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className={labelCls}>Username</label>
            <input className={inputCls} value={form.connection_config.username || ''}
              onChange={(e) => setFormField('connection_config.username', e.target.value)} />
          </div>
          <div>
            <label className={labelCls}>Password</label>
            <div className="relative">
              <input className={inputCls} type={showPassword ? 'text' : 'password'}
                placeholder={form.connection_config.has_password ? '(saved — leave blank to keep)' : ''}
                value={form.connection_config.password || ''}
                onChange={(e) => setFormField('connection_config.password', e.target.value)} />
              <button type="button" className="absolute right-2 top-2 text-gray-400 hover:text-gray-300"
                onClick={() => setShowPassword(!showPassword)}>
                {showPassword ? <FiEyeOff size={16} /> : <FiEye size={16} />}
              </button>
            </div>
          </div>
        </div>
      )}
      {form.connection_config.auth_type === 'api_key' && (
        <div>
          <label className={labelCls}>API Key</label>
          <div className="relative">
            <input className={inputCls} type={showPassword ? 'text' : 'password'}
              placeholder={form.connection_config.has_api_key ? '(saved — leave blank to keep)' : ''}
              value={form.connection_config.api_key || ''}
              onChange={(e) => setFormField('connection_config.api_key', e.target.value)} />
            <button type="button" className="absolute right-2 top-2 text-gray-400 hover:text-gray-300"
              onClick={() => setShowPassword(!showPassword)}>
              {showPassword ? <FiEyeOff size={16} /> : <FiEye size={16} />}
            </button>
          </div>
        </div>
      )}
      <div className="flex items-center gap-4">
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" className="rounded text-teal-500"
            checked={form.connection_config.verify_ssl !== false}
            onChange={(e) => setFormField('connection_config.verify_ssl', e.target.checked)} />
          <span className={isDarkMode ? 'text-gray-300' : 'text-gray-700'}>Verify SSL</span>
        </label>
        {form.connection_config.verify_ssl === false && (
          <span className="text-xs text-amber-400">⚠ SSL verification disabled — not recommended for production</span>
        )}
      </div>

      {/* Preset + Index Pattern */}
      <div className="grid grid-cols-2 gap-4">
        <div>
          <label className={labelCls}>Preset</label>
          <select className={inputCls} value={presetKey} onChange={(e) => { applyPreset(e.target.value) }}>
            <option value="">— Apply preset —</option>
            {Object.entries(ES_PRESETS).map(([k, v]) => (
              <option key={k} value={k}>{v.label}</option>
            ))}
          </select>
        </div>
        <div>
          <label className={labelCls}>Index Pattern</label>
          <input className={inputCls}
            value={form.query_config?.index_pattern || '*'}
            onChange={(e) => setFormField('query_config.index_pattern', e.target.value)} />
        </div>
      </div>
    </div>
  )

  const renderPgConnectionForm = () => (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-4">
        <div className="col-span-2">
          <label className={labelCls}>Host *</label>
          <input className={inputCls} placeholder="10.0.0.50"
            value={form.connection_config.host || ''}
            onChange={(e) => setFormField('connection_config.host', e.target.value)} />
        </div>
        <div>
          <label className={labelCls}>Port</label>
          <input className={inputCls} type="number" min={1} max={65535}
            value={form.connection_config.port || 5432}
            onChange={(e) => setFormField('connection_config.port', parseInt(e.target.value) || 5432)} />
        </div>
      </div>
      <div className="grid grid-cols-2 gap-4">
        <div>
          <label className={labelCls}>Database</label>
          <input className={inputCls} value={form.connection_config.database || 'postgres'}
            onChange={(e) => setFormField('connection_config.database', e.target.value)} />
        </div>
        <div>
          <label className={labelCls}>Username</label>
          <input className={inputCls} value={form.connection_config.username || 'postgres'}
            onChange={(e) => setFormField('connection_config.username', e.target.value)} />
        </div>
      </div>
      <div className="grid grid-cols-2 gap-4">
        <div>
          <label className={labelCls}>Password</label>
          <div className="relative">
            <input className={inputCls} type={showPassword ? 'text' : 'password'}
              placeholder={form.connection_config.has_password ? '(saved — leave blank to keep)' : ''}
              value={form.connection_config.password || ''}
              onChange={(e) => setFormField('connection_config.password', e.target.value)} />
            <button type="button" className="absolute right-2 top-2 text-gray-400 hover:text-gray-300"
              onClick={() => setShowPassword(!showPassword)}>
              {showPassword ? <FiEyeOff size={16} /> : <FiEye size={16} />}
            </button>
          </div>
        </div>
        <div>
          <label className={labelCls}>SSL Mode</label>
          <select className={inputCls}
            value={form.connection_config.ssl_mode || 'prefer'}
            onChange={(e) => setFormField('connection_config.ssl_mode', e.target.value)}>
            <option value="disable">Disable</option>
            <option value="prefer">Prefer</option>
            <option value="require">Require</option>
            <option value="verify-ca">Verify CA</option>
            <option value="verify-full">Verify Full</option>
          </select>
        </div>
      </div>
      <div className="grid grid-cols-2 gap-4">
        <div>
          <label className={labelCls}>Timeout (s)</label>
          <input className={inputCls} type="number" min={1} max={60}
            value={form.connection_config.timeout_seconds || 5}
            onChange={(e) => setFormField('connection_config.timeout_seconds', parseInt(e.target.value) || 5)} />
        </div>
        <div>
          <label className={labelCls}>Schemas (comma-separated)</label>
          <input className={inputCls}
            value={Array.isArray(form.query_config?.schemas) ? form.query_config.schemas.join(', ') : 'public'}
            onChange={(e) => setFormField('query_config.schemas',
              e.target.value.split(',').map(s => s.trim()).filter(Boolean))} />
        </div>
      </div>
    </div>
  )

  // ---------- Render ----------

  return (
    <div className="space-y-6 max-w-5xl">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className={`text-xl font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            External Data Sources
          </h2>
          <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            Connect Elasticsearch clusters, PostgreSQL databases, and other external data sources.
            Enabled sources feed into contextual suggestions, AI tools, and search.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {sources.length > 0 && (
            <button onClick={handleTestAll} disabled={testAllLoading}
              className={btnSecondary}>
              <span className="flex items-center gap-1">
                {testAllLoading ? <FiRefreshCw className="animate-spin" size={14} /> : <FiActivity size={14} />}
                {testAllLoading ? 'Testing...' : 'Test All'}
              </span>
            </button>
          )}
          <button onClick={() => startAdd('elasticsearch')} className={btnPrimary}>
            <span className="flex items-center gap-1"><FiPlus size={16} /> Elasticsearch</span>
          </button>
          <button onClick={() => startAdd('postgresql')} className={btnPrimary}>
            <span className="flex items-center gap-1"><FiPlus size={16} /> PostgreSQL</span>
          </button>
        </div>
      </div>

      {/* Source List */}
      {isLoading ? (
        <div className={`p-8 text-center ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
          <FiRefreshCw className="animate-spin mx-auto mb-2" size={24} />
          Loading data sources...
        </div>
      ) : sources.length === 0 && !form ? (
        <div className={`${card} p-12 text-center`}>
          <FiDatabase className={`mx-auto mb-4 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`} size={48} />
          <p className={`text-lg font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
            No Data Sources Configured
          </p>
          <p className={`text-sm mt-2 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
            Add an Elasticsearch cluster or PostgreSQL database to enhance METIS with external data.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {sources.map((src) => (
            <div key={src.id} className={`${card} overflow-hidden`}>
              <div className="p-4 flex items-center justify-between">
                <div className="flex items-center gap-3">
                  {src.source_type === 'elasticsearch' ? (
                    <div className="p-2 bg-yellow-500/10 rounded-lg">
                      <FiZap className="text-yellow-500" size={20} />
                    </div>
                  ) : (
                    <div className="p-2 bg-blue-500/10 rounded-lg">
                      <FiServer className="text-blue-500" size={20} />
                    </div>
                  )}
                  <div>
                    <div className="flex items-center gap-2">
                      <span className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                        {src.name || 'Untitled'}
                      </span>
                      <span className={`px-2 py-0.5 text-xs rounded-full ${
                        src.enabled
                          ? 'bg-green-500/10 text-green-500'
                          : isDarkMode ? 'bg-gray-700 text-gray-400' : 'bg-gray-100 text-gray-500'
                      }`}>
                        {src.enabled ? 'Enabled' : 'Disabled'}
                      </span>
                      <span className={`px-2 py-0.5 text-xs rounded-full ${
                        isDarkMode ? 'bg-[#1a1a1a] text-gray-400' : 'bg-gray-100 text-gray-600'
                      }`}>
                        {src.source_type}
                      </span>
                      {src.last_test_status && src.last_test_status !== 'untested' && (
                        <span className={`px-2 py-0.5 text-xs rounded-full ${
                          src.last_test_status === 'success'
                            ? 'bg-green-500/10 text-green-500'
                            : 'bg-red-500/10 text-red-500'
                        }`}>
                          {src.last_test_status === 'success' ? '✓ Connected' : '✗ Failed'}
                        </span>
                      )}
                    </div>
                    <p className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                      Priority: {src.priority} · 
                      {src.source_type === 'elasticsearch'
                        ? ` URL: ${src.connection_config?.url || '—'}`
                        : ` Host: ${src.connection_config?.host || '—'}:${src.connection_config?.port || 5432}`
                      }
                      {src.last_tested_at && ` · Tested: ${new Date(src.last_tested_at).toLocaleString()}`}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {editingId !== src.id && (
                    <>
                      {src.last_test_status === 'success' && (
                        <button onClick={() => handleDiscover(src.id)}
                          disabled={discoverLoading === src.id}
                          className={`p-2 rounded hover:bg-purple-500/10 ${isDarkMode ? 'text-gray-400 hover:text-purple-400' : 'text-gray-500 hover:text-purple-600'}`}
                          title="Discover Schema">
                          {discoverLoading === src.id ? <FiRefreshCw className="animate-spin" size={16} /> : <FiSearch size={16} />}
                        </button>
                      )}
                      <button onClick={() => startEdit(src)}
                        className={`p-2 rounded hover:bg-teal-500/10 ${isDarkMode ? 'text-gray-400 hover:text-teal-400' : 'text-gray-500 hover:text-teal-600'}`}
                        title="Edit">
                        <FiEdit2 size={16} />
                      </button>
                      <button onClick={() => handleDelete(src.id)}
                        className={`p-2 rounded hover:bg-red-500/10 ${isDarkMode ? 'text-gray-400 hover:text-red-400' : 'text-gray-500 hover:text-red-600'}`}
                        title="Delete">
                        <FiTrash2 size={16} />
                      </button>
                    </>
                  )}
                </div>
              </div>

              {/* Schema discovery results (inline) */}
              {schemaData && schemaData.source_id === src.id && editingId !== src.id && (
                <div className={`border-t p-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                  <div className="flex items-center justify-between mb-3">
                    <h4 className={`text-sm font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      Discovered {schemaData.total} {src.source_type === 'elasticsearch' ? 'indices' : 'tables'}
                    </h4>
                    <button onClick={() => setSchemaData(null)}
                      className={`p-1 rounded hover:bg-gray-500/10 ${isDarkMode ? 'text-gray-500 hover:text-gray-300' : 'text-gray-400 hover:text-gray-600'}`}>
                      <FiX size={14} />
                    </button>
                  </div>
                  <div className={`max-h-64 overflow-y-auto rounded border ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                    <table className="w-full text-xs">
                      <thead className={`sticky top-0 ${isDarkMode ? 'bg-[#1a1a1a] text-gray-400' : 'bg-gray-50 text-gray-600'}`}>
                        <tr>
                          <th className="text-left px-3 py-2 font-medium">Name</th>
                          <th className="text-right px-3 py-2 font-medium">Documents</th>
                          <th className="text-right px-3 py-2 font-medium">Size</th>
                          <th className="text-left px-3 py-2 font-medium">Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(schemaData.schema || []).map((item, idx) => (
                          <tr key={idx} className={`${isDarkMode ? 'border-t border-[#2a2a2a] hover:bg-[#1a1a1a]' : 'border-t border-gray-100 hover:bg-gray-50'}`}>
                            <td className={`px-3 py-1.5 font-mono ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{item.name}</td>
                            <td className={`px-3 py-1.5 text-right ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{(item.docs_count || 0).toLocaleString()}</td>
                            <td className={`px-3 py-1.5 text-right ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{item.store_size || '—'}</td>
                            <td className="px-3 py-1.5">
                              <span className={`px-1.5 py-0.5 text-xs rounded ${item.status === 'open' || item.status === 'green' ? 'bg-green-500/10 text-green-500' : 'bg-yellow-500/10 text-yellow-500'}`}>
                                {item.status || '—'}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Edit form (inline) */}
              {editingId === src.id && form && (
                <div className={`border-t p-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                  {renderEditForm()}
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* New source form */}
      {editingId === 'new' && form && (
        <div className={`${card} p-4`}>
          <h3 className={`text-lg font-medium mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            New {form.source_type === 'postgresql' ? 'PostgreSQL' : 'Elasticsearch'} Data Source
          </h3>
          {renderEditForm()}
        </div>
      )}
    </div>
  )

  // ---------- Edit form ----------

  function renderEditForm() {
    return (
      <div className="space-y-4">
        {/* Common fields */}
        <div className="grid grid-cols-3 gap-4">
          <div>
            <label className={labelCls}>Name *</label>
            <input className={inputCls} placeholder="e.g. Production Elasticsearch"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })} />
          </div>
          <div>
            <label className={labelCls}>Priority</label>
            <input className={inputCls} type="number" min={1} max={1000}
              value={form.priority}
              onChange={(e) => setForm({ ...form, priority: parseInt(e.target.value) || 100 })} />
            <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
              Lower = higher priority. Used for result ordering.
            </p>
          </div>
          <div className="flex items-center pt-6">
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" className="rounded text-teal-500"
                checked={form.enabled}
                onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
              <span className={isDarkMode ? 'text-gray-300' : 'text-gray-700'}>Enabled</span>
            </label>
          </div>
        </div>

        {/* Capabilities */}
        <div>
          <label className={labelCls}>Capabilities</label>
          <div className="flex gap-4">
            {[
              { key: 'search', label: 'Search', hint: 'Include in global search results' },
              { key: 'contextual_suggestions', label: 'Contextual Suggestions', hint: 'Feed into investigation form autocompletion' },
              { key: 'ai_tools', label: 'AI Tools', hint: 'Allow AI agent to query this source' },
            ].map(({ key, label, hint }) => (
              <label key={key} className="flex items-center gap-2 text-sm" title={hint}>
                <input type="checkbox" className="rounded text-teal-500"
                  checked={form.capabilities?.includes(key)}
                  onChange={(e) => {
                    const caps = new Set(form.capabilities || [])
                    if (e.target.checked) caps.add(key)
                    else caps.delete(key)
                    setForm({ ...form, capabilities: [...caps] })
                  }} />
                <span className={isDarkMode ? 'text-gray-300' : 'text-gray-700'}>
                  {label}
                </span>
                <FiInfo size={12} className={isDarkMode ? 'text-gray-600' : 'text-gray-400'} />
              </label>
            ))}
          </div>
        </div>

        {/* Type-specific connection form */}
        <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#0e0e0e] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
          <h4 className={`text-sm font-medium mb-3 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
            Connection Settings
          </h4>
          {form.source_type === 'postgresql' ? renderPgConnectionForm() : renderEsConnectionForm()}
        </div>

        {/* Test result */}
        {testResult && (
          <div className={`p-3 rounded-lg text-sm flex items-start gap-2 ${
            testResult.ok
              ? 'bg-green-500/10 text-green-400 border border-green-500/20'
              : 'bg-red-500/10 text-red-400 border border-red-500/20'
          }`}>
            {testResult.ok ? <FiCheck size={18} className="mt-0.5 flex-shrink-0" /> : <FiX size={18} className="mt-0.5 flex-shrink-0" />}
            <div>
              {testResult.ok ? (
                <>
                  <p className="font-medium">Connection Successful</p>
                  {testResult.cluster_name && <p>Cluster: {testResult.cluster_name}</p>}
                  {testResult.version && <p>Version: {testResult.version}</p>}
                  {testResult.database && <p>Database: {testResult.database}</p>}
                </>
              ) : (
                <>
                  <p className="font-medium">Connection Failed</p>
                  <p>{testResult.error}</p>
                </>
              )}
            </div>
          </div>
        )}

        {/* Actions */}
        <div className="flex items-center gap-3 pt-2">
          <button onClick={handleTest} disabled={testLoading}
            className={btnSecondary}>
            {testLoading ? (
              <span className="flex items-center gap-1"><FiRefreshCw className="animate-spin" size={14} /> Testing...</span>
            ) : (
              <span className="flex items-center gap-1"><FiActivity size={14} /> Test Connection</span>
            )}
          </button>
          <button onClick={handleSave}
            disabled={createMut.isPending || updateMut.isPending}
            className={btnPrimary}>
            <span className="flex items-center gap-1"><FiSave size={14} /> Save</span>
          </button>
          <button onClick={resetForm} className={btnSecondary}>
            Cancel
          </button>
        </div>
      </div>
    )
  }
}
