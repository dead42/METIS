import { useState, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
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
  testDataSource,
  testDataSourceAdhoc,
  discoverDataSourceSchema,
  previewDataSource,
  testAllDataSources,
  listTrustedDataSourceTargets,
  evaluateDataSourceTarget,
  createTrustedDataSourceTarget,
  updateTrustedDataSourceTarget,
  deleteTrustedDataSourceTarget,
} from '../../api/client'
import toast from 'react-hot-toast'
import { useConfirm } from '../../hooks/useConfirm'
import { previewSource, sourcePayload, sourceTestStatus, testSourceDraft } from './dataSourceHelpers'
import { scheduleAlerts } from './integrationHealth'
import api from '../../api/client'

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
    host: '',
    port: 9200,
    scheme: 'https',
    base_path: '',
    auth_type: 'none',
    username: '',
    password: '',
    api_key: '',
    verify_ssl: true,
    timeout_seconds: 5,
  },
  query_config: { ...ES_PRESETS.security_onion.query_config },
  capabilities: ['search', 'contextual_suggestions'],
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
    auth_type: 'basic',
    username: 'postgres',
    password: '',
    ssl_mode: 'prefer',
    timeout_seconds: 5,
  },
  query_config: {
    schemas: ['public'],
    search_tables: [],
  },
  capabilities: ['search', 'contextual_suggestions'],
}


// ---------- Elasticsearch URL <-> structured target ----------

const buildEsUrl = (cc = {}) => {
  if (!cc.host) return ''
  const host = String(cc.host).includes(':') ? `[${cc.host}]` : cc.host
  const scheme = cc.scheme || 'https'
  const port = cc.port || (scheme === 'https' ? 443 : 80)
  return `${scheme}://${host}:${port}${cc.base_path || ''}`
}

const parseEsUrl = (value) => {
  const raw = (value || '').trim()
  if (!raw) return { error: null, target: null }
  const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`
  let parsed
  try {
    parsed = new URL(candidate)
  } catch {
    return { error: 'Enter a valid URL, e.g. https://elastic.example.com:9200', target: null }
  }
  const scheme = parsed.protocol.replace(':', '')
  if (scheme !== 'http' && scheme !== 'https') {
    return { error: 'Elasticsearch URLs must use HTTP or HTTPS', target: null }
  }
  if (parsed.username || parsed.password) {
    return { error: 'Connection URLs cannot include credentials', target: null }
  }
  if (parsed.search || parsed.hash) {
    return { error: 'Connection URLs cannot include a query string or fragment', target: null }
  }
  if (!parsed.hostname) {
    return { error: 'Enter a valid URL, e.g. https://elastic.example.com:9200', target: null }
  }
  const basePath = parsed.pathname === '/' ? '' : parsed.pathname.replace(/\/+$/, '')
  return {
    error: null,
    target: {
      scheme,
      host: parsed.hostname.replace(/^\[|\]$/g, ''),
      // A proxied cluster URL without a port uses the scheme's default, not 9200.
      port: parseInt(parsed.port, 10) || (scheme === 'https' ? 443 : 80),
      base_path: basePath,
    },
  }
}

const errorMessage = (error, fallback) => typeof error?.response?.data?.detail === 'string'
  ? error.response.data.detail
  : fallback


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
  const [initialForm, setInitialForm] = useState(null)
  const [targetDraft, setTargetDraft] = useState({ target_kind: 'ip', target_value: '', enabled: true, description: '' })
  const [editingTargetId, setEditingTargetId] = useState(null)
  const [esUrlDraft, setEsUrlDraft] = useState(null)
  const [esUrlError, setEsUrlError] = useState(null)
  const [targetFilter, setTargetFilter] = useState('')
  const [targetPolicyVersion, setTargetPolicyVersion] = useState(0)
  const [previewSourceId, setPreviewSourceId] = useState(null)
  const [previewQuery, setPreviewQuery] = useState('')
  const [previewResult, setPreviewResult] = useState(null)
  const [previewLoading, setPreviewLoading] = useState(false)
  const isDirty = Boolean(form && initialForm && JSON.stringify(form) !== JSON.stringify(initialForm))
  const currentFormKey = form ? JSON.stringify(form) : null
  const currentTestResult = testResult?.formKey === currentFormKey ? testResult.result : null

  // ---------- Queries ----------

  const { data: sourcesData, isLoading, isError: sourcesError, refetch: refetchSources } = useQuery({
    queryKey: ['data-sources'],
    queryFn: () => listDataSources(),
  })

  const sources = sourcesData?.sources || []
  const { data: trustedTargetsData, isLoading: targetsLoading, isError: targetsError, refetch: refetchTargets } = useQuery({
    queryKey: ['data-source-trusted-targets'],
    queryFn: () => listTrustedDataSourceTargets(),
  })
  const trustedTargets = trustedTargetsData?.targets || []
  const scheduleQuery = useQuery({
    queryKey: ['integration-health-schedule'],
    queryFn: async () => {
      const { data } = await api.get('/admin/integration-health/schedule')
      if (typeof data?.enabled !== 'boolean' || !Array.isArray(data.selections)) throw new Error('Invalid schedule response')
      return data
    },
    retry: false,
    refetchOnWindowFocus: false,
  })
  const scheduledAlerts = scheduleAlerts(scheduleQuery.data)
  const host = form?.connection_config?.host?.trim().replace(/^\[|\]$/g, '').toLowerCase()
  const targetEvaluation = useQuery({
    queryKey: ['data-source-target-evaluation', host, targetPolicyVersion],
    queryFn: () => evaluateDataSourceTarget(host),
    enabled: false,
    retry: false,
    refetchOnWindowFocus: false,
  })

  // ---------- Mutations ----------

  const createMut = useMutation({
    mutationFn: (data) => createDataSource(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['data-sources'] })
      toast.success('Data source created')
      resetForm()
    },
    onError: (err) => {
      queryClient.invalidateQueries({ queryKey: ['data-sources'] })
      toast.error(errorMessage(err, 'Failed to create data source'))
    },
  })

  const updateMut = useMutation({
    mutationFn: ({ id, data }) => updateDataSource(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['data-sources'] })
      toast.success('Data source updated')
      resetForm()
    },
    onError: (err) => {
      queryClient.invalidateQueries({ queryKey: ['data-sources'] })
      toast.error(errorMessage(err, 'Failed to update data source'))
    },
  })

  const deleteMut = useMutation({
    mutationFn: (id) => deleteDataSource(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['data-sources'] })
      toast.success('Data source deleted')
    },
    onError: (err) => {
      queryClient.invalidateQueries({ queryKey: ['data-sources'] })
      toast.error(errorMessage(err, 'Failed to delete'))
    },
  })

  // A pasted URL (https://host:port/path) is reduced to its host, and the
  // kind is set to match, so an address copied from a provider form works.
  const targetFromPastedUrl = (draft) => {
    const value = (draft.target_value || '').trim()
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return { ...draft, target_value: value }
    try {
      const host = new URL(value).hostname.replace(/^\[|\]$/g, '')
      if (!host) return { ...draft, target_value: value }
      const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')
      return { ...draft, target_value: host, target_kind: isIp ? 'ip' : 'hostname' }
    } catch {
      return { ...draft, target_value: value }
    }
  }

  const saveTrustedTarget = async () => {
    try {
      const target = targetFromPastedUrl(targetDraft)
      if (editingTargetId) {
        const approved = await confirm({
          title: 'Update trusted target?',
          message: 'Changing or disabling this approval may interrupt any sources and scheduled checks that depend on it. Other approvals may still allow the same target.',
          severity: 'warning',
          confirmLabel: 'Update approval',
        })
        if (!approved) return
        await updateTrustedDataSourceTarget(editingTargetId, target)
        toast.success(`Trusted target updated: ${target.target_value}`)
      } else {
        await createTrustedDataSourceTarget(target)
        toast.success(`Trusted target approved: ${target.target_value}`)
      }
      queryClient.invalidateQueries({ queryKey: ['data-source-trusted-targets'] })
      setTargetPolicyVersion(version => version + 1)
      setTargetDraft({ target_kind: 'ip', target_value: '', enabled: true, description: '' })
      setEditingTargetId(null)
    } catch (err) {
      queryClient.invalidateQueries({ queryKey: ['data-source-trusted-targets'] })
      setTargetPolicyVersion(version => version + 1)
      toast.error(errorMessage(err, 'Unable to save trusted target'))
    }
  }

  const approveCurrentTarget = async () => {
    const host = form?.connection_config?.host?.trim()
    if (!host) {
      toast.error('Enter a host before approving it')
      return
    }
    const targetKind = host.includes(':') || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) ? 'ip' : 'hostname'
    const approved = await confirm({
      title: 'Approve connection target?',
      message: targetKind === 'hostname'
        ? `Approve ${host} as a trusted hostname target? This trusts DNS answers for this exact hostname, including future IP changes. It does not approve those IPs for other hostnames.`
        : `Approve ${host} as a trusted ip target? This permits enabled data sources to connect to it immediately.`,
      severity: 'warning',
      confirmLabel: 'Approve target',
    })
    if (!approved) return
    try {
      await createTrustedDataSourceTarget({ target_kind: targetKind, target_value: host, enabled: true, description: 'Approved from data source editor' })
      queryClient.invalidateQueries({ queryKey: ['data-source-trusted-targets'] })
      setTargetPolicyVersion(version => version + 1)
      toast.success(targetKind === 'hostname' ? 'Hostname approved; DNS changes will remain trusted' : 'Target approved for immediate use')
    } catch (err) {
      queryClient.invalidateQueries({ queryKey: ['data-source-trusted-targets'] })
      setTargetPolicyVersion(version => version + 1)
      toast.error(errorMessage(err, 'Unable to approve target'))
    }
  }

  const deleteTrustedTarget = async (target) => {
    if (!(await confirm({ title: 'Delete trusted target?', message: `Remove ${target.target_value} from the connection policy? Sources and scheduled checks relying on this approval may stop connecting unless another approval covers them.`, severity: 'danger', confirmLabel: 'Delete' }))) return
    try {
      await deleteTrustedDataSourceTarget(target.id)
      queryClient.invalidateQueries({ queryKey: ['data-source-trusted-targets'] })
      setTargetPolicyVersion(version => version + 1)
      toast.success('Trusted target deleted')
    } catch (err) {
      queryClient.invalidateQueries({ queryKey: ['data-source-trusted-targets'] })
      setTargetPolicyVersion(version => version + 1)
      toast.error(errorMessage(err, 'Unable to delete trusted target'))
    }
  }

  // ---------- Helpers ----------

  const resetForm = () => {
    setEditingId(null)
    setForm(null)
    setTestResult(null)
    setSchemaData(null)
    setShowPassword(false)
    setInitialForm(null)
    setEsUrlDraft(null)
    setEsUrlError(null)
  }

  const confirmDiscard = async () => {
    if (!isDirty) return true
    return confirm({ title: 'Discard unsaved changes?', message: 'Your data-source changes have not been saved.', severity: 'warning', confirmLabel: 'Discard' })
  }

  const startAdd = async (type) => {
    if (!(await confirmDiscard())) return
    const base = type === 'postgresql' ? { ...DEFAULT_PG_FORM } : { ...DEFAULT_ES_FORM }
    base.connection_config = { ...base.connection_config }
    base.query_config = JSON.parse(JSON.stringify(base.query_config))
    base.capabilities = [...base.capabilities]
    setForm(base)
    setInitialForm(JSON.parse(JSON.stringify(base)))
    setEditingId('new')
    setTestResult(null)
    setSchemaData(null)
    setEsUrlDraft(null)
    setEsUrlError(null)
  }

  const startEdit = async (source) => {
    if (!(await confirmDiscard())) return
    const cc = { ...(source.connection_config || {}) }
    if (source.source_type === 'elasticsearch' && cc.url && !cc.host) {
      const { error, target } = parseEsUrl(cc.url)
      if (error || !target) {
        toast.error('The saved connection target must be updated before it can be edited')
        return
      }
      Object.assign(cc, target)
      delete cc.url
    }
    if (source.source_type === 'elasticsearch') cc.verify_ssl = cc.verify_ssl !== false
    if (source.source_type === 'postgresql' && !cc.auth_type) cc.auth_type = 'basic'
    const qc = JSON.parse(JSON.stringify(source.query_config || {}))
    const nextForm = {
      name: source.name,
      source_type: source.source_type,
      enabled: source.enabled,
      priority: source.priority,
      connection_config: cc,
      query_config: qc,
      capabilities: [...(source.capabilities || ['search', 'contextual_suggestions', 'ai_tools'])],
    }
    setForm(nextForm)
    setInitialForm(JSON.parse(JSON.stringify(nextForm)))
    setEditingId(source.id)
    setTestResult(null)
    setSchemaData(null)
    setEsUrlDraft(null)
    setEsUrlError(null)
  }

  const handleSave = () => {
    if (!form.name.trim()) {
      toast.error('Name is required')
      return
    }
    if (!form.connection_config?.host?.trim()) {
      toast.error('Host is required')
      return
    }
    if (esUrlError) {
      toast.error('Correct the connection URL before saving')
      return
    }
    let payload
    try {
      payload = sourcePayload(form)
    } catch (error) {
      toast.error(error.message)
      return
    }
    if (editingId === 'new') {
      createMut.mutate(payload)
    } else {
      updateMut.mutate({ id: editingId, data: payload })
    }
  }

  const handleDelete = async (id) => {
    if (await confirm({ title: 'Delete Data Source', message: 'Delete this data source? Search, AI tools, discovery, and scheduled checks using it may be interrupted. This cannot be undone.', severity: 'danger', confirmLabel: 'Delete' })) {
      deleteMut.mutate(id)
    }
  }

  const handleTest = async () => {
    if (esUrlError) {
      toast.error('Correct the connection URL before testing')
      return
    }
    setTestLoading(true)
    setTestResult(null)
    const formKey = JSON.stringify(form)
    try {
      const savedUnchanged = editingId !== 'new' && !isDirty
      const result = await testSourceDraft(form, editingId, testDataSource, testDataSourceAdhoc, savedUnchanged)
      if (savedUnchanged) queryClient.invalidateQueries({ queryKey: ['data-sources'] })
      setTestResult({ formKey, result })
      if (result.ok) {
        toast.success('Connection successful!')
      } else {
        toast.error(result.error || 'Connection failed')
      }
    } catch (err) {
      const detail = err?.response?.data?.detail
      setTestResult({ formKey, result: { ok: false, error: typeof detail === 'string' ? detail : err.message } })
      toast.error('Connection test failed')
    } finally {
      setTestLoading(false)
    }
  }

  const handleDiscover = async (sourceId) => {
    setDiscoverLoading(sourceId)
    setSchemaData(null)
    try {
      const result = await discoverDataSourceSchema(sourceId)
      setSchemaData(result)
      toast.success(`Discovered ${result.total} items`)
    } catch (err) {
      toast.error(errorMessage(err, 'Schema discovery failed'))
    } finally {
      setDiscoverLoading(null)
    }
  }

  const handlePreview = async (sourceId) => {
    const query = previewQuery
    setPreviewResult(null)
    setPreviewLoading(true)
    try {
      const result = await previewSource(sourceId, query, previewDataSource)
      setPreviewResult({ sourceId, query, result })
    } catch (error) {
      const detail = error?.response?.data?.detail
      setPreviewResult({ sourceId, query, error: typeof detail === 'string' ? detail : error.message })
    } finally {
      setPreviewLoading(false)
    }
  }

  const handleTestAll = async () => {
    setTestAllLoading(true)
    try {
      const result = await testAllDataSources()
      queryClient.invalidateQueries({ queryKey: ['data-sources'] })
      toast.success(`Tested ${result.total} sources: ${result.ok_count} connected, ${result.total - result.ok_count} failed`)
    } catch (err) {
      queryClient.invalidateQueries({ queryKey: ['data-sources'] })
      toast.error(errorMessage(err, 'Bulk test failed'))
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

  useEffect(() => {
    const handleBeforeUnload = (event) => {
      if (isDirty) {
        event.preventDefault()
        event.returnValue = ''
      }
    }
    window.addEventListener('beforeunload', handleBeforeUnload)
    return () => window.removeEventListener('beforeunload', handleBeforeUnload)
  }, [isDirty])

  const applyPreset = (key) => {
    const preset = ES_PRESETS[key]
    if (preset) {
      setFormField('query_config', JSON.parse(JSON.stringify(preset.query_config)))
      setPresetKey('')
    }
  }

  const handleEsUrlChange = (value) => {
    setEsUrlDraft(value)
    const { error, target } = parseEsUrl(value)
    setEsUrlError(error)
    if (!value.trim()) {
      setForm((prev) => ({ ...prev, connection_config: { ...prev.connection_config, host: '', base_path: '' } }))
      return
    }
    if (!target) return
    setForm((prev) => ({
      ...prev,
      connection_config: { ...prev.connection_config, ...target },
    }))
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
      <div>
        <label className={labelCls}>Connection URL</label>
        <input className={inputCls} placeholder="https://elastic.example.com:9200/elasticsearch"
          value={esUrlDraft ?? buildEsUrl(form.connection_config)}
          onChange={(e) => handleEsUrlChange(e.target.value)}
          onBlur={() => { if (!esUrlError) setEsUrlDraft(null) }} />
        {esUrlError ? (
          <p className="text-xs mt-1 text-red-500">{esUrlError}</p>
        ) : (
          <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
            Paste a full cluster URL to fill the fields below, or edit them directly. Omitting the port uses 443 for HTTPS and 80 for HTTP.
          </p>
        )}
      </div>
      <div className="grid grid-cols-2 gap-4">
        <div>
          <label className={labelCls}>Host or IP address *</label>
          <input className={inputCls} placeholder="10.30.100.25"
            value={form.connection_config.host || ''}
            onChange={(e) => setFormField('connection_config.host', e.target.value)} />
        </div>
        <div>
          <label className={labelCls}>Port *</label>
          <input className={inputCls} type="number" min={1} max={65535}
            value={form.connection_config.port || 9200}
            onChange={(e) => setFormField('connection_config.port', parseInt(e.target.value) || 9200)} />
        </div>
        <div>
          <label className={labelCls}>Scheme</label>
          <select className={inputCls}
            value={form.connection_config.scheme || 'https'}
            onChange={(e) => setFormField('connection_config.scheme', e.target.value)}>
            <option value="https">HTTPS</option>
            <option value="http">HTTP</option>
          </select>
        </div>
        <div>
          <label className={labelCls}>Base Path (optional)</label>
          <input className={inputCls} placeholder="/elasticsearch"
            value={form.connection_config.base_path || ''}
            onChange={(e) => setFormField('connection_config.base_path', e.target.value)} />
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
      <div className="space-y-3">
        <label className={`flex items-center gap-2 text-sm cursor-pointer ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
          <input type="checkbox" className="w-4 h-4 text-teal-500 rounded border-gray-300 focus:ring-teal-500"
            checked={form.connection_config.verify_ssl !== false}
            onChange={(e) => setFormField('connection_config.verify_ssl', e.target.checked)} />
          Verify SSL certificate
        </label>
        {!form.connection_config.verify_ssl && (
          <div className={`flex items-start gap-2 p-3 rounded border ${isDarkMode ? 'bg-red-500/10 border-red-500/30 text-red-200' : 'bg-red-50 border-red-200 text-red-800'}`}>
            <FiAlertTriangle className="mt-0.5 shrink-0" size={16} />
            <span className="text-sm">Ignoring invalid SSL certificates disables certificate and hostname verification. Use this only for trusted internal or self-signed endpoints.</span>
          </div>
        )}
        <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
          Hostname approvals trust the exact hostname and its changing DNS answers. IP and CIDR approvals remain global and apply to any data source.
        </p>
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
      <details className="text-sm">
        <summary className="cursor-pointer font-medium">Elasticsearch field mappings</summary>
        <p className="text-xs text-gray-500 mt-2">Mappings control contextual searches. Verify these fields against the source before enabling consumers.</p>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mt-3">
          {[
            ['ip_fields', 'IP fields (comma-separated)'],
            ['title_field', 'Title field'],
            ['description_field', 'Description field'],
            ['timestamp_field', 'Timestamp field'],
            ['severity_field', 'Severity field'],
            ['mitre_field', 'MITRE field'],
            ['cve_field', 'CVE field'],
            ['source_ip_field', 'Source IP field'],
            ['dest_ip_field', 'Destination IP field'],
          ].map(([field, label]) => (
            <label key={field} className={labelCls}>{label}
              <input className={`${inputCls} mt-1`}
                value={field === 'ip_fields' ? (form.query_config?.field_mapping?.[field] || []).join(',') : (form.query_config?.field_mapping?.[field] || '')}
                onChange={(event) => setFormField(`query_config.field_mapping.${field}`, field === 'ip_fields' ? event.target.value.split(',') : event.target.value)} />
            </label>
          ))}
        </div>
      </details>
    </div>
  )

  const renderPgConnectionForm = () => (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-4">
        <div className="col-span-2">
          <label className={labelCls}>Host or IP address *</label>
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
            <option value="prefer">Prefer</option>
            <option value="require">Require</option>
            <option value="verify-ca">Verify CA</option>
            <option value="verify-full">Verify Full</option>
          </select>
          <p className="text-xs text-gray-500 mt-1">Prefer may use an unencrypted connection. Verify Full authenticates the server and hostname.</p>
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
              e.target.value.split(','))} />
        </div>
      </div>
      <div className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div>
            <p className={labelCls}>Search tables</p>
            <p className="text-xs text-gray-500">Up to five table names on the database search path. Specify searchable column names; a connection test does not validate mappings.</p>
          </div>
          <button type="button" className={btnSecondary} disabled={(form.query_config.search_tables || []).length >= 5}
            onClick={() => setFormField('query_config.search_tables', [...(form.query_config.search_tables || []), { table: '', text_columns: [], ip_columns: [], timestamp_column: '' }])}>Add table</button>
        </div>
        {(form.query_config.search_tables || []).map((table, index) => (
          <fieldset key={index} className={`grid grid-cols-1 md:grid-cols-2 gap-3 p-3 rounded border ${isDarkMode ? 'border-[#333]' : 'border-gray-300'}`}>
            <legend className="text-sm">Table {index + 1}</legend>
            {[
              ['table', 'Table name'],
              ['text_columns', 'Text columns (comma-separated)'],
              ['ip_columns', 'IP columns (comma-separated)'],
              ['timestamp_column', 'Timestamp column (optional)'],
            ].map(([field, label]) => (
              <label key={field} className={labelCls}>{label}
                <input className={`${inputCls} mt-1`}
                  value={Array.isArray(table[field]) ? table[field].join(',') : (table[field] || '')}
                  onChange={(event) => {
                    const tables = [...form.query_config.search_tables]
                    tables[index] = { ...table, [field]: field.endsWith('_columns') ? event.target.value.split(',') : event.target.value }
                    setFormField('query_config.search_tables', tables)
                  }} />
              </label>
            ))}
            <button type="button" className={`${btnSecondary} justify-self-start`} onClick={() => setFormField('query_config.search_tables', form.query_config.search_tables.filter((_, i) => i !== index))}>Remove table</button>
          </fieldset>
        ))}
        {!form.query_config.search_tables?.length && <p className="text-xs text-amber-600">Contextual searches return no PostgreSQL results until search tables are configured.</p>}
      </div>
    </div>
  )

  // ---------- Render ----------

  return (
    <div className="space-y-6 w-full">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className={`text-xl font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            External Data Sources
          </h2>
          <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            Connect Elasticsearch clusters and PostgreSQL databases. Only enabled capabilities should use each source.
            {' '}<Link className="text-teal-500 underline" to="/admin?section=integration-health">Health history and scheduled checks</Link>
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {sources.length > 0 && (
            <button onClick={handleTestAll} disabled={testAllLoading}
              className={btnSecondary}>
              <span className="flex items-center gap-1">
                {testAllLoading ? <FiRefreshCw className="animate-spin" size={14} /> : <FiActivity size={14} />}
                {testAllLoading ? 'Testing...' : 'Test Enabled Sources'}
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

      {scheduleQuery.isError && <p role="alert" className="text-sm text-amber-600">Scheduled check status is unavailable. <Link className="underline" to="/admin?section=integration-health">Open Integration Health</Link></p>}
      {scheduledAlerts.length > 0 && (
        <div role="alert" className={`${card} p-4 text-sm text-amber-600`}>
          <p className="font-semibold">Scheduled check alerts</p>
          <ul className="list-disc ml-5">{scheduledAlerts.map((alert, index) => <li key={`${alert.sourceId}-${index}`}>{alert.sourceId && `Source ${alert.sourceId}: `}{alert.message}</li>)}</ul>
          <p className="mt-1">Shown in the app, not sent as external notifications. <Link className="underline" to="/admin?section=integration-health">View scheduled checks</Link></p>
        </div>
      )}

      <details className={`${card} p-4`}>
        <summary className="cursor-pointer text-sm font-medium">Manage trusted connection targets ({targetsError ? 'status unavailable' : targetsLoading ? 'loading' : `${trustedTargets.filter(target => target.enabled).length} approvals enabled`})</summary>
        <div className="flex items-start justify-between gap-4 mt-4 mb-3">
          <div>
            <h3 id="trusted-targets-heading" className={`text-sm font-medium ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>Trusted Connection Targets</h3>
            <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Enabled hostname entries follow DNS changes for that exact hostname; IP and CIDR entries are global.</p>
          </div>
          {!targetsLoading && !targetsError && <span className="text-xs text-gray-500">{trustedTargets.filter((target) => target.enabled).length} enabled</span>}
        </div>
        {targetsLoading && <p className={isDarkMode ? 'text-gray-400' : 'text-gray-600'}>Loading trusted targets...</p>}
        {targetsError && <div role="alert" className="mb-3 text-sm text-red-500">Could not load trusted targets. <button onClick={() => refetchTargets()} className="underline font-medium">Retry</button></div>}
        <div className="grid grid-cols-1 md:grid-cols-[130px_minmax(0,1fr)_minmax(0,1fr)_auto] gap-2">
          <select className={inputCls} value={targetDraft.target_kind} onChange={(event) => setTargetDraft({ ...targetDraft, target_kind: event.target.value })}>
            <option value="ip">IP address</option>
            <option value="cidr">CIDR range</option>
            <option value="hostname">Hostname</option>
          </select>
          <input className={inputCls} placeholder={targetDraft.target_kind === 'cidr' ? '10.30.100.0/24' : targetDraft.target_kind === 'hostname' ? 'securityonion.local' : '10.30.100.25'} value={targetDraft.target_value} onChange={(event) => setTargetDraft({ ...targetDraft, target_value: event.target.value })} />
          <input className={inputCls} placeholder="Description (optional)" value={targetDraft.description || ''} onChange={(event) => setTargetDraft({ ...targetDraft, description: event.target.value })} />
          <div className="flex items-center gap-2">
            <label className={`flex items-center gap-1 text-xs whitespace-nowrap ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              <input type="checkbox" checked={targetDraft.enabled} onChange={(event) => setTargetDraft({ ...targetDraft, enabled: event.target.checked })} />
              Enabled
            </label>
            <button className={btnPrimary} onClick={saveTrustedTarget}>{editingTargetId ? 'Update' : 'Approve'}</button>
          </div>
        </div>
        {editingTargetId && <button className={`text-xs mt-2 ${isDarkMode ? 'text-gray-400 hover:text-white' : 'text-gray-600 hover:text-gray-900'}`} onClick={() => { setEditingTargetId(null); setTargetDraft({ target_kind: 'ip', target_value: '', enabled: true, description: '' }) }}>Cancel edit</button>}
        {trustedTargets.length > 0 && (
          <div className={`mt-3 border-t pt-2 space-y-1 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
            <label className="block text-sm">Filter approvals
              <input className={`${inputCls} mt-1`} value={targetFilter} onChange={(event) => setTargetFilter(event.target.value)} placeholder="Filter by target, type, or description" />
            </label>
            {trustedTargets.filter(target => `${target.target_value} ${target.target_kind} ${target.description || ''}`.toLowerCase().includes(targetFilter.toLowerCase())).map((target) => (
              <div key={target.id} className="flex flex-wrap items-center gap-2 text-sm">
                <span className={`w-2 h-2 rounded-full ${target.enabled ? 'bg-green-500' : 'bg-gray-400'}`} title={target.enabled ? 'Enabled' : 'Disabled'} />
                <code className={isDarkMode ? 'text-gray-200' : 'text-gray-800'}>{target.target_value}</code>
                <span className={isDarkMode ? 'text-gray-500' : 'text-gray-500'}>{target.target_kind} - {target.enabled ? 'enabled' : 'approval required'}</span>
                {target.description && <span className={`truncate ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{target.description}</span>}
                <span className="ml-auto flex gap-1">
                  <button className="p-2 text-gray-400 hover:text-teal-500" aria-label={`Edit approval for ${target.target_value}`} onClick={() => { setEditingTargetId(target.id); setTargetDraft({ target_kind: target.target_kind, target_value: target.target_value, enabled: target.enabled, description: target.description || '' }) }}><FiEdit2 size={16} /></button>
                  <button className="p-2 text-gray-400 hover:text-red-500" aria-label={`Delete approval for ${target.target_value}`} onClick={() => deleteTrustedTarget(target)}><FiTrash2 size={16} /></button>
                </span>
              </div>
            ))}
          </div>
        )}
      </details>

      {/* Source List */}
      {sourcesError && sourcesData && <div role="alert" className="text-sm text-red-500">Could not refresh data sources; displayed information may be stale. <button onClick={() => refetchSources()} className="underline font-medium">Retry</button></div>}
      {isLoading ? (
        <div className={`p-8 text-center ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
          <FiRefreshCw className="animate-spin mx-auto mb-2" size={24} />
          Loading data sources...
        </div>
      ) : sourcesError && !sourcesData ? (
        <div role="alert" className={`${card} p-6 text-red-500`}>Could not load data sources. <button onClick={() => refetchSources()} className="underline font-medium">Retry</button></div>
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
          {sources.map((src) => {
            const health = sourceTestStatus(src)
            return (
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
                      <span className={`px-2 py-0.5 text-xs rounded-full ${
                        health.kind === 'success' ? 'bg-green-500/10 text-green-500' :
                          health.kind === 'failure' ? 'bg-red-500/10 text-red-500' : 'bg-gray-500/10 text-gray-500'
                      }`}>{health.label}</span>
                    </div>
                    <p className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                      Priority: {src.priority} · 
                      {src.source_type === 'elasticsearch'
                        ? ` Target: ${src.connection_config?.host || '—'}:${src.connection_config?.port || 9200}${src.connection_config?.base_path || ''}`
                        : ` Host: ${src.connection_config?.host || '—'}:${src.connection_config?.port || 5432}`
                      }
                      {src.last_tested_at && ` · Tested: ${new Date(src.last_tested_at).toLocaleString()}`}
                    </p>
                    <p className="text-xs mt-1 text-gray-500">Consumers: {(src.capabilities || []).join(', ') || 'none'} · Test status becomes stale after 24 hours.</p>
                    {health.detail && <p className="text-xs mt-1 text-red-500">{health.detail}</p>}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {editingId !== src.id && (
                    <>
                      {src.enabled && (
                        <button onClick={() => { setPreviewSourceId(src.id); setPreviewQuery(''); setPreviewResult(null) }}
                          className={`p-2 rounded hover:bg-teal-500/10 ${isDarkMode ? 'text-gray-400 hover:text-teal-400' : 'text-gray-500 hover:text-teal-600'}`}
                          aria-label={`Preview saved data source ${src.name || src.id}`} title="Preview saved data source">
                          <FiEye size={16} />
                        </button>
                      )}
                      {src.enabled && (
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

              {previewSourceId === src.id && editingId !== src.id && (
                <div className={`border-t p-4 space-y-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                  <div className="flex items-center justify-between gap-2">
                    <h4 className="text-sm font-medium">Preview saved data source</h4>
                    <button className="p-2" aria-label="Close preview" onClick={() => setPreviewSourceId(null)}><FiX size={16} /></button>
                  </div>
                  <p className="text-xs text-gray-500">
                    This explicitly queries the enabled, saved source and returns a count only.
                    {src.source_type === 'postgresql'
                      ? ' PostgreSQL checks the first configured table and up to ten matching IP or text columns.'
                      : ' Elasticsearch searches the saved index pattern using its default searchable fields; this does not validate field mappings.'}
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <label className="flex-1 min-w-[12rem] text-sm">Search term or IP address
                      <input className={`${inputCls} mt-1`} maxLength={200} value={previewQuery} onChange={(event) => setPreviewQuery(event.target.value)} />
                    </label>
                    <button className={`${btnSecondary} self-end`} disabled={previewLoading || !previewQuery.trim()} onClick={() => handlePreview(src.id)}>
                      {previewLoading ? 'Querying…' : 'Run preview'}
                    </button>
                  </div>
                  {previewResult?.sourceId === src.id && previewResult.query === previewQuery && (
                    previewResult.error
                      ? <p role="alert" className="text-sm text-red-500">{previewResult.error}</p>
                      : <p role="status" className="text-sm">{previewResult.result.status === 'limited' ? `At least ${previewResult.result.count}` : previewResult.result.count} matches. A count does not establish full data coverage.</p>
                  )}
                </div>
              )}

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
                            <td className={`px-3 py-1.5 text-right ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{item.docs_count == null ? '—' : item.docs_count.toLocaleString()}</td>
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
          )})}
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
              Lower values are considered first; relevance scoring can reorder results.
            </p>
          </div>
          <p className="text-xs text-gray-500 mt-1">AI Tools can send query results to the configured AI provider. Enable only for approved data.</p>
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
          <div className="flex flex-wrap gap-4">
            {[
              { key: 'search', label: 'Search', hint: 'Include in global search results' },
              { key: 'contextual_suggestions', label: 'Contextual Suggestions', hint: 'Feed into investigation form autocompletion' },
              { key: 'ai_tools', label: 'AI Tools', hint: 'Allow AI agent to query this source' },
              { key: 'security_onion', label: 'Security Onion', hint: 'This source is a Security Onion grid. Enables the Security Onion panel on investigations (read-only alert and Zeek lookups).' },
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

        {host && (
          <div className={`flex items-center justify-between gap-3 p-3 rounded border ${isDarkMode ? 'bg-amber-500/10 border-amber-500/30 text-amber-200' : 'bg-amber-50 border-amber-200 text-amber-900'}`}>
            <span className="text-sm">
              {targetEvaluation.isFetching ? 'Checking target policy…' :
                targetEvaluation.isError ? 'Target policy could not be checked. Retry before relying on its status.' :
                  targetEvaluation.data?.trusted ? `At the last check, this target matched: ${(targetEvaluation.data.match || []).map(rule => `${rule.target_kind} ${rule.target_value}`).join(', ') || 'an enabled approval'}. Policy can change.` :
                    targetEvaluation.data ? 'Target does not match an enabled approval.' :
                      'Check whether this target matches an approved hostname, address, or CIDR.'}
            </span>
            <div className="flex flex-wrap gap-2">
              <button type="button" className={btnSecondary} disabled={targetEvaluation.isFetching} onClick={() => targetEvaluation.refetch()}>Check approval</button>
              {targetEvaluation.data?.trusted === false && <button className={btnSecondary} onClick={approveCurrentTarget}>Approve target</button>}
            </div>
          </div>
        )}

        {/* Test result */}
        {currentTestResult && (
          <div className={`p-3 rounded-lg text-sm flex items-start gap-2 ${
            currentTestResult.ok
              ? 'bg-green-500/10 text-green-400 border border-green-500/20'
              : 'bg-red-500/10 text-red-400 border border-red-500/20'
          }`}>
            {currentTestResult.ok ? <FiCheck size={18} className="mt-0.5 flex-shrink-0" /> : <FiX size={18} className="mt-0.5 flex-shrink-0" />}
            <div>
              {currentTestResult.ok ? (
                <>
                  <p className="font-medium">Connection Successful</p>
                  {currentTestResult.cluster_name && <p>Cluster: {currentTestResult.cluster_name}</p>}
                  {currentTestResult.version && <p>Version: {currentTestResult.version}</p>}
                  {currentTestResult.database && <p>Database: {currentTestResult.database}</p>}
                  <p>This verifies connectivity, not data availability or mapping correctness.</p>
                </>
              ) : (
                <>
                  <p className="font-medium">Connection Failed</p>
                  <p>{currentTestResult.error}</p>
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
          <button onClick={async () => { if (await confirmDiscard()) resetForm() }} className={btnSecondary}>
            Cancel
          </button>
          {isDirty && <span className={`text-xs ${isDarkMode ? 'text-amber-400' : 'text-amber-600'}`}>Unsaved changes</span>}
        </div>
      </div>
    )
  }
}
