import { useState, useEffect, useMemo, useCallback, useRef } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useSearchParams, useNavigate } from 'react-router-dom'
import { 
  FiShield, FiPlus, FiSearch, FiFilter, FiTrash2, FiEdit2, FiEye, FiX, 
  FiDownload, FiUpload, FiMessageSquare, FiLink, FiGitBranch, FiClock,
  FiTag, FiFileText, FiChevronUp, FiChevronDown, FiAlertTriangle, FiLayers,
  FiBarChart2, FiExternalLink, FiCopy, FiSave,
  FiRefreshCw, FiPaperclip, FiDatabase, FiGlobe, FiCpu, FiShare2,
  FiTrendingUp, FiTrendingDown, FiMinus, FiCheckSquare, FiCheckCircle
} from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import { useAIFeature } from '../../contexts/AIFeatureContext'
import toast from 'react-hot-toast'
import { useConfirm } from '../../hooks/useConfirm'
import ResponsiveTable from '../common/ResponsiveTable'
import api, { getSecurityRule, getRuleRepositories, createRuleRepository, updateRuleRepository, deleteRuleRepository, syncRuleRepository, previewRepositoryRules, deleteRuleCorrelation, bulkDeleteRules, deleteAllRules, getRuleDuplicates, mergeRuleDuplicates, getSyncHistory, bulkAutoMitre, getRuleInvestigationFeedback, getRuleFpStats, addRuleFeedback, getBulkRuleAudit, getMitreTechniqueMap, getRuleTuningCandidates } from '../../api/client'
import { RuleAIToolbar, RuleGeneratorPanel, AutoMitreButton, RuleValidateButton, RuleChatPanel } from './RuleAIAssistant'
import { DiffView } from '../../utils/textDiff'

// Rule type configurations
const RULE_TYPES = {
  elastic: { label: 'Elastic', color: '#00BCD4', bgColor: 'bg-cyan-500/20', textColor: 'text-cyan-400' },
  suricata: { label: 'Suricata', color: '#4CAF50', bgColor: 'bg-green-500/20', textColor: 'text-green-400' },
  sigma: { label: 'Sigma', color: '#FF9800', bgColor: 'bg-teal-500/20', textColor: 'text-teal-400' },
  yara: { label: 'YARA', color: '#F44336', bgColor: 'bg-red-500/20', textColor: 'text-red-400' },
  splunk: { label: 'Splunk', color: '#9C27B0', bgColor: 'bg-purple-500/20', textColor: 'text-purple-400' }
}

const SEVERITIES = ['critical', 'high', 'medium', 'low']
const STATUSES = ['active', 'testing', 'deprecated', 'disabled']
const SOURCES = ['internal', 'community', 'vendor']
const NOTE_TYPES = ['general', 'tuning', 'false_positive', 'enhancement', 'deployment']

// Common MITRE ATT&CK techniques (abbreviated list)
const MITRE_TECHNIQUES = [
  'T1003', 'T1055', 'T1059', 'T1071', 'T1078', 'T1082', 'T1083', 'T1105', 'T1110', 'T1112',
  'T1136', 'T1190', 'T1204', 'T1218', 'T1486', 'T1489', 'T1543', 'T1547', 'T1548', 'T1552',
  'T1555', 'T1566', 'T1569', 'T1574', 'T1583', 'T1589', 'T1595', 'T1598', 'T1608', 'T1614'
]

// Severity badge component
export function SeverityBadge({ severity }) {
  const colors = {
    critical: 'bg-red-600 text-white',
    high: 'bg-teal-500 text-white',
    medium: 'bg-yellow-500 text-black',
    low: 'bg-blue-500 text-white'
  }
  
  return (
    <span className={`px-2 py-0.5 rounded text-xs font-medium ${colors[severity] || 'bg-gray-500 text-white'}`}>
      {severity?.toUpperCase() || 'N/A'}
    </span>
  )
}

// Status badge component
function StatusBadge({ status }) {
  const { isDarkMode } = useTheme()
  const colors = {
    active: 'bg-green-500/20 text-green-400 border-green-500/30',
    testing: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
    deprecated: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
    disabled: 'bg-red-500/20 text-red-400 border-red-500/30'
  }
  
  return (
    <span className={`px-2 py-0.5 rounded border text-xs font-medium ${colors[status] || 'bg-gray-500/20 text-gray-400 border-gray-500/30'}`}>
      {status}
    </span>
  )
}

// Rule type badge
export function RuleTypeBadge({ type }) {
  const config = RULE_TYPES[type] || { label: type, bgColor: 'bg-gray-500/20', textColor: 'text-gray-400' }
  
  return (
    <span className={`px-2 py-0.5 rounded ${config.bgColor} ${config.textColor} text-xs font-medium`}>
      {config.label}
    </span>
  )
}

// Analytics Summary Cards
function AnalyticsSummary({ analytics }) {
  const { isDarkMode } = useTheme()
  
  if (!analytics) return null
  
  return (
    <div className="grid grid-cols-2 md:grid-cols-5 gap-4 mb-6">
      <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
        <div className="flex items-center gap-2 mb-2">
          <FiShield className="text-teal-500" size={20} />
          <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Total Rules</span>
        </div>
        <p className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
          {analytics.total_rules || 0}
        </p>
      </div>
      
      {Object.entries(RULE_TYPES).slice(0, 4).map(([type, config]) => {
        const count = analytics.by_type?.find(t => t.rule_type === type)?.count || 0
        return (
          <div key={type} className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
            <div className="flex items-center gap-2 mb-2">
              <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{config.label}</span>
            </div>
            <p className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              {count}
            </p>
          </div>
        )
      })}
    </div>
  )
}

// Repository Manager Modal
function RepositoryManager({ isOpen, onClose }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const [showAddForm, setShowAddForm] = useState(false)
  const [editingRepo, setEditingRepo] = useState(null)
  const [syncingRepoId, setSyncingRepoId] = useState(null)
  const [previewData, setPreviewData] = useState(null)
  const [isSaving, setIsSaving] = useState(false)
  const [isPreviewing, setIsPreviewing] = useState(false)
  const [syncHistoryRepoId, setSyncHistoryRepoId] = useState(null)
  const [syncHistory, setSyncHistory] = useState([])
  const [loadingSyncHistory, setLoadingSyncHistory] = useState(false)
  const [formData, setFormData] = useState({
    name: '',
    url: '',
    repo_type: 'github',
    branch: 'main',
    rule_type: '',
    path_filter: '',
    enabled: true,
    auto_sync: false,
    sync_interval_hours: 24,
    auth_token: ''
  })
  
  // Fetch repositories
  const { data: repositories = [], isLoading, refetch } = useQuery({
    queryKey: ['ruleRepositories'],
    queryFn: getRuleRepositories,
    enabled: isOpen
  })
  
  const resetForm = () => {
    setFormData({
      name: '',
      url: '',
      repo_type: 'github',
      branch: 'main',
      rule_type: '',
      path_filter: '',
      enabled: true,
      auto_sync: false,
      sync_interval_hours: 24,
      auth_token: ''
    })
    setEditingRepo(null)
    setPreviewData(null)
  }
  
  const handleAdd = () => {
    resetForm()
    setShowAddForm(true)
  }
  
  const handleEdit = (repo) => {
    setFormData({
      name: repo.name,
      url: repo.url,
      repo_type: repo.repo_type || 'github',
      branch: repo.branch || 'main',
      rule_type: repo.rule_type || '',
      path_filter: repo.path_filter || '',
      enabled: repo.enabled !== false,
      auto_sync: repo.auto_sync || false,
      sync_interval_hours: repo.sync_interval_hours || 24,
      auth_token: ''
    })
    setEditingRepo(repo)
    setShowAddForm(true)
  }
  
  const handleSave = async () => {
    if (!formData.name || !formData.url) {
      toast.error('Name and URL are required')
      return
    }
    
    // Basic URL format validation
    try {
      new URL(formData.url)
    } catch {
      toast.error('Please enter a valid URL (e.g., https://github.com/...)')
      return
    }
    
    setIsSaving(true)
    try {
      const dataToSave = { ...formData }
      if (!dataToSave.rule_type) delete dataToSave.rule_type
      if (!dataToSave.path_filter) delete dataToSave.path_filter
      if (!dataToSave.auth_token) delete dataToSave.auth_token
      
      if (editingRepo) {
        await updateRuleRepository(editingRepo.id, dataToSave)
        toast.success('Repository updated')
      } else {
        await createRuleRepository(dataToSave)
        toast.success('Repository added')
      }
      
      refetch()
      setShowAddForm(false)
      resetForm()
    } catch (err) {
      const detail = err?.response?.data?.detail || err.message || 'Failed to save repository'
      toast.error(detail)
    } finally {
      setIsSaving(false)
    }
  }
  
  const handleDelete = async (repo) => {
    const deleteRules = confirm(
      `Delete repository "${repo.name}"?\n\nClick OK to delete just the repository.\nTo also delete all imported rules, type 'yes' below.`
    )
    if (!deleteRules && deleteRules !== false) return
    if (deleteRules === false) return
    
    // Ask if they also want to delete rules
    const alsoDeleteRules = confirm(
      `Also delete all rules that were imported from "${repo.name}"?\n\nOK = Delete repository AND its rules\nCancel = Delete repository only`
    )
    
    try {
      const result = await deleteRuleRepository(repo.id, alsoDeleteRules)
      const rulesMsg = result.rules_deleted > 0 ? ` (${result.rules_deleted} rules also removed)` : ''
      toast.success(`Repository deleted${rulesMsg}`)
      queryClient.invalidateQueries({ queryKey: ['securityRules'] })
      queryClient.invalidateQueries({ queryKey: ['securityRulesAnalytics'] })
      refetch()
    } catch (err) {
      const detail = err?.response?.data?.detail || err.message || 'Failed to delete repository'
      toast.error(detail)
    }
  }
  
  const handleSync = async (repo) => {
    setSyncingRepoId(repo.id)
    try {
      const result = await syncRuleRepository(repo.id)
      const parts = []
      if (result.rules_new > 0) parts.push(`${result.rules_new} new`)
      if (result.rules_updated > 0) parts.push(`${result.rules_updated} updated`)
      if (parts.length === 0) parts.push('no changes')
      const skipped = result.rules_skipped > 0 ? `, ${result.rules_skipped} skipped` : ''
      toast.success(`Synced ${repo.name}: ${parts.join(', ')}${skipped} (${result.rules_imported} total imported)`)
      queryClient.invalidateQueries({ queryKey: ['securityRules'] })
      queryClient.invalidateQueries({ queryKey: ['securityRulesAnalytics'] })
      refetch()
    } catch (err) {
      const detail = err?.response?.data?.detail || err.message || 'Sync failed'
      toast.error(detail)
    } finally {
      setSyncingRepoId(null)
    }
  }
  
  const handleViewSyncHistory = async (repoId) => {
    if (syncHistoryRepoId === repoId) {
      setSyncHistoryRepoId(null)
      setSyncHistory([])
      return
    }
    setSyncHistoryRepoId(repoId)
    setLoadingSyncHistory(true)
    try {
      const history = await getSyncHistory(repoId, 10)
      setSyncHistory(history)
    } catch (err) {
      toast.error('Failed to load sync history')
      setSyncHistory([])
    } finally {
      setLoadingSyncHistory(false)
    }
  }
  
  const handlePreview = async () => {
    if (!formData.url) {
      toast.error('Enter a repository URL to preview')
      return
    }
    
    try {
      new URL(formData.url)
    } catch {
      toast.error('Please enter a valid URL')
      return
    }
    
    setIsPreviewing(true)
    try {
      const data = await previewRepositoryRules(
        formData.url,
        formData.branch,
        formData.path_filter,
        formData.rule_type || null,
        formData.auth_token || null,
        formData.repo_type
      )
      setPreviewData(data)
    } catch (err) {
      toast.error(err.message || 'Failed to preview repository')
    } finally {
      setIsPreviewing(false)
    }
  }
  
  if (!isOpen) return null
  
  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4">
      <div className={`w-full max-w-4xl max-h-[90vh] overflow-hidden rounded-xl ${isDarkMode ? 'bg-[#0a0a0a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
        {/* Header */}
        <div className={`p-4 border-b flex items-center justify-between ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div className="flex items-center gap-3">
            <FiDatabase className="text-teal-500" size={24} />
            <h2 className={`text-xl font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Rule Repositories
            </h2>
          </div>
          <button onClick={onClose} className={`p-2 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-100'}`}>
            <FiX size={20} />
          </button>
        </div>
        
        {/* Content */}
        <div className="p-4 overflow-y-auto" style={{ maxHeight: 'calc(90vh - 120px)' }}>
          {showAddForm ? (
            <div className="space-y-4">
              <div className="flex items-center justify-between mb-4">
                <h3 className={`text-lg font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  {editingRepo ? 'Edit Repository' : 'Add Repository'}
                </h3>
                <button
                  onClick={() => { setShowAddForm(false); resetForm() }}
                  className={`text-sm ${isDarkMode ? 'text-gray-400 hover:text-white' : 'text-gray-600 hover:text-gray-900'}`}
                >
                  Back to list
                </button>
              </div>
              
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    Repository Name *
                  </label>
                  <input
                    type="text"
                    value={formData.name}
                    onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                    placeholder="e.g., Sigma Rules Community"
                    className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300'}`}
                  />
                </div>
                
                <div>
                  <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    Repository Type
                  </label>
                  <select
                    value={formData.repo_type}
                    onChange={(e) => setFormData({ ...formData, repo_type: e.target.value })}
                    className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300'}`}
                  >
                    <option value="github">GitHub</option>
                    <option value="url">URL (Archive / Direct)</option>
                  </select>
                </div>
                
                <div className="col-span-2">
                  <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    Repository URL *
                  </label>
                  <input
                    type="text"
                    value={formData.url}
                    onChange={(e) => setFormData({ ...formData, url: e.target.value })}
                    placeholder={formData.repo_type === 'url' ? 'https://rules.emergingthreats.net/open/suricata-5.0.0/emerging.rules.tar.gz' : 'https://github.com/SigmaHQ/sigma'}
                    className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300'}`}
                  />
                  {formData.repo_type === 'url' && (
                    <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                      Direct URL to a rule file or archive (.tar.gz, .zip). Supports Emerging Threats, custom feeds, and other rule sources.
                    </p>
                  )}
                </div>
                
                <div>
                  <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    Branch
                  </label>
                  <input
                    type="text"
                    value={formData.branch}
                    onChange={(e) => setFormData({ ...formData, branch: e.target.value })}
                    placeholder="main"
                    disabled={formData.repo_type === 'url'}
                    className={`w-full px-3 py-2 rounded-lg border ${formData.repo_type === 'url' ? 'opacity-50 cursor-not-allowed' : ''} ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300'}`}
                  />
                </div>
                
                <div>
                  <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    Rule Type Filter
                  </label>
                  <select
                    value={formData.rule_type}
                    onChange={(e) => setFormData({ ...formData, rule_type: e.target.value })}
                    className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300'}`}
                  >
                    <option value="">Auto-detect</option>
                    {Object.entries(RULE_TYPES).map(([value, config]) => (
                      <option key={value} value={value}>{config.label}</option>
                    ))}
                  </select>
                </div>
                
                <div className="col-span-2">
                  <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    Path Filter (optional)
                  </label>
                  <input
                    type="text"
                    value={formData.path_filter}
                    onChange={(e) => setFormData({ ...formData, path_filter: e.target.value })}
                    placeholder="e.g., rules/windows or rules/network"
                    className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300'}`}
                  />
                  <p className={`text-xs mt-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                    Only import rules from this path within the repository
                  </p>
                </div>
                
                <div className="col-span-2">
                  <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    Authentication Token (optional)
                  </label>
                  <input
                    type="password"
                    value={formData.auth_token}
                    onChange={(e) => setFormData({ ...formData, auth_token: e.target.value })}
                    placeholder={editingRepo?.has_auth_token ? 'Token saved — enter new value to replace' : 'GitHub Personal Access Token or Bearer Token for authenticated sources'}
                    className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300'}`}
                  />
                  {editingRepo?.has_auth_token && !formData.auth_token && (
                    <p className="text-xs mt-1 text-teal-500 flex items-center gap-1">
                      <FiShield size={12} /> Authentication token is configured. Leave blank to keep current token.
                    </p>
                  )}
                </div>
                
                <div className="col-span-2 flex items-center gap-6">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={formData.enabled}
                      onChange={(e) => setFormData({ ...formData, enabled: e.target.checked })}
                      className="rounded"
                    />
                    <span className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Enabled</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={formData.auto_sync}
                      onChange={(e) => setFormData({ ...formData, auto_sync: e.target.checked })}
                      className="rounded"
                    />
                    <span className={`text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Auto-sync</span>
                  </label>
                  {formData.auto_sync && (
                    <div className="flex items-center gap-2">
                      <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Every</span>
                      <input
                        type="number"
                        min="1"
                        max="720"
                        value={formData.sync_interval_hours}
                        onChange={(e) => setFormData({ ...formData, sync_interval_hours: Math.max(1, Math.min(720, parseInt(e.target.value) || 24)) })}
                        className={`w-20 px-2 py-1 rounded border text-sm ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300'}`}
                      />
                      <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>hours</span>
                    </div>
                  )}
                </div>
              </div>
              
              {/* Preview Button */}
              <div className="flex gap-2 mt-4">
                <button
                  onClick={handlePreview}
                  disabled={isPreviewing}
                  className={`px-4 py-2 rounded-lg border flex items-center gap-2 ${isPreviewing ? 'opacity-50 cursor-not-allowed' : ''} ${isDarkMode ? 'border-[#2a2a2a] text-gray-300 hover:bg-[#1a1a1a]' : 'border-gray-300 text-gray-700 hover:bg-gray-50'}`}
                >
                  {isPreviewing ? <FiRefreshCw size={16} className="animate-spin" /> : <FiEye size={16} />}
                  {isPreviewing ? 'Previewing...' : 'Preview Rules'}
                </button>
              </div>
              
              {/* Preview Results */}
              {previewData && (
                <div className={`mt-4 p-4 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
                  <h4 className={`font-medium mb-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    Preview: {previewData.rules_found} rule files found
                    {previewData.preview_truncated && (
                      <span className={`text-xs font-normal ml-2 ${isDarkMode ? 'text-yellow-400' : 'text-yellow-600'}`}>
                        (showing first {previewData.preview?.length} of {previewData.rules_found})
                      </span>
                    )}
                  </h4>
                  <div className="max-h-48 overflow-y-auto">
                    {previewData.preview?.map((file, idx) => (
                      <div key={idx} className={`text-sm py-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                        <FiFileText size={12} className="inline mr-1" /> {file.path}
                      </div>
                    ))}
                  </div>
                </div>
              )}
              
              {/* Save Button */}
              <div className={`flex gap-2 justify-end mt-6 pt-4 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                <button
                  onClick={() => { setShowAddForm(false); resetForm() }}
                  disabled={isSaving}
                  className={`px-4 py-2 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 text-gray-700'}`}
                >
                  Cancel
                </button>
                <button
                  onClick={handleSave}
                  disabled={isSaving}
                  className={`px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600 flex items-center gap-2 ${isSaving ? 'opacity-50 cursor-not-allowed' : ''}`}
                >
                  {isSaving ? <FiRefreshCw size={16} className="animate-spin" /> : <FiSave size={16} />}
                  {isSaving ? 'Saving...' : `${editingRepo ? 'Update' : 'Add'} Repository`}
                </button>
              </div>
            </div>
          ) : (
            <>
              {/* Add Button */}
              <div className="flex justify-end mb-4">
                {user?.is_admin && (
                <button
                  onClick={handleAdd}
                  className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600 flex items-center gap-2"
                >
                  <FiPlus size={16} />
                  Add Repository
                </button>
                )}
              </div>
              
              {/* Repository List */}
              {isLoading ? (
                <div className="text-center py-8">
                  <FiRefreshCw className="animate-spin mx-auto mb-2" size={24} />
                  <p className={isDarkMode ? 'text-gray-400' : 'text-gray-600'}>Loading repositories...</p>
                </div>
              ) : repositories.length === 0 ? (
                <div className={`text-center py-12 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                  <FiDatabase size={48} className="mx-auto mb-4 opacity-50" />
                  <p className="text-lg mb-2">No repositories configured</p>
                  <p className="text-sm">Add a rule repository to import detection rules from GitHub or other sources.</p>
                </div>
              ) : (
                <div className="space-y-3">
                  {repositories.map(repo => (
                    <div
                      key={repo.id}
                      className={`p-4 rounded-lg border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}
                    >
                      <div className="flex items-start justify-between">
                        <div className="flex-1">
                          <div className="flex items-center gap-2 mb-1">
                            <FiGlobe size={16} className="text-teal-500" />
                            <h4 className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                              {repo.name}
                            </h4>
                            {!repo.enabled && (
                              <span className="px-2 py-0.5 text-xs rounded bg-gray-500/20 text-gray-400">Disabled</span>
                            )}
                            {repo.auto_sync && (
                              <span className="px-2 py-0.5 text-xs rounded bg-teal-500/20 text-teal-400">Auto-sync</span>
                            )}
                            {repo.has_auth_token && (
                              <span className="px-2 py-0.5 text-xs rounded bg-blue-500/20 text-blue-400" title="Authenticated">
                                <FiShield size={10} className="inline" /> Auth
                              </span>
                            )}
                            {repo.rule_type && (
                              <RuleTypeBadge type={repo.rule_type} />
                            )}
                          </div>
                          <a
                            href={repo.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className={`text-sm flex items-center gap-1 hover:underline ${isDarkMode ? 'text-blue-400' : 'text-blue-600'}`}
                          >
                            {repo.url}
                            <FiExternalLink size={12} />
                          </a>
                          <div className={`flex items-center gap-4 mt-2 text-xs flex-wrap ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                            <span>Branch: {repo.branch || 'main'}</span>
                            {repo.path_filter && <span>Path: {repo.path_filter}</span>}
                            {repo.auto_sync && <span>Interval: {repo.sync_interval_hours || 24}h</span>}
                            {repo.last_sync_at && (
                              <span>
                                Last sync: {new Date(repo.last_sync_at).toLocaleDateString()} 
                                ({repo.last_sync_rules_count} rules)
                              </span>
                            )}
                            {repo.last_sync_status && repo.last_sync_status.startsWith('error') && (
                              <span className="text-red-400 font-medium" title={repo.last_sync_status}>
                                Sync failed
                              </span>
                            )}
                            {repo.last_sync_status === 'success' && (
                              <span className="text-green-400">Synced</span>
                            )}
                            {repo.last_sync_status === 'no_rules_found' && (
                              <span className="text-yellow-400">No rules found</span>
                            )}
                          </div>
                        </div>
                        
                        <div className="flex items-center gap-1">
                          <button
                            onClick={() => handleViewSyncHistory(repo.id)}
                            className={`p-2 rounded-lg ${isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-500 hover:bg-gray-200'} ${syncHistoryRepoId === repo.id ? (isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200') : ''}`}
                            title="Sync history"
                          >
                            <FiClock size={16} />
                          </button>
                          {user?.is_admin && <button
                            onClick={() => handleSync(repo)}
                            disabled={syncingRepoId === repo.id}
                            className={`p-2 rounded-lg ${isDarkMode ? 'text-teal-400 hover:bg-[#2a2a2a]' : 'text-teal-600 hover:bg-gray-200'} ${syncingRepoId === repo.id ? 'opacity-50' : ''}`}
                            title="Sync rules"
                          >
                            <FiRefreshCw size={16} className={syncingRepoId === repo.id ? 'animate-spin' : ''} />
                          </button>}
                          {user?.is_admin && (
                          <>
                          <button
                            onClick={() => handleEdit(repo)}
                            className={`p-2 rounded-lg ${isDarkMode ? 'text-gray-300 hover:bg-[#2a2a2a]' : 'text-gray-600 hover:bg-gray-200'}`}
                            title="Edit"
                          >
                            <FiEdit2 size={16} />
                          </button>
                          <button
                            onClick={() => handleDelete(repo)}
                            className={`p-2 rounded-lg text-red-500 ${isDarkMode ? 'hover:bg-red-500/10' : 'hover:bg-red-50'}`}
                            title="Delete"
                          >
                            <FiTrash2 size={16} />
                          </button>
                          </>
                          )}
                        </div>
                      </div>
                      
                      {/* Sync History Panel */}
                      {syncHistoryRepoId === repo.id && (
                        <div className={`mt-3 pt-3 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                          <h5 className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                            Sync History
                          </h5>
                          {loadingSyncHistory ? (
                            <div className="flex items-center gap-2 py-2">
                              <FiRefreshCw size={14} className="animate-spin" />
                              <span className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Loading...</span>
                            </div>
                          ) : syncHistory.length === 0 ? (
                            <p className={`text-xs py-2 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No sync history available</p>
                          ) : (
                            <div className="space-y-1 max-h-48 overflow-y-auto">
                              {syncHistory.map((entry, idx) => (
                                <div key={idx} className={`flex items-center justify-between text-xs py-1.5 px-2 rounded ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-white'}`}>
                                  <div className="flex items-center gap-3">
                                    <span className={entry.sync_status === 'success' ? 'text-green-400' : entry.sync_status === 'error' ? 'text-red-400' : 'text-yellow-400'}>
                                      {entry.sync_status === 'success' ? 'Success' : entry.sync_status === 'error' ? 'Failed' : entry.sync_status}
                                    </span>
                                    {entry.rules_new > 0 && <span className="text-teal-400">{entry.rules_new} new</span>}
                                    {entry.rules_updated > 0 && <span className="text-blue-400">{entry.rules_updated} updated</span>}
                                    {entry.rules_skipped > 0 && <span className={isDarkMode ? 'text-gray-500' : 'text-gray-400'}>{entry.rules_skipped} skipped</span>}
                                    {entry.triggered_by && <span className={isDarkMode ? 'text-gray-600' : 'text-gray-400'}>({entry.triggered_by})</span>}
                                  </div>
                                  <span className={isDarkMode ? 'text-gray-600' : 'text-gray-400'}>
                                    {entry.started_at ? new Date(entry.started_at).toLocaleString() : ''}
                                  </span>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  )
}

// Rule Editor Modal
function RuleEditorModal({ rule, isOpen, onClose, onSave, isNew = false }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const [formData, setFormData] = useState({
    name: '',
    rule_type: 'sigma',
    rule_content: '',
    severity: 'medium',
    status: 'testing',
    description: '',
    mitre_tactics: [],
    mitre_techniques: [],
    tags: [],
    version: '1.0',
    source: 'internal',
    false_positive_rate: 'unknown',
    data_sources: [],
    platforms: [],
    references: [],
    change_summary: ''
  })
  const [tagInput, setTagInput] = useState('')
  const [mitreInput, setMitreInput] = useState('')
  const [refInput, setRefInput] = useState('')
  const [dataSourceInput, setDataSourceInput] = useState('')
  const [platformInput, setPlatformInput] = useState('')
  const [tacticInput, setTacticInput] = useState('')
  
  useEffect(() => {
    if (rule && !isNew) {
      setFormData({
        name: rule.name || '',
        rule_type: rule.rule_type || 'sigma',
        rule_content: rule.rule_content || '',
        severity: rule.severity || 'medium',
        status: rule.status || 'testing',
        description: rule.description || '',
        mitre_tactics: rule.mitre_tactics || [],
        mitre_techniques: rule.mitre_techniques || [],
        tags: rule.tags || [],
        version: rule.version || '1.0',
        source: rule.source || 'internal',
        false_positive_rate: rule.false_positive_rate || 'unknown',
        data_sources: rule.data_sources || [],
        platforms: rule.platforms || [],
        references: rule.references || [],
        change_summary: ''
      })
    } else if (isNew) {
      setFormData({
        name: '',
        rule_type: 'sigma',
        rule_content: '',
        severity: 'medium',
        status: 'testing',
        description: '',
        mitre_tactics: [],
        mitre_techniques: [],
        tags: [],
        version: '1.0',
        source: 'internal',
        false_positive_rate: 'unknown',
        data_sources: [],
        platforms: [],
        references: [],
        change_summary: ''
      })
    }
  }, [rule, isNew])

  // Listen for AI-generated rule data
  useEffect(() => {
    const handler = (e) => {
      const g = e.detail
      if (!g) return
      setFormData(prev => ({
        ...prev,
        name: g.name || prev.name,
        rule_type: g.rule_type || prev.rule_type,
        rule_content: g.rule_content || prev.rule_content,
        description: g.description || prev.description,
        severity: g.severity || prev.severity,
        mitre_techniques: g.mitre_techniques?.length ? g.mitre_techniques : prev.mitre_techniques,
        mitre_tactics: g.mitre_tactics?.length ? g.mitre_tactics : prev.mitre_tactics,
        tags: g.tags?.length ? g.tags : prev.tags,
        data_sources: g.data_sources?.length ? g.data_sources : prev.data_sources,
        platforms: g.platforms?.length ? g.platforms : prev.platforms,
        references: g.references?.length ? g.references : prev.references,
        false_positive_rate: g.false_positive_rate || prev.false_positive_rate,
      }))
      toast.success('AI-generated rule loaded into editor')
    }
    window.addEventListener('ai-rule-generated', handler)
    return () => window.removeEventListener('ai-rule-generated', handler)
  }, [])

  const handleSubmit = (e) => {
    e.preventDefault()
    if (!formData.name.trim() || !formData.rule_content.trim()) {
      toast.error('Name and rule content are required')
      return
    }
    onSave(formData)
  }
  
  const addTag = () => {
    if (tagInput.trim() && !formData.tags.includes(tagInput.trim())) {
      setFormData(prev => ({ ...prev, tags: [...prev.tags, tagInput.trim()] }))
      setTagInput('')
    }
  }
  
  const removeTag = (tag) => {
    setFormData(prev => ({ ...prev, tags: prev.tags.filter(t => t !== tag) }))
  }
  
  const addMitre = () => {
    if (mitreInput.trim() && !formData.mitre_techniques.includes(mitreInput.trim())) {
      setFormData(prev => ({ ...prev, mitre_techniques: [...prev.mitre_techniques, mitreInput.trim().toUpperCase()] }))
      setMitreInput('')
    }
  }
  
  const removeMitre = (tech) => {
    setFormData(prev => ({ ...prev, mitre_techniques: prev.mitre_techniques.filter(t => t !== tech) }))
  }
  
  const addReference = () => {
    if (refInput.trim() && !formData.references.includes(refInput.trim())) {
      setFormData(prev => ({ ...prev, references: [...prev.references, refInput.trim()] }))
      setRefInput('')
    }
  }
  
  
  const addDataSource = () => {
    if (dataSourceInput.trim() && !formData.data_sources.includes(dataSourceInput.trim())) {
      setFormData(prev => ({ ...prev, data_sources: [...prev.data_sources, dataSourceInput.trim()] }))
      setDataSourceInput('')
    }
  }
  
  const removeDataSource = (ds) => {
    setFormData(prev => ({ ...prev, data_sources: prev.data_sources.filter(d => d !== ds) }))
  }
  
  const addPlatform = () => {
    if (platformInput.trim() && !formData.platforms.includes(platformInput.trim())) {
      setFormData(prev => ({ ...prev, platforms: [...prev.platforms, platformInput.trim()] }))
      setPlatformInput('')
    }
  }
  
  const removePlatform = (p) => {
    setFormData(prev => ({ ...prev, platforms: prev.platforms.filter(pl => pl !== p) }))
  }
  
  const addTactic = () => {
    if (tacticInput.trim() && !formData.mitre_tactics.includes(tacticInput.trim())) {
      setFormData(prev => ({ ...prev, mitre_tactics: [...prev.mitre_tactics, tacticInput.trim()] }))
      setTacticInput('')
    }
  }
  
  const removeTactic = (t) => {
    setFormData(prev => ({ ...prev, mitre_tactics: prev.mitre_tactics.filter(tac => tac !== t) }))
  }
  const removeReference = (ref) => {
    setFormData(prev => ({ ...prev, references: prev.references.filter(r => r !== ref) }))
  }
  
  if (!isOpen) return null
  
  return (
    <div className="fixed inset-0 bg-black/50 z-50 flex items-center justify-center p-4 overflow-y-auto">
      <div className={`w-full max-w-4xl max-h-[90vh] overflow-y-auto rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
        <div className={`sticky top-0 z-10 flex items-center justify-between p-4 border-b ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a]' : 'border-gray-200 bg-white'}`}>
          <h2 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            {isNew ? 'Create New Rule' : `Edit Rule: ${rule?.name}`}
          </h2>
          <button onClick={onClose} className={`p-2 rounded-lg hover:bg-opacity-80 ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-100'}`}>
            <FiX size={20} />
          </button>
        </div>
        
        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {/* Basic Info */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Rule Name *
              </label>
              <input
                type="text"
                value={formData.name}
                onChange={(e) => setFormData(prev => ({ ...prev, name: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
                placeholder="Enter rule name"
                required
              />
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Rule Type *
              </label>
              <select
                value={formData.rule_type}
                onChange={(e) => setFormData(prev => ({ ...prev, rule_type: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
              >
                {Object.entries(RULE_TYPES).map(([value, config]) => (
                  <option key={value} value={value}>{config.label}</option>
                ))}
              </select>
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Severity
              </label>
              <select
                value={formData.severity || ''}
                onChange={(e) => setFormData(prev => ({ ...prev, severity: e.target.value || null }))}
                className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
              >
                <option value="">Select severity</option>
                {SEVERITIES.map(s => (
                  <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>
                ))}
              </select>
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Status
              </label>
              <select
                value={formData.status}
                onChange={(e) => setFormData(prev => ({ ...prev, status: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
              >
                {STATUSES.map(s => (
                  <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>
                ))}
              </select>
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Source
              </label>
              <select
                value={formData.source}
                onChange={(e) => setFormData(prev => ({ ...prev, source: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
              >
                {SOURCES.map(s => (
                  <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>
                ))}
              </select>
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                False Positive Rate
              </label>
              <select
                value={formData.false_positive_rate || 'unknown'}
                onChange={(e) => setFormData(prev => ({ ...prev, false_positive_rate: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
              >
                <option value="unknown">Unknown</option>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
              </select>
            </div>
            
            <div>
              <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Version
              </label>
              <input
                type="text"
                value={formData.version}
                onChange={(e) => setFormData(prev => ({ ...prev, version: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
                placeholder="1.0"
              />
            </div>
          </div>
          
          {/* Description */}
          <div>
            <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              Description
            </label>
            <textarea
              value={formData.description}
              onChange={(e) => setFormData(prev => ({ ...prev, description: e.target.value }))}
              className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
              rows={3}
              placeholder="Describe what this rule detects..."
            />
          </div>
          
          {/* Rule Content */}
          <div>
            <div className="flex items-center justify-between mb-1">
              <label className={`block text-sm font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Rule Content *
              </label>
              <div className="flex items-center gap-2">
                <RuleValidateButton ruleContent={formData.rule_content} ruleType={formData.rule_type} />
                <AutoMitreButton
                  ruleContent={formData.rule_content}
                  ruleType={formData.rule_type}
                  ruleName={formData.name}
                  description={formData.description}
                  onApply={({ mitre_techniques, mitre_tactics }) => {
                    setFormData(prev => ({
                      ...prev,
                      mitre_techniques: [...new Set([...prev.mitre_techniques, ...mitre_techniques])],
                      mitre_tactics: [...new Set([...prev.mitre_tactics, ...mitre_tactics])],
                    }))
                    toast.success('MITRE mappings applied')
                  }}
                />
              </div>
            </div>
            <textarea
              value={formData.rule_content}
              onChange={(e) => setFormData(prev => ({ ...prev, rule_content: e.target.value }))}
              className={`w-full px-3 py-2 rounded-lg border font-mono text-sm ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-green-400' : 'bg-gray-50 border-gray-300 text-gray-900'}`}
              rows={12}
              placeholder={`Enter your ${RULE_TYPES[formData.rule_type]?.label || 'rule'} content here...`}
              required
            />
          </div>
          
          {/* MITRE Techniques */}
          <div>
            <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              MITRE ATT&CK Techniques
            </label>
            <div className="flex gap-2 mb-2">
              <input
                type="text"
                value={mitreInput}
                onChange={(e) => setMitreInput(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && (e.preventDefault(), addMitre())}
                className={`flex-1 px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
                placeholder="e.g., T1003"
                list="mitre-suggestions"
              />
              <datalist id="mitre-suggestions">
                {MITRE_TECHNIQUES.map(t => <option key={t} value={t} />)}
              </datalist>
              <button
                type="button"
                onClick={addMitre}
                className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600"
              >
                Add
              </button>
            </div>
            <div className="flex flex-wrap gap-2">
              {formData.mitre_techniques.map(tech => (
                <span key={tech} className="px-2 py-1 bg-blue-500/20 text-blue-400 rounded flex items-center gap-1 text-sm">
                  {tech}
                  <button type="button" onClick={() => removeMitre(tech)} className="hover:text-red-400">
                    <FiX size={14} />
                  </button>
                </span>
              ))}
            </div>
          </div>
          
          {/* Tags */}
          <div>
            <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              Tags
            </label>
            <div className="flex gap-2 mb-2">
              <input
                type="text"
                value={tagInput}
                onChange={(e) => setTagInput(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && (e.preventDefault(), addTag())}
                className={`flex-1 px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
                placeholder="Add a tag"
              />
              <button
                type="button"
                onClick={addTag}
                className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600"
              >
                Add
              </button>
            </div>
            <div className="flex flex-wrap gap-2">
              {formData.tags.map(tag => (
                <span key={tag} className="px-2 py-1 bg-teal-500/20 text-teal-400 rounded flex items-center gap-1 text-sm">
                  <FiTag size={12} />
                  {tag}
                  <button type="button" onClick={() => removeTag(tag)} className="hover:text-red-400">
                    <FiX size={14} />
                  </button>
                </span>
              ))}
            </div>
          </div>
          
          {/* MITRE ATT&CK Tactics */}
          <div>
            <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              MITRE ATT&CK Tactics
            </label>
            <div className="flex gap-2 mb-2">
              <input
                type="text"
                value={tacticInput}
                onChange={(e) => setTacticInput(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && (e.preventDefault(), addTactic())}
                className={`flex-1 px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
                placeholder="e.g., TA0001 - Initial Access"
              />
              <button
                type="button"
                onClick={addTactic}
                className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600"
              >
                Add
              </button>
            </div>
            <div className="flex flex-wrap gap-2">
              {formData.mitre_tactics.map(tactic => (
                <span key={tactic} className="px-2 py-1 bg-purple-500/20 text-purple-400 rounded flex items-center gap-1 text-sm">
                  {tactic}
                  <button type="button" onClick={() => removeTactic(tactic)} className="hover:text-red-400">
                    <FiX size={14} />
                  </button>
                </span>
              ))}
            </div>
          </div>
          
          {/* Data Sources */}
          <div>
            <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              Data Sources
            </label>
            <div className="flex gap-2 mb-2">
              <input
                type="text"
                value={dataSourceInput}
                onChange={(e) => setDataSourceInput(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && (e.preventDefault(), addDataSource())}
                className={`flex-1 px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
                placeholder="e.g., Windows Event Logs, Network Traffic"
              />
              <button
                type="button"
                onClick={addDataSource}
                className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600"
              >
                Add
              </button>
            </div>
            <div className="flex flex-wrap gap-2">
              {formData.data_sources.map(ds => (
                <span key={ds} className="px-2 py-1 bg-cyan-500/20 text-cyan-400 rounded flex items-center gap-1 text-sm">
                  <FiDatabase size={12} />
                  {ds}
                  <button type="button" onClick={() => removeDataSource(ds)} className="hover:text-red-400">
                    <FiX size={14} />
                  </button>
                </span>
              ))}
            </div>
          </div>
          
          {/* Platforms */}
          <div>
            <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              Platforms
            </label>
            <div className="flex gap-2 mb-2">
              <input
                type="text"
                value={platformInput}
                onChange={(e) => setPlatformInput(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && (e.preventDefault(), addPlatform())}
                className={`flex-1 px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
                placeholder="e.g., Windows, Linux, macOS"
              />
              <button
                type="button"
                onClick={addPlatform}
                className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600"
              >
                Add
              </button>
            </div>
            <div className="flex flex-wrap gap-2">
              {formData.platforms.map(p => (
                <span key={p} className="px-2 py-1 bg-green-500/20 text-green-400 rounded flex items-center gap-1 text-sm">
                  <FiGlobe size={12} />
                  {p}
                  <button type="button" onClick={() => removePlatform(p)} className="hover:text-red-400">
                    <FiX size={14} />
                  </button>
                </span>
              ))}
            </div>
          </div>
          
          {/* References */}
          <div>
            <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
              References
            </label>
            <div className="flex gap-2 mb-2">
              <input
                type="text"
                value={refInput}
                onChange={(e) => setRefInput(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && (e.preventDefault(), addReference())}
                className={`flex-1 px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
                placeholder="Add a reference URL"
              />
              <button
                type="button"
                onClick={addReference}
                className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600"
              >
                Add
              </button>
            </div>
            <div className="flex flex-col gap-1">
              {formData.references.map((ref, idx) => (
                <div key={idx} className="flex items-center gap-2 text-sm">
                  <FiExternalLink size={12} className="text-gray-400" />
                  <span className={`flex-1 truncate ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{ref}</span>
                  <button type="button" onClick={() => removeReference(ref)} className="text-red-400 hover:text-red-300">
                    <FiX size={14} />
                  </button>
                </div>
              ))}
            </div>
          </div>
          
          {/* Change Summary (for edits) */}
          {!isNew && (
            <div>
              <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Change Summary
              </label>
              <input
                type="text"
                value={formData.change_summary}
                onChange={(e) => setFormData(prev => ({ ...prev, change_summary: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
                placeholder="Briefly describe what you changed"
              />
            </div>
          )}
          
          {/* Actions */}
          <div className="flex justify-end gap-3 pt-4 border-t border-[#2a2a2a]">
            <button
              type="button"
              onClick={onClose}
              className={`px-4 py-2 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a] text-white hover:bg-[#3a3a3a]' : 'bg-gray-200 text-gray-900 hover:bg-gray-300'}`}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600 flex items-center gap-2"
            >
              <FiSave size={16} />
              {isNew ? 'Create Rule' : 'Save Changes'}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

// Rule Detail View Modal
export function RuleDetailModal({ rule, isOpen, onClose, onEdit, onRefresh }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [activeTab, setActiveTab] = useState('content')
  const [newNote, setNewNote] = useState('')
  const [noteType, setNoteType] = useState('general')
  const [showLinkModal, setShowLinkModal] = useState(false)
  const [showCorrelationModal, setShowCorrelationModal] = useState(false)
  const [linkInvestigationId, setLinkInvestigationId] = useState('')
  // D6: version diff selectors ('current' or a rule_version_history row id)
  const [diffVersionA, setDiffVersionA] = useState('current')
  const [diffVersionB, setDiffVersionB] = useState('current')
  const [linkType, setLinkType] = useState('related')
  const [linkNotes, setLinkNotes] = useState('')
  const [correlationRuleId, setCorrelationRuleId] = useState('')
  const [correlationType, setCorrelationType] = useState('related')
  const [correlationNotes, setCorrelationNotes] = useState('')
  const [correlationSearch, setCorrelationSearch] = useState('')
  const [debouncedCorrelationSearch, setDebouncedCorrelationSearch] = useState('')
  const [correlationMode, setCorrelationMode] = useState('search') // 'search' | 'suggestions'
  const [contentSearchTerm, setContentSearchTerm] = useState('')
  const [debouncedContentSearch, setDebouncedContentSearch] = useState('')
  
  // Debounce correlation search input
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedCorrelationSearch(correlationSearch), 300)
    return () => clearTimeout(timer)
  }, [correlationSearch])
  
  // Debounce content search for suggestions
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedContentSearch(contentSearchTerm), 400)
    return () => clearTimeout(timer)
  }, [contentSearchTerm])
  
  // Fetch available investigations for linking
  const { data: availableInvestigations = [] } = useQuery({
    queryKey: ['investigations-for-linking'],
    queryFn: () => api.get('/investigations').then(r => r.data?.investigations || r.data || []),
    enabled: showLinkModal
  })
  
  // Search rules for correlation modal (debounced search)
  const { data: searchedRules = [], isFetching: isSearchingRules } = useQuery({
    queryKey: ['rules-correlation-search', rule?.id, debouncedCorrelationSearch],
    queryFn: () => api.get('/rules', { params: { search: debouncedCorrelationSearch, limit: 30 } })
      .then(r => (r.data?.rules || r.data || []).filter(r => r.id !== rule?.id)),
    enabled: showCorrelationModal && debouncedCorrelationSearch.length >= 2
  })
  
  // Auto-suggestions: find similar rules
  const { data: suggestionsData, isFetching: isLoadingSuggestions, refetch: refetchSuggestions } = useQuery({
    queryKey: ['ruleSuggestions', rule?.id, debouncedContentSearch],
    queryFn: () => {
      const params = { limit: 20 }
      if (debouncedContentSearch) params.content_search = debouncedContentSearch
      return api.get(`/rules/${rule.id}/suggestions`, { params }).then(r => r.data)
    },
    enabled: !!rule?.id && isOpen && activeTab === 'correlations',
    staleTime: 60000 // cache suggestions for 1 minute
  })
  const suggestions = suggestionsData?.suggestions || []
  
  // Fetch notes
  const { data: notes = [], refetch: refetchNotes } = useQuery({
    queryKey: ['ruleNotes', rule?.id],
    queryFn: () => api.get(`/rules/${rule.id}/notes`).then(r => r.data),
    enabled: !!rule?.id && isOpen
  })
  
  // Fetch investigation links
  const { data: investigations = [], refetch: refetchInvestigations } = useQuery({
    queryKey: ['ruleInvestigations', rule?.id],
    queryFn: () => api.get(`/rules/${rule.id}/investigations`).then(r => r.data),
    enabled: !!rule?.id && isOpen
  })
  
  // Fetch correlations
  const { data: correlations = [], refetch: refetchCorrelations } = useQuery({
    queryKey: ['ruleCorrelations', rule?.id],
    queryFn: () => api.get(`/rules/${rule.id}/correlations`).then(r => r.data),
    enabled: !!rule?.id && isOpen
  })
  
  // Fetch version history
  const { data: history = [] } = useQuery({
    queryKey: ['ruleHistory', rule?.id],
    queryFn: () => api.get(`/rules/${rule.id}/history`).then(r => r.data),
    enabled: !!rule?.id && isOpen && activeTab === 'history'
  })
  
  // Fetch attachments
  const { data: attachments = [], refetch: refetchAttachments } = useQuery({
    queryKey: ['ruleAttachments', rule?.id],
    queryFn: () => api.get(`/rules/${rule.id}/attachments`).then(r => r.data),
    enabled: !!rule?.id && isOpen
  })

  // D3: real computed false-positive rate + trend (replaces the static low/medium/high label)
  const { data: fpStats } = useQuery({
    queryKey: ['ruleFpStats', rule?.id],
    queryFn: () => getRuleFpStats(rule.id),
    enabled: !!rule?.id && isOpen
  })
  
  // Add note mutation
  const addNoteMutation = useMutation({
    mutationFn: (noteData) => api.post(`/rules/${rule.id}/notes`, noteData),
    onSuccess: () => {
      refetchNotes()
      setNewNote('')
      toast.success('Note added')
    },
    onError: () => toast.error('Failed to add note')
  })

  // D3: record a true/false-positive feedback event, refreshes the computed fp-stats
  const addFeedbackMutation = useMutation({
    mutationFn: (eventType) => addRuleFeedback(rule.id, { event_type: eventType }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['ruleFpStats', rule.id] })
      toast.success('Feedback recorded')
    },
    onError: () => toast.error('Failed to record feedback')
  })
  
  // Delete note mutation
  const deleteNoteMutation = useMutation({
    mutationFn: (noteId) => api.delete(`/rule-notes/${noteId}`),
    onSuccess: () => {
      refetchNotes()
      toast.success('Note deleted')
    },
    onError: () => toast.error('Failed to delete note')
  })
  
  // Unlink investigation mutation
  const unlinkInvestigationMutation = useMutation({
    mutationFn: ({ ruleId, investigationId }) => api.delete(`/rules/${ruleId}/investigations/${investigationId}`),
    onSuccess: () => {
      refetchInvestigations()
      if (onRefresh) onRefresh()
      toast.success('Investigation unlinked')
    },
    onError: () => toast.error('Failed to unlink investigation')
  })
  
  // Delete correlation mutation
  const deleteCorrelationMutation = useMutation({
    mutationFn: (correlationId) => api.delete(`/rule-correlations/${correlationId}`),
    onSuccess: () => {
      refetchCorrelations()
      if (onRefresh) onRefresh()
      toast.success('Correlation removed')
    },
    onError: () => toast.error('Failed to remove correlation')
  })

  // Apply AI-suggested MITRE mappings directly from the read-only detail view
  // (previously required switching to Edit mode and re-running Auto-MITRE there)
  const applyMitreMutation = useMutation({
    mutationFn: ({ mitre_techniques, mitre_tactics }) => api.put(`/rules/${rule.id}`, {
      ...rule,
      mitre_techniques: [...new Set([...(rule.mitre_techniques || []), ...mitre_techniques])],
      mitre_tactics: [...new Set([...(rule.mitre_tactics || []), ...mitre_tactics])],
    }),
    onSuccess: () => {
      if (onRefresh) onRefresh()
      toast.success('MITRE mappings applied')
    },
    onError: () => toast.error('Failed to apply MITRE mappings')
  })
  
  const handleAddNote = () => {
    if (!newNote.trim()) return
    addNoteMutation.mutate({
      note: newNote,
      note_type: noteType,
      analyst: user?.name,
      analyst_id: user?.id
    })
  }
  
  const copyToClipboard = (text) => {
    navigator.clipboard.writeText(text)
    toast.success('Copied to clipboard')
  }
  
  if (!isOpen || !rule) return null
  
  const tabs = [
    { id: 'content', label: 'Rule Content', icon: FiFileText },
    { id: 'notes', label: `Notes (${notes.length})`, icon: FiMessageSquare },
    { id: 'investigations', label: `Investigations (${investigations.length})`, icon: FiLink },
    { id: 'correlations', label: `Related Rules (${correlations.length})`, icon: FiGitBranch },
    { id: 'history', label: 'Version History', icon: FiClock },
    { id: 'attachments', label: `Files (${attachments.length})`, icon: FiPaperclip }
  ]
  
  return (
    <div className="fixed inset-0 bg-black/50 z-50 flex items-center justify-center p-4 overflow-y-auto">
      <div className={`w-full max-w-5xl max-h-[90vh] overflow-hidden flex flex-col rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
        {/* Header */}
        <div className={`flex items-center justify-between p-4 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div className="flex items-center gap-3">
            <RuleTypeBadge type={rule.rule_type} />
            <div>
              <h2 className={`text-lg font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{rule.name}</h2>
              <div className="flex items-center gap-2 mt-1">
                <SeverityBadge severity={rule.severity} />
                <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>v{rule.version}</span>
                <span className={`px-2 py-0.5 rounded text-xs ${rule.status === 'active' ? 'bg-green-500/20 text-green-400' : rule.status === 'disabled' ? 'bg-red-500/20 text-red-400' : 'bg-yellow-500/20 text-yellow-400'}`}>
                  {rule.status}
                </span>
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button onClick={() => onEdit(rule)} className="p-2 text-gray-400 hover:text-teal-400"><FiEdit2 size={18} /></button>
            <button onClick={onClose} className="p-2 text-gray-400 hover:text-white"><FiX size={20} /></button>
          </div>
        </div>
        
        {/* Tab Navigation */}
        <div className={`flex gap-1 px-4 pt-2 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          {tabs.map(tab => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`flex items-center gap-2 px-3 py-2 text-sm rounded-t-lg transition-colors ${
                activeTab === tab.id
                  ? isDarkMode ? 'bg-[#2a2a2a] text-teal-400 border-b-2 border-teal-500' : 'bg-gray-100 text-teal-600 border-b-2 border-teal-500'
                  : isDarkMode ? 'text-gray-400 hover:text-white' : 'text-gray-600 hover:text-gray-900'
              }`}
            >
              <tab.icon size={14} />
              {tab.label}
            </button>
          ))}
        </div>
        
        {/* AI Toolbar */}
        <div className="px-4 pt-3">
          <RuleAIToolbar rule={rule} onApplyMitre={(mappings) => applyMitreMutation.mutate(mappings)} />
        </div>
        
        {/* Tab Content */}
        <div className="flex-1 overflow-y-auto p-4">
          {/* Content Tab */}
          {activeTab === 'content' && (
            <div className="space-y-4">
              {/* Metadata Grid */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div>
                  <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Rule Type</span>
                  <p className={isDarkMode ? 'text-white' : 'text-gray-900'}>{rule.rule_type}</p>
                </div>
                <div>
                  <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Author</span>
                  <p className={isDarkMode ? 'text-white' : 'text-gray-900'}>{rule.author || 'Unknown'}</p>
                </div>
                <div>
                  <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Created</span>
                  <p className={isDarkMode ? 'text-white' : 'text-gray-900'}>{rule.created_at ? new Date(rule.created_at).toLocaleDateString() : '-'}</p>
                </div>
                <div>
                  <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Updated</span>
                  <p className={isDarkMode ? 'text-white' : 'text-gray-900'}>{rule.updated_at ? new Date(rule.updated_at).toLocaleDateString() : '-'}</p>
                </div>
                <div>
                  <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>False Positive Rate</span>
                  {fpStats && fpStats.total_feedback_count > 0 ? (
                    <div className="flex items-center gap-1.5">
                      <p className={isDarkMode ? 'text-white' : 'text-gray-900'}>{fpStats.computed_fp_rate}%</p>
                      {(() => {
                        const recent = fpStats.trend?.last_30_days?.computed_fp_rate
                        const overall = fpStats.computed_fp_rate
                        if (recent === null || recent === undefined) return null
                        if (recent > overall) return <FiTrendingUp className="text-red-400" size={14} title="Trending up (last 30 days)" />
                        if (recent < overall) return <FiTrendingDown className="text-green-400" size={14} title="Trending down (last 30 days)" />
                        return <FiMinus className="text-gray-400" size={14} title="Stable" />
                      })()}
                      <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                        ({fpStats.total_feedback_count} feedback)
                      </span>
                    </div>
                  ) : (
                    <p className={isDarkMode ? 'text-gray-500' : 'text-gray-400'} title="Static estimate — no feedback recorded yet">
                      {rule.false_positive_rate || 'unknown'} <span className="text-xs">(static, no feedback yet)</span>
                    </p>
                  )}
                  <div className="flex items-center gap-1.5 mt-1.5">
                    <button
                      onClick={() => addFeedbackMutation.mutate('true_positive')}
                      disabled={addFeedbackMutation.isPending}
                      className="px-2 py-0.5 rounded text-xs bg-green-500/10 text-green-400 hover:bg-green-500/20 disabled:opacity-50"
                      title="Mark this rule's last detection as a true positive"
                    >
                      + True Positive
                    </button>
                    <button
                      onClick={() => addFeedbackMutation.mutate('false_positive')}
                      disabled={addFeedbackMutation.isPending}
                      className="px-2 py-0.5 rounded text-xs bg-red-500/10 text-red-400 hover:bg-red-500/20 disabled:opacity-50"
                      title="Mark this rule's last detection as a false positive"
                    >
                      + False Positive
                    </button>
                  </div>
                </div>
              </div>
              
              {/* Description */}
              {rule.description && (
                <div>
                  <h3 className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Description</h3>
                  <p className={isDarkMode ? 'text-gray-200' : 'text-gray-800'}>{rule.description}</p>
                </div>
              )}
              
              {/* Rule Content */}
              <div>
                <div className="flex items-center justify-between mb-2">
                  <h3 className={`text-sm font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Rule Content</h3>
                  <button
                    onClick={() => copyToClipboard(rule.rule_content)}
                    className="flex items-center gap-1 text-sm text-gray-400 hover:text-teal-400"
                  >
                    <FiCopy size={14} />
                    Copy
                  </button>
                </div>
                <pre className={`p-4 rounded-lg text-sm overflow-x-auto ${isDarkMode ? 'bg-[#0a0a0a] text-green-400 border border-[#2a2a2a]' : 'bg-gray-100 text-gray-800'}`}>
                  {rule.rule_content}
                </pre>
              </div>
              
              {/* MITRE Techniques */}
              {rule.mitre_techniques?.length > 0 && (
                <div>
                  <h3 className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>MITRE ATT&CK Techniques</h3>
                  <div className="flex flex-wrap gap-2">
                    {rule.mitre_techniques.map(tech => (
                      <span key={tech} className="px-2 py-1 bg-blue-500/20 text-blue-400 rounded text-sm">
                        {tech}
                      </span>
                    ))}
                  </div>
                </div>
              )}
              
              {/* Tags */}
              {rule.tags?.length > 0 && (
                <div>
                  <h3 className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Tags</h3>
                  <div className="flex flex-wrap gap-2">
                    {rule.tags.map(tag => (
                      <span key={tag} className="px-2 py-1 bg-teal-500/20 text-teal-400 rounded text-sm flex items-center gap-1">
                        <FiTag size={12} />
                        {tag}
                      </span>
                    ))}
                  </div>
                </div>
              )}
              
              {/* References */}
              {rule.references?.length > 0 && (
                <div>
                  <h3 className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>References</h3>
                  <div className="flex flex-col gap-1">
                    {rule.references.map((ref, idx) => (
                      <a key={idx} href={ref} target="_blank" rel="noopener noreferrer" className="text-sm text-blue-400 hover:underline flex items-center gap-1">
                        <FiExternalLink size={12} />
                        {ref}
                      </a>
                    ))}
                  </div>
                </div>
              )}
              
              {/* MITRE Tactics */}
              {rule.mitre_tactics?.length > 0 && (
                <div>
                  <h3 className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>MITRE ATT&CK Tactics</h3>
                  <div className="flex flex-wrap gap-2">
                    {rule.mitre_tactics.map(tactic => (
                      <span key={tactic} className="px-2 py-1 bg-purple-500/20 text-purple-400 rounded text-sm">
                        {tactic}
                      </span>
                    ))}
                  </div>
                </div>
              )}
              
              {/* Data Sources */}
              {rule.data_sources?.length > 0 && (
                <div>
                  <h3 className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Data Sources</h3>
                  <div className="flex flex-wrap gap-2">
                    {rule.data_sources.map(ds => (
                      <span key={ds} className="px-2 py-1 bg-cyan-500/20 text-cyan-400 rounded text-sm flex items-center gap-1">
                        <FiDatabase size={12} />
                        {ds}
                      </span>
                    ))}
                  </div>
                </div>
              )}
              
              {/* Platforms */}
              {rule.platforms?.length > 0 && (
                <div>
                  <h3 className={`text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Platforms</h3>
                  <div className="flex flex-wrap gap-2">
                    {rule.platforms.map(p => (
                      <span key={p} className="px-2 py-1 bg-green-500/20 text-green-400 rounded text-sm flex items-center gap-1">
                        <FiGlobe size={12} />
                        {p}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
          
          
          {/* Notes Tab */}
          {activeTab === 'notes' && (
            <div className="space-y-4">
              {/* Add Note Form */}
              <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#0a0a0a] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
                <div className="flex gap-2 mb-2">
                  <select
                    value={noteType}
                    onChange={(e) => setNoteType(e.target.value)}
                    className={`px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300'}`}
                  >
                    {NOTE_TYPES.map(t => (
                      <option key={t} value={t}>{t.charAt(0).toUpperCase() + t.slice(1).replace('_', ' ')}</option>
                    ))}
                  </select>
                </div>
                <div className="flex gap-2">
                  <input
                    type="text"
                    value={newNote}
                    onChange={(e) => setNewNote(e.target.value)}
                    onKeyPress={(e) => e.key === 'Enter' && handleAddNote()}
                    placeholder="Add a note..."
                    className={`flex-1 px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300'}`}
                  />
                  <button
                    onClick={handleAddNote}
                    disabled={addNoteMutation.isPending}
                    className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600 disabled:opacity-50"
                  >
                    Add Note
                  </button>
                </div>
              </div>
              
              {/* Notes List */}
              <div className="space-y-3">
                {notes.map(note => (
                  <div key={note.id} className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#0a0a0a] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
                    <div className="flex items-start justify-between">
                      <div className="flex items-center gap-2 mb-2">
                        <span className={`px-2 py-0.5 rounded text-xs ${
                          note.note_type === 'tuning' ? 'bg-blue-500/20 text-blue-400' :
                          note.note_type === 'false_positive' ? 'bg-yellow-500/20 text-yellow-400' :
                          note.note_type === 'enhancement' ? 'bg-green-500/20 text-green-400' :
                          note.note_type === 'deployment' ? 'bg-purple-500/20 text-purple-400' :
                          'bg-gray-500/20 text-gray-400'
                        }`}>
                          {note.note_type}
                        </span>
                        <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                          {note.analyst_name || note.analyst}
                        </span>
                        <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                          {new Date(note.created_at).toLocaleString()}
                        </span>
                      </div>
                      <button
                        onClick={async () => {
                          if (await confirm({ title: 'Delete Note', message: 'Are you sure you want to delete this note?', severity: 'warning', confirmLabel: 'Delete' })) {
                            deleteNoteMutation.mutate(note.id)
                          }
                        }}
                        disabled={deleteNoteMutation.isPending}
                        className="p-1 text-gray-400 hover:text-red-400 disabled:opacity-50"
                      >
                        <FiTrash2 size={14} />
                      </button>
                    </div>
                    <p className={isDarkMode ? 'text-gray-200' : 'text-gray-800'}>{note.note}</p>
                  </div>
                ))}
                {notes.length === 0 && (
                  <p className={`text-center py-8 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                    No notes yet. Add one above.
                  </p>
                )}
              </div>
            </div>
          )}
          
          {/* Investigations Tab */}
          {activeTab === 'investigations' && (
            <div className="space-y-4">
              <button
                onClick={() => setShowLinkModal(true)}
                className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600 flex items-center gap-2"
              >
                <FiLink size={16} />
                Link Investigation
              </button>
              
              <div className="space-y-2">
                {investigations.map(link => (
                  <div key={link.id} className={`p-4 rounded-lg flex items-center justify-between ${isDarkMode ? 'bg-[#0a0a0a] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <span className={`px-2 py-0.5 rounded text-xs bg-teal-500/20 text-teal-400`}>
                          {link.link_type}
                        </span>
                        <span className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                          {link.investigation_title}
                        </span>
                        <SeverityBadge severity={link.investigation_severity} />
                      </div>
                      {link.notes && (
                        <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{link.notes}</p>
                      )}
                    </div>
                    <div className="flex items-center gap-2">
                      <a
                        href={`/investigations/${link.investigation_id}`}
                        className="p-2 text-teal-400 hover:text-teal-300"
                      >
                        <FiExternalLink size={16} />
                      </a>
                      <button
                        onClick={async () => {
                          if (await confirm({ title: 'Unlink Investigation', message: 'Unlink this investigation from the rule?', severity: 'warning', confirmLabel: 'Unlink' })) {
                            unlinkInvestigationMutation.mutate({ ruleId: rule.id, investigationId: link.investigation_id })
                          }
                        }}
                        disabled={unlinkInvestigationMutation.isPending}
                        className="p-2 text-gray-400 hover:text-red-400 disabled:opacity-50"
                        title="Unlink investigation"
                      >
                        <FiTrash2 size={16} />
                      </button>
                    </div>
                  </div>
                ))}
                {investigations.length === 0 && (
                  <p className={`text-center py-8 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                    No investigations linked yet.
                  </p>
                )}
              </div>

              {/* C5: Investigation Feedback / Effectiveness */}
              <RuleInvestigationFeedback ruleId={rule.id} isDarkMode={isDarkMode} />
            </div>
          )}
          
          {/* Correlations Tab */}
          {activeTab === 'correlations' && (
            <div className="space-y-4">
              <div className="flex items-center gap-3">
                <button
                  onClick={() => setShowCorrelationModal(true)}
                  className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600 flex items-center gap-2"
                >
                  <FiGitBranch size={16} />
                  Add Correlation
                </button>
                <button
                  onClick={() => refetchSuggestions()}
                  className={`px-3 py-2 rounded-lg flex items-center gap-2 text-sm ${isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300' : 'bg-gray-200 hover:bg-gray-300 text-gray-700'}`}
                  title="Refresh suggestions"
                >
                  <FiRefreshCw size={14} className={isLoadingSuggestions ? 'animate-spin' : ''} />
                  Refresh
                </button>
              </div>
              
              {/* Existing Correlations */}
              <div className="space-y-2">
                <h4 className={`text-sm font-semibold ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                  Linked Rules ({correlations.length})
                </h4>
                {correlations.map(corr => {
                  const isSource = corr.source_rule_id === rule.id
                  const relatedName = isSource ? corr.target_rule_name : corr.source_rule_name
                  const relatedType = isSource ? corr.target_rule_type : corr.source_rule_type
                  
                  return (
                    <div key={corr.id} className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#0a0a0a] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
                      <div className="flex items-center justify-between">
                        <div>
                          <div className="flex items-center gap-2 mb-1">
                            <span className={`px-2 py-0.5 rounded text-xs bg-purple-500/20 text-purple-400`}>
                              {corr.correlation_type}
                            </span>
                            <RuleTypeBadge type={relatedType} />
                            <span className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                              {relatedName}
                            </span>
                            {corr.similarity_score && (
                              <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                                ({Math.round(corr.similarity_score * 100)}% similar)
                              </span>
                            )}
                          </div>
                          {corr.notes && (
                            <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{corr.notes}</p>
                          )}
                        </div>
                        <button
                          onClick={async () => {
                            if (await confirm({ title: 'Remove Correlation', message: 'Remove this rule correlation?', severity: 'warning', confirmLabel: 'Remove' })) {
                              deleteCorrelationMutation.mutate(corr.id)
                            }
                          }}
                          disabled={deleteCorrelationMutation.isPending}
                          className="p-2 text-gray-400 hover:text-red-400 disabled:opacity-50"
                          title="Remove correlation"
                        >
                          <FiTrash2 size={16} />
                        </button>
                      </div>
                    </div>
                  )
                })}
                {correlations.length === 0 && (
                  <p className={`text-center py-4 text-sm ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
                    No rules linked yet.
                  </p>
                )}
              </div>
              
              {/* Auto-Suggestions Panel */}
              <div className={`rounded-lg border ${isDarkMode ? 'border-[#2a2a2a] bg-[#111]' : 'border-gray-200 bg-gray-50'}`}>
                <div className="p-4">
                  <div className="flex items-center justify-between mb-3">
                    <h4 className={`text-sm font-semibold flex items-center gap-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      <FiSearch size={14} />
                      Suggested Related Rules
                      {suggestions.length > 0 && (
                        <span className="text-xs font-normal text-teal-400">({suggestions.length} found)</span>
                      )}
                    </h4>
                  </div>
                  
                  {/* Content search box for suggestions */}
                  <div className="mb-3">
                    <input
                      type="text"
                      value={contentSearchTerm}
                      onChange={(e) => setContentSearchTerm(e.target.value)}
                      placeholder="Search rule content to find matches (e.g., 'powershell', 'credential dump')..."
                      className={`w-full px-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white placeholder-gray-500' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'}`}
                    />
                  </div>
                  
                  {isLoadingSuggestions ? (
                    <div className="flex items-center justify-center py-6">
                      <FiRefreshCw className="animate-spin text-teal-400 mr-2" size={16} />
                      <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Finding similar rules...</span>
                    </div>
                  ) : suggestions.length > 0 ? (
                    <div className="space-y-2 max-h-[400px] overflow-y-auto">
                      {suggestions.map(s => (
                        <div key={s.id} className={`p-3 rounded-lg flex items-start justify-between gap-3 ${isDarkMode ? 'bg-[#0a0a0a] hover:bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white hover:bg-gray-100 border border-gray-200'}`}>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 mb-1">
                              <RuleTypeBadge type={s.rule_type} />
                              <span className={`font-medium text-sm truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                                {s.name}
                              </span>
                              <span className="text-xs text-teal-400 font-medium whitespace-nowrap">
                                {Math.round(s.similarity_score * 100)}% match
                              </span>
                            </div>
                            {s.description && (
                              <p className={`text-xs mb-1 line-clamp-2 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                                {s.description}
                              </p>
                            )}
                            {s.match_reasons && s.match_reasons.length > 0 && (
                              <div className="flex flex-wrap gap-1 mt-1">
                                {s.match_reasons.map((reason, i) => (
                                  <span key={i} className={`px-1.5 py-0.5 rounded text-[10px] ${isDarkMode ? 'bg-teal-500/10 text-teal-400' : 'bg-teal-100 text-teal-700'}`}>
                                    {reason}
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>
                          <button
                            onClick={async () => {
                              try {
                                await api.post(`/rules/${rule.id}/correlations`, {
                                  target_rule_id: s.id,
                                  correlation_type: 'similar',
                                  similarity_score: s.similarity_score,
                                  notes: `Auto-suggested: ${(s.match_reasons || []).join('; ')}`
                                })
                                refetchCorrelations()
                                refetchSuggestions()
                                if (onRefresh) onRefresh()
                                toast.success('Correlation added')
                              } catch (err) {
                                toast.error('Failed to add correlation')
                              }
                            }}
                            className="px-2 py-1 bg-teal-500/20 text-teal-400 hover:bg-teal-500/30 rounded text-xs whitespace-nowrap flex items-center gap-1"
                            title="Link this rule as correlated"
                          >
                            <FiLink size={12} />
                            Link
                          </button>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className={`text-center py-4 text-sm ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
                      {contentSearchTerm ? 'No matching rules found for this search.' : 'No suggestions found. Rules need shared MITRE techniques, tags, or similar content.'}
                    </p>
                  )}
                </div>
              </div>
            </div>
          )}
          
          {/* History Tab */}
          {activeTab === 'history' && (
            <div className="space-y-3">
              {/* D6: side-by-side version diff viewer */}
              {history.length > 0 && (() => {
                // rule_version_history rows only snapshot version/rule_content/change_summary
                // (see database.py update_security_rule) — severity/mitre_techniques/tags
                // aren't tracked per-version, so those are shown as the rule's current values
                // for context rather than a false historical diff.
                const versionOptions = [
                  { id: 'current', label: `Current (v${rule.version})`, rule_content: rule.rule_content },
                  ...history.map(h => ({ id: String(h.id), label: `v${h.version} — ${new Date(h.created_at).toLocaleDateString()}`, rule_content: h.rule_content })),
                ]
                const versionA = versionOptions.find(v => v.id === diffVersionA) || versionOptions[0]
                const versionB = versionOptions.find(v => v.id === diffVersionB) || versionOptions[0]
                return (
                  <div className={`p-4 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                    <h4 className={`text-sm font-semibold mb-3 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Compare Versions</h4>
                    <div className="flex flex-col sm:flex-row items-start sm:items-center gap-2 mb-3">
                      <select
                        value={diffVersionA}
                        onChange={(e) => setDiffVersionA(e.target.value)}
                        className={`px-2 py-1.5 rounded text-sm border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300'}`}
                      >
                        {versionOptions.map(v => <option key={v.id} value={v.id}>{v.label}</option>)}
                      </select>
                      <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>compared to</span>
                      <select
                        value={diffVersionB}
                        onChange={(e) => setDiffVersionB(e.target.value)}
                        className={`px-2 py-1.5 rounded text-sm border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300'}`}
                      >
                        {versionOptions.map(v => <option key={v.id} value={v.id}>{v.label}</option>)}
                      </select>
                    </div>
                    <p className={`text-xs mb-2 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Rule Content</p>
                    <pre className={`p-3 rounded-lg text-xs overflow-x-auto max-h-[300px] ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white border border-gray-200'}`}>
                      <DiffView oldText={versionA.rule_content} newText={versionB.rule_content} />
                    </pre>
                    <div className="mt-3">
                      <p className={`text-xs mb-1 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                        Other fields (current values — not tracked per-version)
                      </p>
                      <div className="grid grid-cols-3 gap-2 text-xs">
                        <div><span className={isDarkMode ? 'text-gray-500' : 'text-gray-500'}>Severity: </span><span className={isDarkMode ? 'text-gray-200' : 'text-gray-800'}>{rule.severity || '-'}</span></div>
                        <div><span className={isDarkMode ? 'text-gray-500' : 'text-gray-500'}>MITRE: </span><span className={isDarkMode ? 'text-gray-200' : 'text-gray-800'}>{(rule.mitre_techniques || []).join(', ') || '-'}</span></div>
                        <div><span className={isDarkMode ? 'text-gray-500' : 'text-gray-500'}>Tags: </span><span className={isDarkMode ? 'text-gray-200' : 'text-gray-800'}>{(rule.tags || []).join(', ') || '-'}</span></div>
                      </div>
                    </div>
                  </div>
                )
              })()}

              {history.map(item => (
                <div key={item.id} className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#0a0a0a] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
                  <div className="flex items-center gap-2 mb-2">
                    <span className={`px-2 py-0.5 rounded text-xs bg-gray-500/20 text-gray-400`}>
                      v{item.version}
                    </span>
                    <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                      {item.changed_by_full_name || item.changed_by_name || 'System'}
                    </span>
                    <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                      {new Date(item.created_at).toLocaleString()}
                    </span>
                  </div>
                  {item.change_summary && (
                    <p className={`text-sm mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{item.change_summary}</p>
                  )}
                  <details className="mt-2">
                    <summary className={`cursor-pointer text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                      View rule content at this version
                    </summary>
                    <pre className={`mt-2 p-3 rounded text-xs overflow-x-auto ${isDarkMode ? 'bg-[#1a1a1a] text-green-400' : 'bg-gray-100 text-gray-800'}`}>
                      {item.rule_content}
                    </pre>
                  </details>
                </div>
              ))}
              {history.length === 0 && (
                <p className={`text-center py-8 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                  No version history available.
                </p>
              )}
            </div>
          )}
          
          {/* Attachments Tab */}
          {activeTab === 'attachments' && (
            <div className="space-y-4">
              <div>
                <input
                  type="file"
                  id="rule-file-upload"
                  className="hidden"
                  onChange={async (e) => {
                    const file = e.target.files[0]
                    if (!file) return
                    
                    const formData = new FormData()
                    formData.append('file', file)
                    
                    try {
                      await api.post(`/rules/${rule.id}/attachments`, formData, {
                        headers: { 'Content-Type': 'multipart/form-data' }
                      })
                      refetchAttachments()
                      toast.success('File uploaded')
                    } catch (err) {
                      toast.error('Failed to upload file')
                    }
                    e.target.value = ''
                  }}
                />
                <label
                  htmlFor="rule-file-upload"
                  className="inline-flex items-center gap-2 px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600 cursor-pointer"
                >
                  <FiUpload size={16} />
                  Upload File
                </label>
              </div>
              
              <div className="space-y-2">
                {attachments.map(att => (
                  <div key={att.id} className={`p-4 rounded-lg flex items-center justify-between ${isDarkMode ? 'bg-[#0a0a0a] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
                    <div className="flex items-center gap-3">
                      <FiPaperclip className="text-gray-400" />
                      <div>
                        <p className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{att.filename}</p>
                        <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                          {att.file_size ? `${(att.file_size / 1024).toFixed(1)} KB` : ''} — {att.uploaded_by_name || 'Unknown'}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <a
                        href={`/api/rule-attachments/${att.id}/download`}
                        className="p-2 text-blue-400 hover:text-blue-300"
                      >
                        <FiDownload size={16} />
                      </a>
                      <button
                        onClick={async () => {
                          try {
                            await api.delete(`/rule-attachments/${att.id}`)
                            refetchAttachments()
                            toast.success('File deleted')
                          } catch (err) {
                            toast.error('Failed to delete file')
                          }
                        }}
                        className="p-2 text-red-400 hover:text-red-300"
                      >
                        <FiTrash2 size={16} />
                      </button>
                    </div>
                  </div>
                ))}
                {attachments.length === 0 && (
                  <p className={`text-center py-8 ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                    No attachments yet.
                  </p>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
      
      {/* Link Investigation Modal */}
      {showLinkModal && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-[60]">
          <div className={`rounded-lg p-6 max-w-md w-full mx-4 ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white'}`}>
            <h3 className={`text-xl font-bold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Link Investigation
            </h3>
            <div className="space-y-4">
              <div>
                <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                  Investigation *
                </label>
                <select
                  value={linkInvestigationId}
                  onChange={(e) => setLinkInvestigationId(e.target.value)}
                  className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
                >
                  <option value="">Select an investigation...</option>
                  {availableInvestigations.map(inv => (
                    <option key={inv.id} value={inv.id}>
                      #{inv.id} - {inv.title}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                  Link Type *
                </label>
                <select
                  value={linkType}
                  onChange={(e) => setLinkType(e.target.value)}
                  className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
                >
                  <option value="detected_by">Detected By</option>
                  <option value="created_from">Created From</option>
                  <option value="related">Related</option>
                  <option value="tuned_for">Tuned For</option>
                </select>
              </div>
              <div>
                <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                  Notes (optional)
                </label>
                <textarea
                  value={linkNotes}
                  onChange={(e) => setLinkNotes(e.target.value)}
                  placeholder="Add notes about this link..."
                  rows={3}
                  className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white placeholder-gray-500' : 'bg-white border-gray-300 text-gray-900'}`}
                />
              </div>
            </div>
            <div className="flex gap-3 justify-end mt-6">
              <button
                onClick={() => {
                  setShowLinkModal(false)
                  setLinkInvestigationId('')
                  setLinkType('related')
                  setLinkNotes('')
                }}
                className={`px-4 py-2 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white' : 'bg-gray-200 hover:bg-gray-300 text-gray-900'}`}
              >
                Cancel
              </button>
              <button
                onClick={async () => {
                  if (!linkInvestigationId) {
                    toast.error('Please select an investigation')
                    return
                  }
                  try {
                    await api.post(`/rules/${rule.id}/investigations`, {
                      investigation_id: parseInt(linkInvestigationId),
                      link_type: linkType,
                      notes: linkNotes
                    })
                    refetchInvestigations()
                    if (onRefresh) onRefresh()
                    setShowLinkModal(false)
                    setLinkInvestigationId('')
                    setLinkType('related')
                    setLinkNotes('')
                    toast.success('Investigation linked successfully')
                  } catch (err) {
                    toast.error('Failed to link investigation')
                  }
                }}
                disabled={!linkInvestigationId}
                className="px-4 py-2 bg-teal-500 hover:bg-teal-600 text-white rounded-lg disabled:opacity-50 disabled:cursor-not-allowed"
              >
                Link Investigation
              </button>
            </div>
          </div>
        </div>
      )}
      
      {/* Add Correlation Modal — Searchable */}
      {showCorrelationModal && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-[60]">
          <div className={`rounded-lg p-6 max-w-lg w-full mx-4 max-h-[80vh] overflow-y-auto ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white'}`}>
            <h3 className={`text-xl font-bold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Add Rule Correlation
            </h3>
            <div className="space-y-4">
              {/* Search for rules */}
              <div>
                <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                  Search Rules *
                </label>
                <div className="relative">
                  <FiSearch className={`absolute left-3 top-1/2 transform -translate-y-1/2 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`} size={14} />
                  <input
                    type="text"
                    value={correlationSearch}
                    onChange={(e) => {
                      setCorrelationSearch(e.target.value)
                      setCorrelationRuleId('')
                    }}
                    placeholder="Type to search by name, content, MITRE technique..."
                    className={`w-full pl-9 pr-3 py-2 rounded-lg border text-sm ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white placeholder-gray-500' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'}`}
                    autoFocus
                  />
                  {isSearchingRules && (
                    <FiRefreshCw className="absolute right-3 top-1/2 transform -translate-y-1/2 animate-spin text-teal-400" size={14} />
                  )}
                </div>
                
                {/* Search results */}
                {debouncedCorrelationSearch.length >= 2 && searchedRules.length > 0 && (
                  <div className={`mt-2 rounded-lg border max-h-48 overflow-y-auto ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                    {searchedRules.map(r => (
                      <button
                        key={r.id}
                        onClick={() => {
                          setCorrelationRuleId(String(r.id))
                          setCorrelationSearch(r.name)
                        }}
                        className={`w-full text-left px-3 py-2 flex items-center gap-2 text-sm border-b last:border-b-0 ${
                          String(r.id) === correlationRuleId
                            ? isDarkMode ? 'bg-teal-500/20 border-[#2a2a2a]' : 'bg-teal-50 border-gray-200'
                            : isDarkMode ? 'hover:bg-[#2a2a2a] border-[#2a2a2a]' : 'hover:bg-gray-50 border-gray-200'
                        }`}
                      >
                        <RuleTypeBadge type={r.rule_type} />
                        <span className={`truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{r.name}</span>
                        {r.severity && <SeverityBadge severity={r.severity} />}
                      </button>
                    ))}
                  </div>
                )}
                {debouncedCorrelationSearch.length >= 2 && !isSearchingRules && searchedRules.length === 0 && (
                  <p className={`mt-2 text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No rules found.</p>
                )}
                {correlationRuleId && (
                  <p className={`mt-1 text-xs ${isDarkMode ? 'text-green-400' : 'text-green-600'}`}>
                    Selected: Rule #{correlationRuleId}
                  </p>
                )}
              </div>
              <div>
                <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                  Correlation Type *
                </label>
                <select
                  value={correlationType}
                  onChange={(e) => setCorrelationType(e.target.value)}
                  className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
                >
                  <option value="similar">Similar</option>
                  <option value="supersedes">Supersedes</option>
                  <option value="complements">Complements</option>
                  <option value="conflicts">Conflicts</option>
                  <option value="related">Related</option>
                </select>
              </div>
              <div>
                <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                  Notes (optional)
                </label>
                <textarea
                  value={correlationNotes}
                  onChange={(e) => setCorrelationNotes(e.target.value)}
                  placeholder="Add notes about this correlation..."
                  rows={3}
                  className={`w-full px-3 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white placeholder-gray-500' : 'bg-white border-gray-300 text-gray-900'}`}
                />
              </div>
            </div>
            <div className="flex gap-3 justify-end mt-6">
              <button
                onClick={() => {
                  setShowCorrelationModal(false)
                  setCorrelationRuleId('')
                  setCorrelationSearch('')
                  setCorrelationType('related')
                  setCorrelationNotes('')
                }}
                className={`px-4 py-2 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white' : 'bg-gray-200 hover:bg-gray-300 text-gray-900'}`}
              >
                Cancel
              </button>
              <button
                onClick={async () => {
                  if (!correlationRuleId) {
                    toast.error('Please select a rule')
                    return
                  }
                  try {
                    await api.post(`/rules/${rule.id}/correlations`, {
                      target_rule_id: parseInt(correlationRuleId),
                      correlation_type: correlationType,
                      notes: correlationNotes
                    })
                    refetchCorrelations()
                    refetchSuggestions()
                    if (onRefresh) onRefresh()
                    setShowCorrelationModal(false)
                    setCorrelationRuleId('')
                    setCorrelationSearch('')
                    setCorrelationType('related')
                    setCorrelationNotes('')
                    toast.success('Correlation added successfully')
                  } catch (err) {
                    toast.error('Failed to add correlation')
                  }
                }}
                disabled={!correlationRuleId}
                className="px-4 py-2 bg-teal-500 hover:bg-teal-600 text-white rounded-lg disabled:opacity-50 disabled:cursor-not-allowed"
              >
                Add Correlation
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

// D5: Bulk Rule Quality Audit Modal — re-runs syntax validation across the whole
// repository (deterministic, no LLM calls) and shows results grouped by rule_type.
function BulkAuditModal({ isOpen, onClose, onJumpToRule, isDarkMode }) {
  const [expandedType, setExpandedType] = useState(null)

  const { data: report, isLoading, error, refetch } = useQuery({
    queryKey: ['bulkRuleAudit'],
    queryFn: () => getBulkRuleAudit(),
    enabled: isOpen,
  })

  if (!isOpen) return null

  const summaryByType = report?.summary_by_type || {}
  const typeEntries = Object.entries(summaryByType)

  return (
    <div className="fixed inset-0 bg-black/50 z-50 flex items-center justify-center p-4">
      <div className={`w-full max-w-3xl max-h-[85vh] overflow-hidden flex flex-col rounded-lg ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
        <div className={`flex items-center justify-between p-4 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div>
            <h3 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Bulk Rule Quality Audit</h3>
            <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
              Re-runs syntax validation across every rule in the repository (deterministic, no AI calls).
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button onClick={() => refetch()} className={`p-2 rounded-lg ${isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-500 hover:bg-gray-100'}`} title="Re-run audit">
              <FiRefreshCw size={16} className={isLoading ? 'animate-spin' : ''} />
            </button>
            <button onClick={onClose} className="p-2 text-gray-400 hover:text-red-400"><FiX size={20} /></button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-4">
          {isLoading && <p className={`text-sm animate-pulse ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Running audit...</p>}
          {error && <p className="text-sm text-red-400">Failed to run bulk audit.</p>}

          {report && (
            <>
              {/* Summary cards */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div className={`p-3 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                  <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Rules Scanned</p>
                  <p className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{report.total_rules}</p>
                </div>
                <div className={`p-3 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                  <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Syntax Errors</p>
                  <p className="text-xl font-bold text-red-500">{report.syntax_errors.length}</p>
                </div>
                <div className={`p-3 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                  <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Warnings</p>
                  <p className="text-xl font-bold text-yellow-500">{report.syntax_warnings.length}</p>
                </div>
                <div className={`p-3 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                  <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Valid</p>
                  <p className="text-xl font-bold text-green-500">{report.total_rules - report.syntax_errors.length}</p>
                </div>
              </div>
              {report.truncated && (
                <p className="text-xs text-yellow-500">
                  Showing {report.total_rules} of {report.total_rules_in_repository} rules (audit capped for performance).
                </p>
              )}

              {/* Summary by type */}
              <div className={`rounded-lg border ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'} overflow-hidden`}>
                <table className="w-full text-sm">
                  <thead className={isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}>
                    <tr>
                      <th className={`text-left px-3 py-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Rule Type</th>
                      <th className={`text-right px-3 py-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Count</th>
                      <th className={`text-right px-3 py-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Valid</th>
                      <th className={`text-right px-3 py-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Invalid</th>
                    </tr>
                  </thead>
                  <tbody>
                    {typeEntries.map(([type, s]) => (
                      <tr
                        key={type}
                        onClick={() => setExpandedType(expandedType === type ? null : type)}
                        className={`cursor-pointer border-t ${isDarkMode ? 'border-[#2a2a2a] hover:bg-[#0f0f0f]' : 'border-gray-100 hover:bg-gray-50'}`}
                      >
                        <td className="px-3 py-2"><RuleTypeBadge type={type} /></td>
                        <td className={`px-3 py-2 text-right ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{s.count}</td>
                        <td className="px-3 py-2 text-right text-green-500">{s.valid}</td>
                        <td className={`px-3 py-2 text-right ${s.invalid > 0 ? 'text-red-500' : (isDarkMode ? 'text-gray-500' : 'text-gray-400')}`}>{s.invalid}</td>
                      </tr>
                    ))}
                    {typeEntries.length === 0 && (
                      <tr><td colSpan={4} className={`px-3 py-4 text-center ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No rules in repository.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>

              {/* Problematic rules list */}
              {report.syntax_errors.length > 0 && (
                <div>
                  <h4 className={`text-sm font-semibold mb-2 flex items-center gap-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    <FiAlertTriangle className="text-red-500" size={14} /> Rules With Syntax Errors
                  </h4>
                  <div className="space-y-2">
                    {report.syntax_errors
                      .filter((e) => !expandedType || e.rule_type === expandedType)
                      .map((e) => (
                        <div key={e.rule_id} className={`p-3 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2 min-w-0">
                              <RuleTypeBadge type={e.rule_type} />
                              <span className={`font-medium text-sm truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{e.name}</span>
                            </div>
                            <button
                              onClick={() => onJumpToRule?.(e.rule_id)}
                              className="px-2 py-1 rounded text-xs bg-teal-500/20 text-teal-400 hover:bg-teal-500/30 whitespace-nowrap flex items-center gap-1"
                            >
                              <FiEdit2 size={12} /> Edit Rule
                            </button>
                          </div>
                          <ul className={`mt-1.5 list-disc list-inside text-xs space-y-0.5 ${isDarkMode ? 'text-red-400' : 'text-red-600'}`}>
                            {e.errors.map((err, i) => <li key={i}>{err}</li>)}
                          </ul>
                        </div>
                      ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  )
}

// Duplicate Scanner Modal
function DuplicateScannerModal({ isOpen, onClose, onMerge, isDarkMode }) {
  const [duplicates, setDuplicates] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [threshold, setThreshold] = useState(0.85)
  const [merging, setMerging] = useState(null)

  useEffect(() => {
    if (isOpen) {
      setDuplicates(null)
      setError(null)
    }
  }, [isOpen])

  const handleScan = async () => {
    setLoading(true)
    setError(null)
    try {
      const data = await getRuleDuplicates(threshold, 200)
      setDuplicates(data)
    } catch (err) {
      const detail = err.response?.data?.detail
      setError(typeof detail === 'string' ? detail : 'Failed to scan for duplicates')
    } finally {
      setLoading(false)
    }
  }

  const handleMerge = async (keepId, removeIds) => {
    setMerging(keepId)
    try {
      await mergeRuleDuplicates(keepId, removeIds)
      toast.success(`Merged ${removeIds.length} duplicate(s)`)
      if (onMerge) onMerge()
      // Re-scan after merge
      handleScan()
    } catch (err) {
      toast.error(err.response?.data?.detail || 'Merge failed')
    } finally {
      setMerging(null)
    }
  }

  if (!isOpen) return null

  const exactCount = duplicates?.exact_content_groups?.length || 0
  const similarCount = duplicates?.similar_name_pairs?.length || 0

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="fixed inset-0 bg-black/60 backdrop-blur-sm" onClick={onClose} />
      <div className={`relative w-full max-w-3xl max-h-[80vh] rounded-xl shadow-2xl flex flex-col ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
        {/* Header */}
        <div className={`flex items-center justify-between px-6 py-4 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div className="flex items-center gap-3">
            <FiLayers className="text-teal-400" size={22} />
            <h2 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Duplicate Rule Scanner</h2>
          </div>
          <button onClick={onClose} className={`p-2 rounded-lg ${isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-400' : 'hover:bg-gray-100 text-gray-500'}`}>
            <FiX size={20} />
          </button>
        </div>

        {/* Controls */}
        <div className={`px-6 py-3 flex items-center gap-4 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <label className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            Similarity threshold:
          </label>
          <input
            type="range" min="0.5" max="1.0" step="0.05" value={threshold}
            onChange={(e) => setThreshold(parseFloat(e.target.value))}
            className="w-32 accent-teal-500"
          />
          <span className={`text-sm font-mono ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{(threshold * 100).toFixed(0)}%</span>
          <button
            onClick={handleScan}
            disabled={loading}
            className="ml-auto px-4 py-2 bg-teal-500 hover:bg-teal-600 text-white rounded-lg flex items-center gap-2 disabled:opacity-50"
          >
            {loading ? (
              <svg className="animate-spin h-4 w-4" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none" /><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" /></svg>
            ) : (
              <FiSearch size={16} />
            )}
            {loading ? 'Scanning...' : 'Scan'}
          </button>
        </div>

        {/* Results */}
        <div className="flex-1 overflow-y-auto px-6 py-4 space-y-6">
          {error && (
            <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 flex items-center gap-2">
              <FiAlertTriangle size={16} /> {error}
            </div>
          )}

          {!duplicates && !loading && !error && (
            <div className={`text-center py-12 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
              <FiLayers size={40} className="mx-auto mb-3 opacity-50" />
              <p>Click <strong>Scan</strong> to detect duplicate rules</p>
              <p className="text-sm mt-1">Finds exact content matches and similar rule names</p>
            </div>
          )}

          {duplicates && exactCount === 0 && similarCount === 0 && (
            <div className={`text-center py-12 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
              <FiShield size={40} className="mx-auto mb-3 text-green-400" />
              <p className="font-medium">No duplicates found</p>
              <p className="text-sm mt-1">Your rule library looks clean!</p>
            </div>
          )}

          {exactCount > 0 && (
            <div>
              <h3 className={`text-sm font-semibold uppercase tracking-wider mb-3 ${isDarkMode ? 'text-red-400' : 'text-red-600'}`}>
                Exact Content Duplicates ({exactCount} groups)
              </h3>
              <div className="space-y-3">
                {duplicates.exact_content_groups.map((group, gi) => (
                  <div key={gi} className={`p-4 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                    <div className="flex items-center gap-2 mb-2">
                      <span className="px-2 py-0.5 rounded bg-red-500/20 text-red-400 text-xs font-medium">{group.duplicate_count} identical</span>
                      <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{group.rule_type}</span>
                    </div>
                    <div className="space-y-2">
                      {group.rules?.map((rule, ri) => (
                        <div key={rule.id} className={`flex items-center justify-between py-1 ${ri === 0 ? '' : isDarkMode ? 'border-t border-[#1a1a1a]' : 'border-t border-gray-100'}`}>
                          <div>
                            <span className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{rule.name}</span>
                            <span className={`text-xs ml-2 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{rule.severity} · {rule.status}</span>
                          </div>
                          {ri === 0 ? (
                            <button
                              onClick={() => handleMerge(rule.id, group.rules.filter((_, i) => i !== 0).map(r => r.id))}
                              disabled={merging === rule.id}
                              className="px-3 py-1 text-xs bg-teal-500 hover:bg-teal-600 text-white rounded disabled:opacity-50"
                            >
                              {merging === rule.id ? 'Merging...' : 'Keep this, merge others'}
                            </button>
                          ) : (
                            <span className="text-xs text-red-400 opacity-60">will be removed</span>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {similarCount > 0 && (
            <div>
              <h3 className={`text-sm font-semibold uppercase tracking-wider mb-3 ${isDarkMode ? 'text-amber-400' : 'text-amber-600'}`}>
                Similar Rule Names ({similarCount} pairs)
              </h3>
              <div className="space-y-2">
                {duplicates.similar_name_pairs.map((pair, pi) => (
                  <div key={pi} className={`p-3 rounded-lg border flex items-center gap-4 ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
                    <span className={`px-2 py-0.5 rounded text-xs font-mono ${isDarkMode ? 'bg-amber-500/20 text-amber-400' : 'bg-amber-100 text-amber-700'}`}>
                      {((pair.name_similarity || 0) * 100).toFixed(0)}%
                    </span>
                    <div className="flex-1 min-w-0">
                      <div className={`text-sm truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{pair.name_a}</div>
                      <div className={`text-sm truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{pair.name_b}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

// Main Component
export default function SecurityRules() {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const { aiEnabled } = useAIFeature()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()
  const navigate = useNavigate()
  
  // State
  const [searchQuery, setSearchQuery] = useState(searchParams.get('search') || '')
  const [debouncedSearch, setDebouncedSearch] = useState(searchQuery)
  const [selectedType, setSelectedType] = useState(searchParams.get('type') || '')
  const [selectedSeverity, setSelectedSeverity] = useState(searchParams.get('severity') || '')
  const [selectedStatus, setSelectedStatus] = useState(searchParams.get('status') || '')
  const [selectedMitreTechnique, setSelectedMitreTechnique] = useState(searchParams.get('mitre_technique') || '')
  const [showFilters, setShowFilters] = useState(false)
  const [showEditor, setShowEditor] = useState(false)
  const [showDetail, setShowDetail] = useState(false)
  const [selectedRule, setSelectedRule] = useState(null)
  const [isNewRule, setIsNewRule] = useState(false)
  const [showAnalytics, setShowAnalytics] = useState(true)
  const [showRepositories, setShowRepositories] = useState(false)
  const [showBulkAudit, setShowBulkAudit] = useState(false)
  const [tuningDismissed, setTuningDismissed] = useState(false)

  // Rules whose recorded feedback is mostly false positives (no model call)
  const { data: tuningData } = useQuery({
    queryKey: ['rule-tuning-candidates'],
    queryFn: getRuleTuningCandidates,
    staleTime: 5 * 60 * 1000,
  })
  const tuningCandidates = tuningData?.candidates || []
  const [isImporting, setIsImporting] = useState(false)
  const [isExporting, setIsExporting] = useState(false)
  const [currentPage, setCurrentPage] = useState(1)
  const [perPage, setPerPage] = useState(50)
  const [selectedRules, setSelectedRules] = useState(new Set())
  const [isBulkDeleting, setIsBulkDeleting] = useState(false)
  const [isBulkExporting, setIsBulkExporting] = useState(false)
  const [showAIGenerator, setShowAIGenerator] = useState(false)
  const [showAIChat, setShowAIChat] = useState(false)
  const [sortField, setSortField] = useState('updated_at')
  const [sortDirection, setSortDirection] = useState('desc')
  const [selectAllPages, setSelectAllPages] = useState(false)
  const [showDuplicateScanner, setShowDuplicateScanner] = useState(false)
  const [importProgress, setImportProgress] = useState('')
  const chatMessagesState = useState([])
  const searchInputRef = useRef(null)
  
  // Debounce search input
  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchQuery)
      setCurrentPage(1) // Reset to page 1 on search change
    }, 300)
    return () => clearTimeout(timer)
  }, [searchQuery])
  
  // Reset page when filters change
  useEffect(() => {
    setCurrentPage(1)
  }, [selectedType, selectedSeverity, selectedStatus, selectedMitreTechnique])
  
  // Clear selection when page or filters change
  useEffect(() => {
    setSelectedRules(new Set())
    setSelectAllPages(false)
  }, [currentPage, selectedType, selectedSeverity, selectedStatus, selectedMitreTechnique, debouncedSearch])

  // Keyboard shortcuts
  useEffect(() => {
    const handler = (e) => {
      // Don't trigger shortcuts when typing in inputs/textareas
      const tag = e.target.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') {
        if (e.key === 'Escape') e.target.blur()
        return
      }
      if (e.ctrlKey && e.key === 'n') {
        e.preventDefault()
        handleCreateRule()
      } else if (e.key === '/' && !e.ctrlKey && !e.metaKey) {
        e.preventDefault()
        searchInputRef.current?.focus()
      } else if (e.key === 'Escape') {
        if (showDetail) setShowDetail(false)
        else if (showEditor) setShowEditor(false)
      }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [showDetail, showEditor])
  
  // Fetch rules (paginated)
  const { data: rulesData, isLoading, refetch } = useQuery({
    queryKey: ['securityRules', selectedType, selectedSeverity, selectedStatus, selectedMitreTechnique, debouncedSearch, currentPage, perPage, sortField, sortDirection],
    queryFn: () => api.get('/rules', {
      params: {
        rule_type: selectedType || undefined,
        severity: selectedSeverity || undefined,
        status: selectedStatus || undefined,
        mitre_technique: selectedMitreTechnique || undefined,
        search: debouncedSearch || undefined,
        limit: perPage,
        offset: (currentPage - 1) * perPage,
        sort_by: sortField || undefined,
        sort_dir: sortDirection || undefined
      }
    }).then(r => r.data),
    keepPreviousData: true
  })

  const { data: mitreTechniqueMap = {} } = useQuery({
    queryKey: ['mitreTechniqueMap'],
    queryFn: () => getMitreTechniqueMap()
  })
  const mitreTechniqueOptions = useMemo(
    () => Object.entries(mitreTechniqueMap).sort(([idA], [idB]) => idA.localeCompare(idB, undefined, { numeric: true })),
    [mitreTechniqueMap]
  )
  
  const rules = rulesData?.rules || []
  const totalRules = rulesData?.total || 0
  const totalPages = rulesData?.total_pages || 1
  
  // Fetch analytics
  const { data: analytics } = useQuery({
    queryKey: ['securityRulesAnalytics'],
    queryFn: () => api.get('/rules/analytics').then(r => r.data)
  })
  
  // Create rule mutation
  const createMutation = useMutation({
    mutationFn: (data) => api.post('/rules', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['securityRules'] })
      queryClient.invalidateQueries({ queryKey: ['securityRulesAnalytics'] })
      setShowEditor(false)
      toast.success('Rule created successfully')
    },
    onError: (err) => toast.error(err.message || 'Failed to create rule')
  })
  
  // Update rule mutation
  const updateMutation = useMutation({
    mutationFn: ({ id, data }) => api.put(`/rules/${id}`, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['securityRules'] })
      queryClient.invalidateQueries({ queryKey: ['securityRulesAnalytics'] })
      setShowEditor(false)
      setShowDetail(false)
      toast.success('Rule updated successfully')
    },
    onError: (err) => toast.error(err.message || 'Failed to update rule')
  })
  
  // Delete rule mutation
  const deleteMutation = useMutation({
    mutationFn: (id) => api.delete(`/rules/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['securityRules'] })
      queryClient.invalidateQueries({ queryKey: ['securityRulesAnalytics'] })
      toast.success('Rule deleted successfully')
    },
    onError: (err) => toast.error(err.message || 'Failed to delete rule')
  })
  
  const handleCreateRule = () => {
    setSelectedRule(null)
    setIsNewRule(true)
    setShowEditor(true)
  }

  // C1: cross-page hand-off from InvestigationView's "Suggest Detection Rules"
  // — reads the suggested rule stashed in sessionStorage and pre-fills a new
  // rule editor, mirroring the RuleGeneratorPanel's ai-rule-generated flow.
  useEffect(() => {
    if (searchParams.get('ai_prefill') !== '1') return
    let generated = null
    try {
      const raw = sessionStorage.getItem('metis_ai_rule_prefill')
      if (raw) generated = JSON.parse(raw)
      sessionStorage.removeItem('metis_ai_rule_prefill')
    } catch { /* ignore malformed/unavailable storage */ }

    searchParams.delete('ai_prefill')
    setSearchParams(searchParams, { replace: true })

    if (generated) {
      setSelectedRule(null)
      setIsNewRule(true)
      setShowEditor(true)
      setTimeout(() => {
        window.dispatchEvent(new CustomEvent('ai-rule-generated', { detail: generated }))
      }, 150)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Deep-link from Knowledge Graph / correlation workspace: open a specific
  // rule's detail view (?highlight=<rule_id>).
  useEffect(() => {
    const highlightId = searchParams.get('highlight')
    if (!highlightId) return
    searchParams.delete('highlight')
    setSearchParams(searchParams, { replace: true })
    ;(async () => {
      try {
        const fullRule = await getSecurityRule(highlightId)
        setSelectedRule(fullRule)
        setShowDetail(true)
      } catch {
        toast.error('Could not load the requested rule')
      }
    })()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const handleEditRule = async (rule) => {
    try {
      // Fetch full rule with rule_content (excluded from list for performance)
      const fullRule = await getSecurityRule(rule.id)
      setSelectedRule(fullRule)
    } catch {
      toast('Could not fetch full rule content, editing with partial data', { icon: '⚠️' })
      setSelectedRule(rule)
    }
    setIsNewRule(false)
    setShowDetail(false)
    setShowEditor(true)
  }
  
  const handleViewRule = async (rule) => {
    try {
      // Fetch full rule with rule_content (excluded from list for performance)
      const fullRule = await getSecurityRule(rule.id)
      setSelectedRule(fullRule)
    } catch {
      toast('Could not fetch full rule content, viewing with partial data', { icon: '⚠️' })
      setSelectedRule(rule)
    }
    setShowDetail(true)
  }
  
  const handleSaveRule = (data) => {
    if (isNewRule) {
      createMutation.mutate(data)
    } else {
      updateMutation.mutate({ id: selectedRule.id, data })
    }
  }
  
  const handleDeleteRule = async (rule) => {
    if (await confirm({ title: 'Delete Rule', message: `Are you sure you want to delete "${rule.name}"?`, severity: 'danger', confirmLabel: 'Delete' })) {
      deleteMutation.mutate(rule.id)
    }
  }

  const toggleRuleSelection = (ruleId, e) => {
    e.stopPropagation()
    setSelectedRules(prev => {
      const next = new Set(prev)
      if (next.has(ruleId)) {
        next.delete(ruleId)
      } else {
        next.add(ruleId)
      }
      return next
    })
  }

  const toggleSelectAll = () => {
    if (selectedRules.size === rules.length) {
      setSelectedRules(new Set())
      setSelectAllPages(false)
    } else {
      setSelectedRules(new Set(rules.map(r => r.id)))
    }
  }

  const handleSortColumn = (field) => {
    if (sortField === field) {
      setSortDirection(prev => prev === 'asc' ? 'desc' : 'asc')
    } else {
      setSortField(field)
      setSortDirection('desc')
    }
    setCurrentPage(1)
  }

  const handleBulkDelete = async () => {
    if (selectAllPages) {
      // Delete all rules matching current filters
      const filterDesc = [selectedType, selectedSeverity, selectedStatus, selectedMitreTechnique, debouncedSearch].filter(Boolean).join(', ')
      const msg = filterDesc
        ? `Are you sure you want to delete ALL ${totalRules.toLocaleString()} rules matching filters (${filterDesc})? This cannot be undone.`
        : `Are you sure you want to delete ALL ${totalRules.toLocaleString()} rules? This cannot be undone.`
      if (!confirm(msg)) return
      // Double-confirm for large deletions
      if (totalRules > 100 && !confirm(`FINAL CONFIRMATION: You are about to permanently delete ${totalRules.toLocaleString()} rules. Type OK to proceed.`)) return
      
      setIsBulkDeleting(true)
      try {
        const filters = {}
        if (debouncedSearch) filters.search = debouncedSearch
        if (selectedType) filters.rule_type = selectedType
        if (selectedSeverity) filters.severity = selectedSeverity
        if (selectedStatus) filters.status = selectedStatus
        if (selectedMitreTechnique) filters.mitre_technique = selectedMitreTechnique
        
        const result = await deleteAllRules(filters)
        toast.success(`Deleted ${result.deleted.toLocaleString()} rule${result.deleted !== 1 ? 's' : ''}`)
        setSelectedRules(new Set())
        setSelectAllPages(false)
        queryClient.invalidateQueries({ queryKey: ['securityRules'] })
        queryClient.invalidateQueries({ queryKey: ['securityRulesAnalytics'] })
      } catch (err) {
        toast.error(err.response?.data?.detail || err.message || 'Failed to delete rules')
      } finally {
        setIsBulkDeleting(false)
      }
    } else {
      // Delete only selected rule IDs
      const count = selectedRules.size
      if (!count) return
      if (!confirm(`Are you sure you want to delete ${count} selected rule${count > 1 ? 's' : ''}? This cannot be undone.`)) return
      
      setIsBulkDeleting(true)
      try {
        const result = await bulkDeleteRules([...selectedRules])
        toast.success(`Deleted ${result.deleted} rule${result.deleted !== 1 ? 's' : ''}`)
        setSelectedRules(new Set())
        queryClient.invalidateQueries({ queryKey: ['securityRules'] })
        queryClient.invalidateQueries({ queryKey: ['securityRulesAnalytics'] })
      } catch (err) {
        toast.error(err.message || 'Failed to delete rules')
      } finally {
        setIsBulkDeleting(false)
      }
    }
  }
  
  const handleImport = async (e) => {
    const file = e.target.files[0]
    if (!file) return
    
    setIsImporting(true)
    setImportProgress('Uploading file...')
    const formData = new FormData()
    formData.append('file', file)
    
    try {
      setImportProgress('Processing rules...')
      const response = await api.post('/rules/import', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
        timeout: 120000,
        onUploadProgress: (progressEvent) => {
          const pct = Math.round((progressEvent.loaded * 100) / (progressEvent.total || 1))
          setImportProgress(pct < 100 ? `Uploading: ${pct}%` : 'Processing rules...')
        }
      })
      const d = response.data
      const formats = d.formats_detected && d.formats_detected.length > 0
        ? d.formats_detected.join(', ') : 'unknown'
      if (d.imported > 0) {
        const newCount = d.new || 0
        const updatedCount = d.updated || 0
        const breakdown = newCount > 0 && updatedCount > 0
          ? ` (${newCount.toLocaleString()} new, ${updatedCount.toLocaleString()} updated)`
          : newCount > 0 ? ` (${newCount.toLocaleString()} new)` 
          : updatedCount > 0 ? ` (all ${updatedCount.toLocaleString()} updated)` : ''
        toast.success(
          `Imported ${d.imported.toLocaleString()} of ${d.total_rules_found.toLocaleString()} rules${breakdown} from ${d.files_processed || 1} file(s). ` +
          `Formats: ${formats}.` +
          (d.failed > 0 ? ` ${d.failed} failed.` : ''),
          { duration: 6000 }
        )
      } else if (d.total_rules_found === 0) {
        toast.error('No rules found in the uploaded file. Supported formats: JSON, YAML/Sigma, YARA, Suricata (.rules), Splunk (.conf/.spl), CSV, NDJSON, and ZIP/tar.gz archives.')
      } else {
        toast.error(`All ${d.total_rules_found} rules failed to import.${d.errors && d.errors.length > 0 ? ' ' + d.errors[0] : ''}`)
      }
      if (d.errors && d.errors.length > 0 && d.imported > 0) {
        toast(`${d.errors.length} warning(s): ${d.errors.slice(0, 2).join('; ')}`, { icon: '\u26A0\uFE0F', duration: 5000 })
      }
      queryClient.invalidateQueries({ queryKey: ['securityRules'] })
      queryClient.invalidateQueries({ queryKey: ['securityRulesAnalytics'] })
    } catch (err) {
      const msg = err.response?.data?.detail || 'Failed to import rules'
      toast.error(msg)
    } finally {
      setIsImporting(false)
      setImportProgress('')
    }
    e.target.value = ''
  }
  
  const handleExport = () => {
    try {
      const params = new URLSearchParams()
      if (selectedType) params.append('rule_type', selectedType)
      if (selectedStatus) params.append('status', selectedStatus)
      const queryString = params.toString()
      const link = document.createElement('a')
      link.href = `/api/rules/export${queryString ? '?' + queryString : ''}`
      link.setAttribute('download', `detection-rules-${new Date().toISOString().split('T')[0]}.json`)
      document.body.appendChild(link)
      link.click()
      link.remove()
      toast.success('Rules export started')
    } catch (err) {
      console.error('Export failed:', err)
      toast.error('Failed to export rules')
    }
  }

  const handleExportSelected = async () => {
    if (isBulkExporting || selectedRules.size === 0) return
    setIsBulkExporting(true)
    try {
      const response = await api.post('/rules/export-selected', {
        rule_ids: [...selectedRules]
      }, {
        responseType: 'blob'
      })
      const blob = response.data instanceof Blob
        ? response.data
        : new Blob([response.data], { type: 'application/json' })
      const url = window.URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.setAttribute('download', `detection-rules-selected-${selectedRules.size}-${new Date().toISOString().split('T')[0]}.json`)
      document.body.appendChild(link)
      link.click()
      link.remove()
      setTimeout(() => window.URL.revokeObjectURL(url), 1000)
      toast.success(`Exported ${selectedRules.size} rule${selectedRules.size !== 1 ? 's' : ''}`)
    } catch (err) {
      console.error('Export selected failed:', err)
      toast.error('Failed to export selected rules')
    } finally {
      setIsBulkExporting(false)
    }
  }
  
  return (
    <div className={`p-6 ${selectedRules.size > 0 ? 'pb-24' : ''}`}>
      {/* Header */}
      <div className="flex items-center justify-between mb-6">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 bg-gradient-to-r from-teal-500 to-teal-600 rounded-lg flex items-center justify-center">
            <FiShield className="text-white" size={20} />
          </div>
          <div>
            <h1 className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Detection Engineering
            </h1>
            <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
              Manage detection rules across Elastic, Suricata, Sigma, YARA, and Splunk
            </p>
          </div>
        </div>
        
        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowAnalytics(!showAnalytics)}
            className={`p-2 rounded-lg ${showAnalytics ? 'bg-teal-500/20 text-teal-400' : isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-200 text-gray-600'}`}
            title="Toggle analytics"
          >
            <FiBarChart2 size={20} />
          </button>
          <input
            type="file"
            id="import-rules"
            accept=".json,.ndjson,.jsonl,.yml,.yaml,.yar,.yara,.rules,.rule,.conf,.spl,.toml,.csv,.txt,.zip,.tar.gz,.tgz"
            className="hidden"
            onChange={handleImport}
            disabled={isImporting}
          />
          <label
            htmlFor="import-rules"
            className={`p-2 rounded-lg flex items-center gap-1.5 ${isImporting ? 'opacity-50 cursor-wait' : 'cursor-pointer'} ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400 hover:bg-[#3a3a3a]' : 'bg-gray-200 text-gray-600 hover:bg-gray-300'}`}
            title={isImporting ? (importProgress || 'Importing...') : 'Import rules (JSON, YAML, YARA, Suricata, Splunk, CSV, ZIP)'}
            aria-label="Import rules"
          >
            {isImporting ? (
              <>
                <svg className="animate-spin h-5 w-5" viewBox="0 0 24 24">
                  <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none" />
                  <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                </svg>
                {importProgress && (
                  <span className="text-xs whitespace-nowrap">{importProgress}</span>
                )}
              </>
            ) : (
              <FiUpload size={20} />
            )}
          </label>
          <button
            onClick={handleExport}
            disabled={isExporting}
            className={`p-2 rounded-lg ${isExporting ? 'opacity-50 cursor-wait' : ''} ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400 hover:bg-[#3a3a3a]' : 'bg-gray-200 text-gray-600 hover:bg-gray-300'}`}
            title={isExporting ? 'Exporting...' : 'Export rules'}
          >
            {isExporting ? (
              <svg className="animate-spin h-5 w-5" viewBox="0 0 24 24">
                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none" />
                <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
              </svg>
            ) : (
              <FiDownload size={20} />
            )}
          </button>
          <button
            onClick={() => setShowRepositories(true)}
            className={`p-2 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400 hover:bg-[#3a3a3a]' : 'bg-gray-200 text-gray-600 hover:bg-gray-300'}`}
            title="Manage rule repositories"
          >
            <FiDatabase size={20} />
          </button>
          <button
            onClick={() => setShowBulkAudit(true)}
            className={`p-2 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400 hover:bg-[#3a3a3a]' : 'bg-gray-200 text-gray-600 hover:bg-gray-300'}`}
            title="Run Bulk Audit (rule syntax quality check across the repository)"
          >
            <FiCheckSquare size={20} />
          </button>
          <button
            onClick={() => setShowDuplicateScanner(true)}
            className={`p-2 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400 hover:bg-[#3a3a3a]' : 'bg-gray-200 text-gray-600 hover:bg-gray-300'}`}
            title="Scan for duplicate rules"
          >
            <FiLayers size={20} />
          </button>
          <button
            onClick={handleCreateRule}
            className="px-4 py-2 bg-teal-500 text-white rounded-lg hover:bg-teal-600 flex items-center gap-2"
          >
            <FiPlus size={18} />
            Add Rule
          </button>
          <button
            onClick={() => { if (aiEnabled) { setShowAIGenerator(!showAIGenerator); setShowAIChat(false) } }}
            disabled={!aiEnabled}
            className={`px-4 py-2 rounded-lg flex items-center gap-2 transition-all ${
              !aiEnabled
                ? 'opacity-40 cursor-not-allowed ' + (isDarkMode ? 'bg-[#2a2a2a] text-gray-500 border border-[#2a2a2a]' : 'bg-gray-200 text-gray-400 border border-gray-200')
                : showAIGenerator
                  ? 'bg-gradient-to-r from-teal-500 to-cyan-500 text-white'
                  : isDarkMode ? 'bg-[#2a2a2a] text-gray-400 hover:text-teal-400 hover:border-teal-500/30 border border-[#2a2a2a]' : 'bg-gray-200 text-gray-600 hover:text-teal-600 border border-gray-200 hover:border-teal-300'
            }`}
            title={aiEnabled ? 'AI-powered rule generation' : 'AI features disabled by administrator'}
          >
            <FiCpu size={18} />
            {aiEnabled ? 'AI Generate' : 'AI Off'}
          </button>
          <button
            onClick={() => { if (aiEnabled) { setShowAIChat(!showAIChat); setShowAIGenerator(false) } }}
            disabled={!aiEnabled}
            className={`p-2 rounded-lg transition-all ${
              !aiEnabled
                ? 'opacity-40 cursor-not-allowed ' + (isDarkMode ? 'bg-[#2a2a2a] text-gray-500' : 'bg-gray-200 text-gray-400')
                : showAIChat
                  ? 'bg-gradient-to-r from-teal-500 to-cyan-500 text-white'
                  : isDarkMode ? 'bg-[#2a2a2a] text-gray-400 hover:text-teal-400' : 'bg-gray-200 text-gray-600 hover:text-teal-600'
            }`}
            title={aiEnabled ? 'Detection Engineering AI Chat' : 'AI features disabled by administrator'}
          >
            <FiMessageSquare size={20} />
          </button>
        </div>
      </div>
      
      {/* Analytics Summary */}
      {showAnalytics && <AnalyticsSummary analytics={analytics} />}

      {/* Rules that analyst feedback suggests need tuning */}
      {tuningCandidates.length > 0 && !tuningDismissed && (
        <div className={`p-4 rounded-lg mb-6 border-l-4 border-amber-500 ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
          <div className="flex items-start justify-between gap-3 mb-3">
            <div>
              <h3 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Tuning candidates ({tuningCandidates.length})
              </h3>
              <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                Rules with {tuningData?.min_false_positives || 3} or more false positives in the last {tuningData?.window_days || 90} days, where false positives are at least half of the feedback. Open a rule and use {aiEnabled ? 'AI Tune' : 'its feedback'} to review a proposed change; nothing is changed automatically.
              </p>
            </div>
            <button type="button" onClick={() => setTuningDismissed(true)} className={isDarkMode ? 'text-gray-500 hover:text-gray-300' : 'text-gray-400 hover:text-gray-600'} aria-label="Hide tuning candidates" title="Hide">
              <FiX size={16} />
            </button>
          </div>
          <div className="flex flex-wrap gap-2">
            {tuningCandidates.slice(0, 8).map(candidate => (
              <button
                key={candidate.id}
                type="button"
                onClick={() => handleViewRule(candidate)}
                className={`text-left text-sm px-3 py-2 rounded-lg ${isDarkMode ? 'bg-[#0f0f0f] hover:bg-[#222] text-gray-200' : 'bg-gray-50 hover:bg-gray-100 text-gray-800'}`}
              >
                <span className="font-medium">{candidate.name}</span>
                <span className="block text-xs text-amber-500">
                  {candidate.false_positives} false positives of {candidate.feedback_events} feedback events
                </span>
              </button>
            ))}
          </div>
        </div>
      )}
      
      {/* Search and Filters */}
      <div className={`p-4 rounded-lg mb-6 ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
        <div className="flex flex-wrap gap-4">
          {/* Search */}
          <div className="flex-1 min-w-[200px] relative">
            <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" size={18} />
            <input
              ref={searchInputRef}
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search rules... (press / to focus)"
              className={`w-full pl-10 pr-4 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
            />
          </div>
          
          {/* Type Filter */}
          <select
            value={selectedType}
            onChange={(e) => setSelectedType(e.target.value)}
            className={`px-4 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
          >
            <option value="">All Types</option>
            {Object.entries(RULE_TYPES).map(([value, config]) => (
              <option key={value} value={value}>{config.label}</option>
            ))}
          </select>
          
          {/* Severity Filter */}
          <select
            value={selectedSeverity}
            onChange={(e) => setSelectedSeverity(e.target.value)}
            className={`px-4 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
          >
            <option value="">All Severities</option>
            {SEVERITIES.map(s => (
              <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>
            ))}
          </select>
          
          {/* Status Filter */}
          <select
            value={selectedStatus}
            onChange={(e) => setSelectedStatus(e.target.value)}
            className={`px-4 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
          >
            <option value="">All Statuses</option>
            {STATUSES.map(s => (
              <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>
            ))}
          </select>

          {/* MITRE ATT&CK Technique Filter */}
          <select
            value={selectedMitreTechnique}
            onChange={(e) => setSelectedMitreTechnique(e.target.value)}
            className={`px-4 py-2 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}
            aria-label="Filter by MITRE ATT&CK technique"
          >
            <option value="">All MITRE Techniques</option>
            {mitreTechniqueOptions.map(([attackId, technique]) => (
              <option key={attackId} value={attackId}>{attackId} — {technique.name}</option>
            ))}
          </select>
          
          {/* Clear Filters */}
          {(searchQuery || selectedType || selectedSeverity || selectedStatus || selectedMitreTechnique) && (
            <button
              onClick={() => {
                setSearchQuery('')
                setSelectedType('')
                setSelectedSeverity('')
                setSelectedStatus('')
                setSelectedMitreTechnique('')
              }}
              className={`px-4 py-2 rounded-lg ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400 hover:bg-[#3a3a3a]' : 'bg-gray-200 text-gray-600 hover:bg-gray-300'}`}
            >
              Clear Filters
            </button>
          )}
        </div>
      </div>
      
      {/* Rules Table */}
      <div className={`rounded-lg overflow-hidden ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
        {isLoading ? (
          <div className="flex items-center justify-center py-12">
            <div className="spinner"></div>
          </div>
        ) : rules.length === 0 ? (
          <div className="text-center py-12">
            <FiShield className={`mx-auto mb-4 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`} size={48} />
            <p className={isDarkMode ? 'text-gray-400' : 'text-gray-600'}>
              No detection rules found. Create your first rule to get started.
            </p>
          </div>
        ) : (
          <ResponsiveTable>
          <table className="w-full">
            <thead className={isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}>
              <tr>
                <th className="px-4 py-3 w-10">
                  <input
                    type="checkbox"
                    checked={rules.length > 0 && selectedRules.size === rules.length}
                    onChange={toggleSelectAll}
                    className="rounded border-gray-400 cursor-pointer accent-teal-500"
                    title={selectedRules.size === rules.length ? 'Deselect all' : 'Select all on this page'}
                    aria-label="Select all rules on this page"
                  />
                </th>
                {[
                  { field: 'rule_type', label: 'Type' },
                  { field: 'name', label: 'Name' },
                  { field: 'severity', label: 'Severity' },
                  { field: 'status', label: 'Status' },
                  { field: null, label: 'MITRE' },
                  { field: 'updated_at', label: 'Updated' },
                  { field: 'note_count', label: 'Notes' },
                ].map(col => (
                  <th
                    key={col.label}
                    className={`px-4 py-3 text-left text-xs font-medium uppercase tracking-wider select-none ${
                      col.field ? 'cursor-pointer hover:text-teal-400' : ''
                    } ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}
                    onClick={col.field ? () => handleSortColumn(col.field) : undefined}
                    aria-sort={sortField === col.field ? (sortDirection === 'asc' ? 'ascending' : 'descending') : undefined}
                  >
                    <span className="flex items-center gap-1">
                      {col.label}
                      {col.field && sortField === col.field && (
                        sortDirection === 'asc'
                          ? <FiChevronUp size={12} className="text-teal-400" />
                          : <FiChevronDown size={12} className="text-teal-400" />
                      )}
                    </span>
                  </th>
                ))}
                <th className={`px-4 py-3 text-right text-xs font-medium uppercase tracking-wider ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                  Actions
                </th>
              </tr>
              {/* Select-all-pages banner */}
              {rules.length > 0 && selectedRules.size === rules.length && !selectAllPages && totalRules > rules.length && (
                <tr>
                  <td colSpan="10" className={`px-4 py-2 text-center text-sm border-b ${
                    isDarkMode ? 'bg-teal-500/10 text-teal-300 border-[#2a2a2a]' : 'bg-teal-50 text-teal-700 border-teal-100'
                  }`}>
                    All {rules.length} rules on this page are selected.{' '}
                    <button onClick={() => setSelectAllPages(true)} className="underline font-semibold hover:text-teal-400">
                      Select all {totalRules.toLocaleString()} rules across all pages
                    </button>
                  </td>
                </tr>
              )}
              {selectAllPages && (
                <tr>
                  <td colSpan="10" className={`px-4 py-2 text-center text-sm border-b ${
                    isDarkMode ? 'bg-teal-500/15 text-teal-200 border-[#2a2a2a]' : 'bg-teal-100 text-teal-800 border-teal-200'
                  }`}>
                    All {totalRules.toLocaleString()} rules are selected.{' '}
                    <button onClick={() => { setSelectAllPages(false); setSelectedRules(new Set()) }} className="underline font-semibold hover:text-teal-400">
                      Clear selection
                    </button>
                  </td>
                </tr>
              )}
            </thead>
            <tbody className={`divide-y ${isDarkMode ? 'divide-[#2a2a2a]' : 'divide-gray-200'}`}>
              {rules.map(rule => (
                <tr 
                  key={rule.id} 
                  className={`${isDarkMode ? 'hover:bg-[#0a0a0a]' : 'hover:bg-gray-50'} ${selectedRules.has(rule.id) ? (isDarkMode ? 'bg-teal-500/10' : 'bg-teal-50') : ''} cursor-pointer`}
                  onClick={() => handleViewRule(rule)}
                >
                  <td className="px-4 py-3" onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      checked={selectedRules.has(rule.id)}
                      onChange={(e) => toggleRuleSelection(rule.id, e)}
                      className="rounded border-gray-400 cursor-pointer accent-teal-500"
                    />
                  </td>
                  <td className="px-4 py-3">
                    <RuleTypeBadge type={rule.rule_type} />
                  </td>
                  <td className="px-4 py-3">
                    <div>
                      <p className={`font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                        {rule.name}
                      </p>
                      {rule.description && (
                        <p className={`text-sm truncate max-w-md ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}
                          title={rule.description}>
                          {rule.description}
                        </p>
                      )}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <SeverityBadge severity={rule.severity} />
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge status={rule.status} />
                  </td>
                  <td className="px-4 py-3">
                    {rule.mitre_techniques?.length > 0 ? (
                      <div className="flex flex-wrap gap-1">
                        {rule.mitre_techniques.slice(0, 2).map(t => (
                          <span key={t} className="px-1.5 py-0.5 bg-blue-500/20 text-blue-400 rounded text-xs">
                            {t}
                          </span>
                        ))}
                        {rule.mitre_techniques.length > 2 && (
                          <span className="px-1.5 py-0.5 bg-gray-500/20 text-gray-400 rounded text-xs">
                            +{rule.mitre_techniques.length - 2}
                          </span>
                        )}
                      </div>
                    ) : (
                      <span className={`text-sm ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>—</span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}
                      title={rule.updated_at ? new Date(rule.updated_at).toLocaleString() : ''}>
                      {rule.updated_at ? new Date(rule.updated_at).toLocaleDateString() : '\u2014'}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                      {rule.note_count || 0}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-right">
                    <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
                      <button
                        onClick={() => handleViewRule(rule)}
                        className="p-2 text-gray-400 hover:text-blue-400"
                        title="View"
                      >
                        <FiEye size={16} />
                      </button>
                      <button
                        onClick={() => handleEditRule(rule)}
                        className="p-2 text-gray-400 hover:text-teal-400"
                        title="Edit"
                      >
                        <FiEdit2 size={16} />
                      </button>
                      <button
                        onClick={() => navigate(`/knowledge-graph?center_type=security_rule&center_id=${rule.id}&depth=2`)}
                        className="p-2 text-gray-400 hover:text-purple-400"
                        title="View in Knowledge Graph"
                      >
                        <FiShare2 size={16} />
                      </button>
                      <button
                        onClick={() => handleDeleteRule(rule)}
                        className="p-2 text-gray-400 hover:text-red-400"
                        title="Delete"
                      >
                        <FiTrash2 size={16} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          </ResponsiveTable>
        )}
      </div>
      
      {/* Pagination Controls */}
      <div className={`mt-4 flex items-center justify-between ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
        <div className="flex items-center gap-4">
          <span className="text-sm">
            Showing {Math.min((currentPage - 1) * perPage + 1, totalRules)}—{Math.min(currentPage * perPage, totalRules)} of {totalRules.toLocaleString()} rules
          </span>
          <select
            value={perPage}
            onChange={(e) => { setPerPage(Number(e.target.value)); setCurrentPage(1) }}
            className={`text-sm px-2 py-1 rounded border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white' : 'bg-white border-gray-300'}`}
          >
            <option value={25}>25 per page</option>
            <option value={50}>50 per page</option>
            <option value={100}>100 per page</option>
            <option value={200}>200 per page</option>
          </select>
        </div>
        
        <div className="flex items-center gap-1">
          <button
            onClick={() => setCurrentPage(1)}
            disabled={currentPage === 1}
            className={`px-2 py-1 rounded text-sm ${currentPage === 1 ? 'opacity-30 cursor-not-allowed' : 'hover:bg-teal-500/20 hover:text-teal-400'} ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}
          >
            First
          </button>
          <button
            onClick={() => setCurrentPage(p => Math.max(1, p - 1))}
            disabled={currentPage === 1}
            className={`px-3 py-1 rounded text-sm ${currentPage === 1 ? 'opacity-30 cursor-not-allowed' : 'hover:bg-teal-500/20 hover:text-teal-400'} ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}
          >
            Prev
          </button>
          
          {(() => {
            const pages = []
            let start = Math.max(1, currentPage - 2)
            let end = Math.min(totalPages, currentPage + 2)
            if (end - start < 4) {
              if (start === 1) end = Math.min(totalPages, start + 4)
              else start = Math.max(1, end - 4)
            }
            for (let i = start; i <= end; i++) {
              pages.push(
                <button
                  key={i}
                  onClick={() => setCurrentPage(i)}
                  className={`px-3 py-1 rounded text-sm ${i === currentPage
                    ? 'bg-teal-500 text-white'
                    : `${isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-600 hover:bg-gray-200'}`
                  }`}
                >
                  {i}
                </button>
              )
            }
            return pages
          })()}
          
          <button
            onClick={() => setCurrentPage(p => Math.min(totalPages, p + 1))}
            disabled={currentPage === totalPages}
            className={`px-3 py-1 rounded text-sm ${currentPage === totalPages ? 'opacity-30 cursor-not-allowed' : 'hover:bg-teal-500/20 hover:text-teal-400'} ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}
          >
            Next
          </button>
          <button
            onClick={() => setCurrentPage(totalPages)}
            disabled={currentPage === totalPages}
            className={`px-2 py-1 rounded text-sm ${currentPage === totalPages ? 'opacity-30 cursor-not-allowed' : 'hover:bg-teal-500/20 hover:text-teal-400'} ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}
          >
            Last
          </button>
        </div>
      </div>
      
      {/* Rule Editor Modal */}
      
      {/* Bulk Action Bar */}
      {(selectedRules.size > 0 || selectAllPages) && (
        <div className={`fixed bottom-6 left-1/2 -translate-x-1/2 z-40 px-6 py-3 rounded-xl shadow-2xl flex items-center gap-4 ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-300 shadow-lg'}`}>
          <span className={`text-sm font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
            {selectAllPages
              ? <><span className="text-red-400 font-bold">All {totalRules.toLocaleString()}</span> rules selected</>
              : <>{selectedRules.size} rule{selectedRules.size !== 1 ? 's' : ''} selected</>
            }
          </span>
          {!selectAllPages && (
            <button
              onClick={handleExportSelected}
              disabled={isBulkExporting}
              className={`px-4 py-2 rounded-lg flex items-center gap-2 text-sm font-medium ${isBulkExporting ? 'opacity-50 cursor-not-allowed' : ''} ${isDarkMode ? 'bg-blue-600 text-white hover:bg-blue-700' : 'bg-blue-500 text-white hover:bg-blue-600'}`}
            >
              {isBulkExporting ? <FiRefreshCw size={14} className="animate-spin" /> : <FiDownload size={14} />}
              {isBulkExporting ? 'Exporting...' : 'Export Selected'}
            </button>
          )}
          {!selectAllPages && (
            <button
              onClick={async () => {
                try {
                  const ids = [...selectedRules]
                  const res = await bulkAutoMitre(ids)
                  toast.success(`Updated ${res?.updated || 0} rules with MITRE techniques`)
                  queryClient.invalidateQueries({ queryKey: ['securityRules'] })
                  setSelectedRules(new Set())
                } catch { toast.error('Bulk auto-MITRE failed') }
              }}
              className={`px-4 py-2 rounded-lg flex items-center gap-2 text-sm font-medium ${isDarkMode ? 'bg-purple-600 text-white hover:bg-purple-700' : 'bg-purple-500 text-white hover:bg-purple-600'}`}
            >
              <FiCpu size={14} />
              Auto-MITRE
            </button>
          )}
          <button
            onClick={handleBulkDelete}
            disabled={isBulkDeleting}
            className={`px-4 py-2 ${selectAllPages ? 'bg-red-600 hover:bg-red-700' : 'bg-red-500 hover:bg-red-600'} text-white rounded-lg flex items-center gap-2 text-sm font-medium ${isBulkDeleting ? 'opacity-50 cursor-not-allowed' : ''}`}
          >
            {isBulkDeleting ? <FiRefreshCw size={14} className="animate-spin" /> : <FiTrash2 size={14} />}
            {isBulkDeleting ? 'Deleting...' : selectAllPages ? `Delete All ${totalRules.toLocaleString()} Rules` : 'Delete Selected'}
          </button>
          <button
            onClick={() => { setSelectedRules(new Set()); setSelectAllPages(false) }}
            className={`px-3 py-2 rounded-lg text-sm ${isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-600 hover:bg-gray-100'}`}
          >
            <FiX size={14} />
          </button>
        </div>
      )}
      
      <RuleEditorModal
        rule={selectedRule}
        isOpen={showEditor}
        onClose={() => setShowEditor(false)}
        onSave={handleSaveRule}
        isNew={isNewRule}
      />
      
      {/* Rule Detail Modal */}
      <RuleDetailModal
        rule={selectedRule}
        isOpen={showDetail}
        onClose={() => setShowDetail(false)}
        onEdit={handleEditRule}
        onRefresh={refetch}
      />
      
      {/* Repository Manager Modal */}
      <RepositoryManager
        isOpen={showRepositories}
        onClose={() => setShowRepositories(false)}
      />

      {/* D5: Bulk Rule Quality Audit Modal */}
      <BulkAuditModal
        isOpen={showBulkAudit}
        onClose={() => setShowBulkAudit(false)}
        onJumpToRule={(ruleId) => { setShowBulkAudit(false); handleEditRule({ id: ruleId }) }}
        isDarkMode={isDarkMode}
      />

      {/* Duplicate Scanner Modal */}
      <DuplicateScannerModal
        isOpen={showDuplicateScanner}
        onClose={() => setShowDuplicateScanner(false)}
        onMerge={() => { refetch(); queryClient.invalidateQueries({ queryKey: ['rulesAnalytics'] }) }}
        isDarkMode={isDarkMode}
      />

      {/* AI Flyout Panels */}
      <RuleGeneratorPanel
        isOpen={showAIGenerator}
        onApplyGenerated={(generated) => {
          setSelectedRule(null)
          setIsNewRule(true)
          setShowEditor(true)
          setShowAIGenerator(false)
          setTimeout(() => {
            window.dispatchEvent(new CustomEvent('ai-rule-generated', { detail: generated }))
          }, 100)
        }}
        onClose={() => setShowAIGenerator(false)}
      />
      <RuleChatPanel
        isOpen={showAIChat}
        onClose={() => setShowAIChat(false)}
        messagesState={chatMessagesState}
      />
    </div>
  )
}

// ============================================================================
// C5: Rule Investigation Feedback
// ============================================================================
function RuleInvestigationFeedback({ ruleId, isDarkMode }) {
  const { data: feedback, isLoading } = useQuery({
    queryKey: ['ruleInvestigationFeedback', ruleId],
    queryFn: () => getRuleInvestigationFeedback(ruleId),
  })

  if (isLoading) return <p className={`text-sm animate-pulse ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Analyzing effectiveness...</p>
  if (!feedback || !feedback.investigations?.length) return null

  const { summary, investigations } = feedback

  return (
    <div className={`p-4 rounded-lg border ${isDarkMode ? 'bg-[#0a0a0a] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
      <h4 className={`font-semibold mb-3 flex items-center gap-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
        <FiBarChart2 className="text-teal-500" size={16} />
        Rule Effectiveness
      </h4>
      <div className="grid grid-cols-3 gap-3 mb-3">
        <div className={`p-2 rounded text-center ${isDarkMode ? 'bg-[#111]' : 'bg-white'}`}>
          <p className="text-lg font-bold text-green-500">{summary?.confirmed || 0}</p>
          <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Confirmed</p>
        </div>
        <div className={`p-2 rounded text-center ${isDarkMode ? 'bg-[#111]' : 'bg-white'}`}>
          <p className="text-lg font-bold text-red-500">{summary?.false_positive || 0}</p>
          <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>False Positive</p>
        </div>
        <div className={`p-2 rounded text-center ${isDarkMode ? 'bg-[#111]' : 'bg-white'}`}>
          <p className={`text-lg font-bold ${(summary?.precision || 0) >= 50 ? 'text-green-500' : 'text-yellow-500'}`}>{summary?.precision || 0}%</p>
          <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Precision</p>
        </div>
      </div>
      <div className="space-y-1">
        {investigations.slice(0, 5).map((inv, i) => (
          <div key={i} className={`flex items-center justify-between text-xs p-1.5 rounded ${isDarkMode ? 'bg-[#111]' : 'bg-white'}`}>
            <span className={isDarkMode ? 'text-gray-300' : 'text-gray-700'}>{inv.title}</span>
            <span className={inv.status === 'Closed' ? 'text-green-500' : inv.status === 'False Positive' ? 'text-red-500' : isDarkMode ? 'text-gray-500' : 'text-gray-400'}>
              {inv.status?.replace('_', ' ')}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}
