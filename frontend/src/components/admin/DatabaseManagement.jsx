import { useState, useEffect, useRef } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiDatabase, FiDownload, FiUpload, FiHardDrive, FiActivity, FiAlertCircle, FiTrash2, FiX, FiCheck, FiInfo, FiFileText, FiGlobe, FiServer, FiLock, FiEye, FiEyeOff, FiLoader, FiShield, FiClock, FiZap, FiList } from 'react-icons/fi'
import toast from 'react-hot-toast'
import { getDatabaseHealth, exportDatabase, clearDatabase, remoteImportDatabase, getImportProgress, testRemoteConnection, getImportCategories, getImportHistory } from '../../api/client'
import { useAuth } from '../../contexts/AuthContext'
import { useTheme } from '../../contexts/ThemeContext'
import { useConfirm } from '../../hooks/useConfirm'
import ImportExportFlyout from './ImportExportFlyout'
import BackupIntegrityCheck from './BackupIntegrityCheck'
import { replaceBackupOverride } from './backupIntegrity'
import { remoteTransportWarning } from './remoteImport'

export default function DatabaseManagement() {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [showClearModal, setShowClearModal] = useState(false)
  const [clearCredentials, setClearCredentials] = useState({ email: '', password: '' })
  const [showBackupPrompt, setShowBackupPrompt] = useState(null) // 'clear' only now
  const [lastExportTime, setLastExportTime] = useState(() => localStorage.getItem('lastDbExportTime'))
  const [showImportFlyout, setShowImportFlyout] = useState(false)
  const [showRemoteImport, setShowRemoteImport] = useState(false)
  const [remoteForm, setRemoteForm] = useState({ remoteUrl: '', email: '', password: '', mode: 'merge', mergeUsersByEmail: true, verifyTls: true, allowPrivateRemoteImport: false, allowMissingBackup: false })
  const [showRemotePassword, setShowRemotePassword] = useState(false)
  const [remoteProgress, setRemoteProgress] = useState(null)
  const [exportElapsed, setExportElapsed] = useState(0)
  const exportTimerRef = useRef(null)
  const remoteImportIntervalRef = useRef(null)
  const [connectionTest, setConnectionTest] = useState(null) // { loading, success, error, info }
  const [importCategories, setImportCategories] = useState(null)
  const [selectedCategories, setSelectedCategories] = useState([])
  const [importResult, setImportResult] = useState(null) // detailed result after import
  const [showImportHistory, setShowImportHistory] = useState(false)
  const [importHistory, setImportHistory] = useState([])

  // Fetch database health
  const { data: healthData, isLoading, isError: healthError, refetch: refetchHealth } = useQuery({
    queryKey: ['databaseHealth'],
    queryFn: getDatabaseHealth,
    refetchInterval: 30000 // Refresh every 30 seconds
  })

  // Remote import mutation
  const remoteImportMutation = useMutation({
    mutationFn: remoteImportDatabase,
    onMutate: () => {
      setImportResult(null)
      setRemoteProgress({ phase: 'connecting', phase_label: 'Connecting...', percent: 0 })
      // Poll progress
      const interval = setInterval(async () => {
        try {
          const progress = await getImportProgress()
          if (progress.active) {
            setRemoteProgress(progress)
          }
          if (progress.phase === 'complete' || progress.phase === 'error' || !progress.active) {
            clearInterval(interval)
          }
        } catch { /* ignore */ }
      }, 1000)
      remoteImportIntervalRef.current = interval
    },
    onSuccess: (data) => {
      if (remoteImportIntervalRef.current) clearInterval(remoteImportIntervalRef.current)
      setRemoteProgress(null)
      setImportResult(data)
      queryClient.invalidateQueries()
      const d = data.details || {}
      const label = data.details?.dry_run ? 'Dry run complete' : 'Remote import complete'
      toast.success(`${label} — ${d.rows_inserted || d.total_inserted || 0} rows imported`, { duration: 6000 })
      if (data.duplicate_warning) {
        toast(data.duplicate_warning, { icon: '⚠️', duration: 8000 })
      }
    },
    onError: (error) => {
      if (remoteImportIntervalRef.current) clearInterval(remoteImportIntervalRef.current)
      setRemoteProgress(null)
      toast.error(error.response?.data?.detail || 'Remote import failed')
    }
  })

  // Test connection handler
  const handleTestConnection = async () => {
    setConnectionTest({ loading: true })
    try {
      const result = await testRemoteConnection({
        remoteUrl: remoteForm.remoteUrl,
        email: remoteForm.email,
        password: remoteForm.password,
        verifyTls: remoteForm.verifyTls,
      })
      if (result.success) {
        setConnectionTest({ success: true, info: result.remote_info })
        // Also fetch categories
        try {
          const cats = await getImportCategories()
          setImportCategories(cats)
          setSelectedCategories(Object.keys(cats))
        } catch { /* categories are optional */ }
      } else {
        setConnectionTest({ error: result.error })
      }
    } catch (err) {
      setConnectionTest({ error: err.response?.data?.detail || err.message || 'Connection failed' })
    }
  }

  // Fetch import history
  const handleShowHistory = async () => {
    setShowImportHistory(true)
    try {
      const history = await getImportHistory()
      setImportHistory(history)
    } catch { setImportHistory([]) }
  }

  // Start import with selected options
  const handleStartImport = (dryRun = false) => {
    remoteImportMutation.mutate({
      ...remoteForm,
      allowMissingBackup: replaceBackupOverride(remoteForm.mode, remoteForm.allowMissingBackup),
      selectedCategories: selectedCategories.length > 0 && importCategories && selectedCategories.length < Object.keys(importCategories).length
        ? selectedCategories : null,
      dryRun,
    })
  }

  // Export mutation
  const exportMutation = useMutation({
    mutationFn: exportDatabase,
    onSuccess: () => {
      const now = new Date().toISOString()
      setLastExportTime(now)
      localStorage.setItem('lastDbExportTime', now)
      toast.success('Database export download started — check your browser downloads')
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to export database')
    }
  })

  // Track elapsed time during export
  useEffect(() => {
    if (exportMutation.isPending) {
      setExportElapsed(0)
      exportTimerRef.current = setInterval(() => {
        setExportElapsed(prev => prev + 1)
      }, 1000)
    } else {
      if (exportTimerRef.current) {
        clearInterval(exportTimerRef.current)
        exportTimerRef.current = null
      }
    }
    return () => {
      if (exportTimerRef.current) clearInterval(exportTimerRef.current)
    }
  }, [exportMutation.isPending])

  // Stop the remote-import progress poller if the panel unmounts mid-import.
  // (onSuccess/onError already clear it on the happy path; this covers navigate-away.)
  useEffect(() => {
    return () => {
      if (remoteImportIntervalRef.current) {
        clearInterval(remoteImportIntervalRef.current)
        remoteImportIntervalRef.current = null
      }
    }
  }, [])

  // Clear database mutation
  const clearMutation = useMutation({
    mutationFn: clearDatabase,
    onSuccess: () => {
      toast.success('Database cleared successfully')
      setShowClearModal(false)
      setClearCredentials({ email: '', password: '' })
      // Invalidate all queries then redirect
      queryClient.invalidateQueries()
      setTimeout(() => {
        window.location.href = '/'
      }, 2000)
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to clear database')
    }
  })

  const handleExport = async () => {
    if (await confirm({ title: 'Export Database', message: 'Are you sure you want to export the entire database? This may take a few minutes.', severity: 'info', confirmLabel: 'Export' })) {
      exportMutation.mutate()
    }
  }

  const handleClearDatabase = () => {
    if (!clearCredentials.email || !clearCredentials.password) {
      toast.error('Please enter admin email and password')
      return
    }
    clearMutation.mutate(clearCredentials)
  }

  const handleClearWithBackupCheck = () => {
    setShowBackupPrompt('clear')
  }

  const formatBytes = (bytes) => {
    if (!bytes) return '0 B'
    const k = 1024
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB']
    const i = Math.floor(Math.log(bytes) / Math.log(k))
    return Math.round(bytes / Math.pow(k, i) * 100) / 100 + ' ' + sizes[i]
  }

  const getHealthColor = (status) => {
    if (status === 'healthy') return 'text-green-500'
    if (status === 'warning') return 'text-yellow-500'
    return 'text-red-500'
  }

  const getHealthBgColor = (status) => {
    if (status === 'healthy') return 'bg-green-500'
    if (status === 'warning') return 'bg-yellow-500'
    return 'bg-red-500'
  }

  return (
    <div className="w-full">
      <div className="mb-6">
        <h2 className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
          Database Management
        </h2>
        <p className={`mt-1 text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
          Monitor database health and manage backups
        </p>
      </div>

      {/* Database Health Section */}
      {healthError && <div role="alert" className="mb-4 text-sm text-red-500">Could not load database health{healthData ? '; displayed information may be stale' : ''}. <button onClick={() => refetchHealth()} className="underline font-medium">Retry</button></div>}
      {(isLoading || healthData) && <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
        {/* Database Size */}
        <div className={`rounded-lg p-6 ${
          isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'
        }`}>
          <div className="flex items-center gap-3 mb-4">
            <div className="p-3 bg-blue-500/10 rounded-lg">
              <FiHardDrive className="text-blue-500" size={24} />
            </div>
            <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Database Size
            </h3>
          </div>
          {isLoading ? (
            <div className="animate-pulse">
              <div className={`h-8 rounded ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`}></div>
            </div>
          ) : (
            <div>
              <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {healthData?.database_size_pretty || formatBytes(healthData?.database_size_bytes)}
              </p>
              <p className={`text-sm mt-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                Total on-disk usage
              </p>
            </div>
          )}
        </div>

        {/* Available Space */}
        <div className={`rounded-lg p-6 ${
          isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'
        }`}>
          <div className="flex items-center gap-3 mb-4">
            <div className="p-3 bg-purple-500/10 rounded-lg">
              <FiDatabase className="text-purple-500" size={24} />
            </div>
            <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              All Databases
            </h3>
          </div>
          {isLoading ? (
            <div className="animate-pulse">
              <div className={`h-8 rounded ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`}></div>
            </div>
          ) : (
            <div>
              <p className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {healthData?.disk_info?.total_databases || 'N/A'}
              </p>
              <p className={`text-sm mt-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                All databases total
              </p>
            </div>
          )}
        </div>

        {/* Health Status */}
        <div className={`rounded-lg p-6 ${
          isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'
        }`}>
          <div className="flex items-center gap-3 mb-4">
            <div className="p-3 bg-teal-500/10 rounded-lg">
              <FiActivity className="text-teal-500" size={24} />
            </div>
            <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Health Status
            </h3>
          </div>
          {isLoading ? (
            <div className="animate-pulse">
              <div className={`h-8 rounded ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'}`}></div>
            </div>
          ) : (
            <div>
              <div className="flex items-center gap-2">
                <span className={`text-2xl font-bold capitalize ${getHealthColor(healthData?.status)}`}>
                  {healthData?.status || 'Unknown'}
                </span>
                {healthData?.status === 'healthy' && (
                  <div className="flex-shrink-0 w-3 h-3 bg-green-500 rounded-full animate-pulse"></div>
                )}
              </div>
              <p className={`text-sm mt-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                {healthData?.connection_count || 0} active connections
              </p>
            </div>
          )}
        </div>
      </div>}

      {/* Usage Chart */}
      {!isLoading && healthData && (
        <div className={`rounded-lg p-6 mb-6 ${
          isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'
        }`}>
          <h3 className={`text-lg font-semibold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            Database Statistics
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Current Database</p>
              <p className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {healthData.database_size_pretty}
              </p>
            </div>
            <div>
              <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Tables</p>
              <p className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {healthData.table_count}
              </p>
            </div>
            <div>
              <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Total Rows</p>
              <p className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {healthData.total_rows?.toLocaleString() || 0}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Database Operations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4">
        {/* Export Database */}
        <div className={`rounded-lg p-4 ${
          isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'
        }`}>
          <div className="flex items-center gap-3 mb-4">
            <FiDownload className="text-green-500" size={24} />
            <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Export Data Backup
            </h3>
          </div>
          <p className={`mb-4 text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            Download all data from this database including investigations, IPAM entries, notebooks, analysts, and attachments. This is a data-only backup that can be imported into any investigation system.
          </p>
          <button
            onClick={handleExport}
            disabled={exportMutation.isPending}
            className="w-full px-4 py-3 bg-green-500 hover:bg-green-600 disabled:bg-gray-400 text-white rounded-lg transition-colors flex items-center justify-center gap-2"
          >
            <FiDownload size={20} />
            {exportMutation.isPending ? 'Exporting...' : 'Export Data Backup'}
          </button>
        </div>

        {/* Import Database */}
        <div className={`rounded-lg p-4 ${
          isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'
        }`}>
          <div className="flex items-center gap-3 mb-3">
            <FiUpload className="text-teal-500" size={24} />
            <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Import Data
            </h3>
          </div>
          <p className={`mb-3 text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            Import data from an exported SQL backup file. Supports full replace or cross-instance merge with ID remapping.
          </p>
          
          <div className="space-y-3">
            <div className={`p-3 rounded-lg flex items-start gap-2 ${
              isDarkMode ? 'bg-teal-500/10 border border-teal-500/20' : 'bg-teal-50 border border-teal-200'
            }`}>
              <FiInfo className="flex-shrink-0 mt-0.5 text-teal-500" size={18} />
              <div className={`text-sm ${isDarkMode ? 'text-teal-400' : 'text-teal-700'}`}>
                <strong>Replace:</strong> Deletes current local data and restores the backup. Export a current backup first.<br/>
                <strong>Merge:</strong> Add data with ID remapping
              </div>
            </div>

            <button
              onClick={() => setShowImportFlyout(true)}
              className="w-full px-4 py-3 bg-teal-500 hover:bg-teal-600 text-white rounded-lg transition-colors flex items-center justify-center gap-2 font-medium"
            >
              <FiUpload size={20} />
              Open Import Manager
            </button>
          </div>
        </div>

        <BackupIntegrityCheck />

        {/* Remote Import */}
        <div className={`rounded-lg p-4 ${
          isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'
        }`}>
          <div className="flex items-center gap-3 mb-3">
            <FiGlobe className="text-purple-500" size={24} />
            <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              Remote Import
            </h3>
          </div>
          <p className={`mb-3 text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            Pull data directly from another running Titanis Metis instance. Connects to the remote server, authenticates, and imports the database automatically.
          </p>
          <div className={`p-3 rounded-lg flex items-start gap-2 mb-3 ${
            isDarkMode ? 'bg-purple-500/10 border border-purple-500/20' : 'bg-purple-50 border border-purple-200'
          }`}>
            <FiServer className="flex-shrink-0 mt-0.5 text-purple-500" size={18} />
            <div className={`text-sm ${isDarkMode ? 'text-purple-400' : 'text-purple-700'}`}>
              Requires admin credentials on the remote server
            </div>
          </div>
          <button
            onClick={() => { setRemoteForm(f => ({ ...f, verifyTls: true, allowMissingBackup: false })); setShowRemoteImport(true) }}
            className="w-full px-4 py-3 bg-purple-500 hover:bg-purple-600 text-white rounded-lg transition-colors flex items-center justify-center gap-2 font-medium"
          >
            <FiGlobe size={20} />
            Connect &amp; Import
          </button>
        </div>

        {/* Clear Database - Admin Only */}
        {user?.is_admin && (
          <div className={`rounded-lg p-4 ${
            isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'
          }`}>
            <div className="flex items-center gap-3 mb-3">
              <FiTrash2 className="text-red-500" size={24} />
              <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Clear Database
              </h3>
            </div>
            <div className={`mb-3 p-3 rounded-lg flex items-start gap-2 ${
              isDarkMode ? 'bg-red-500/10 border border-red-500/20' : 'bg-red-50 border border-red-200'
            }`}>
              <FiAlertCircle className="text-red-500 flex-shrink-0 mt-0.5" size={20} />
              <div className={`text-sm ${isDarkMode ? 'text-red-400' : 'text-red-600'}`}>
                <p className="font-bold mb-1">DANGER ZONE - ADMIN ONLY</p>
                <p>This will permanently delete ALL data from the database including investigations, users, IPAM entries, and system data.</p>
                <p className="mt-1 font-semibold">Admin accounts will be preserved to maintain system access.</p>
              </div>
            </div>
            <button
              onClick={handleClearWithBackupCheck}
              className="w-full px-4 py-3 bg-red-500 hover:bg-red-600 text-white rounded-lg transition-colors flex items-center justify-center gap-2 font-semibold"
            >
              <FiTrash2 size={20} />
              Clear All Data
            </button>
          </div>
        )}
      </div>

      {/* Clear Database Confirmation Modal */}
      {showClearModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className={`rounded-xl shadow-2xl max-w-md w-full ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'}`}>
            <div className="p-6">
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-3">
                  <div className="p-3 bg-red-500/10 rounded-lg">
                    <FiAlertCircle className="text-red-500" size={24} />
                  </div>
                  <h3 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    Confirm Database Clear
                  </h3>
                </div>
                <button
                  onClick={() => {
                    setShowClearModal(false)
                    setClearCredentials({ email: '', password: '' })
                  }}
                  className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-100'}`}
                >
                  <FiX size={20} className={isDarkMode ? 'text-gray-400' : 'text-gray-600'} />
                </button>
              </div>

              <div className={`p-4 rounded-lg mb-4 ${isDarkMode ? 'bg-red-500/10 border border-red-500/20' : 'bg-red-50 border border-red-200'}`}>
                <p className={`text-sm font-semibold mb-2 ${isDarkMode ? 'text-red-400' : 'text-red-600'}`}>
                  ⚠️ THIS ACTION CANNOT BE UNDONE
                </p>
                <p className={`text-sm ${isDarkMode ? 'text-red-300' : 'text-red-700'}`}>
                  This will permanently delete:
                </p>
                <ul className={`text-sm mt-2 ml-4 list-disc ${isDarkMode ? 'text-red-300' : 'text-red-700'}`}>
                  <li>All investigations and investigation data</li>
                  <li>All non-admin user accounts and profiles</li>
                  <li>All IPAM entries and network data</li>
                  <li>All notebooks and community content</li>
                  <li>All analytics and historical data</li>
                </ul>
                <p className={`text-sm mt-2 font-semibold ${isDarkMode ? 'text-green-400' : 'text-green-700'}`}>
                  ✓ Admin accounts will be preserved
                </p>
              </div>

              <div className="mb-4">
                <p className={`text-sm font-semibold mb-3 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  Enter admin credentials to confirm:
                </p>
                <div className="space-y-3">
                  <div>
                    <label className={`text-sm font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      Admin Email
                    </label>
                    <input
                      type="email"
                      value={clearCredentials.email}
                      onChange={(e) => setClearCredentials({ ...clearCredentials, email: e.target.value })}
                      className={`w-full mt-1 px-3 py-2 rounded-lg border ${
                        isDarkMode 
                          ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' 
                          : 'bg-white border-gray-300 text-gray-900'
                      } focus:outline-none focus:ring-2 focus:ring-red-500`}
                      placeholder="admin@metis.local"
                      autoFocus
                    />
                  </div>
                  <div>
                    <label className={`text-sm font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      Admin Password
                    </label>
                    <input
                      type="password"
                      value={clearCredentials.password}
                      onChange={(e) => setClearCredentials({ ...clearCredentials, password: e.target.value })}
                      onKeyPress={(e) => {
                        if (e.key === 'Enter') {
                          handleClearDatabase()
                        }
                      }}
                      className={`w-full mt-1 px-3 py-2 rounded-lg border ${
                        isDarkMode 
                          ? 'bg-[#0a0a0a] border-[#3a3a3a] text-white' 
                          : 'bg-white border-gray-300 text-gray-900'
                      } focus:outline-none focus:ring-2 focus:ring-red-500`}
                      placeholder="Enter admin password"
                    />
                  </div>
                </div>
              </div>

              <div className="flex gap-3">
                <button
                  onClick={() => {
                    setShowClearModal(false)
                    setClearCredentials({ email: '', password: '' })
                  }}
                  className={`flex-1 px-4 py-2 rounded-lg transition-colors ${
                    isDarkMode 
                      ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-white' 
                      : 'bg-gray-200 hover:bg-gray-300 text-gray-900'
                  }`}
                >
                  Cancel
                </button>
                <button
                  onClick={handleClearDatabase}
                  disabled={clearMutation.isPending || !clearCredentials.email || !clearCredentials.password}
                  className="flex-1 px-4 py-2 bg-red-500 hover:bg-red-600 disabled:bg-gray-400 text-white rounded-lg transition-colors font-semibold flex items-center justify-center gap-2"
                >
                  <FiTrash2 size={16} />
                  {clearMutation.isPending ? 'Clearing...' : 'Clear Database'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Backup Prompt Modal — shown before clear only */}
      {showBackupPrompt === 'clear' && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className={`rounded-xl shadow-2xl max-w-md w-full ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'}`}>
            <div className="p-6">
              <div className="flex items-center gap-3 mb-4">
                <div className="p-3 bg-yellow-500/10 rounded-lg">
                  <FiAlertCircle className="text-yellow-500" size={24} />
                </div>
                <h3 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  Export Backup First?
                </h3>
              </div>

              <div className={`p-4 rounded-lg mb-4 ${isDarkMode ? 'bg-yellow-500/10 border border-yellow-500/20' : 'bg-yellow-50 border border-yellow-200'}`}>
                <p className={`text-sm ${isDarkMode ? 'text-yellow-300' : 'text-yellow-700'}`}>
                  You are about to clear the entire database.
                  It is strongly recommended to export a backup first.
                </p>
                {lastExportTime && (
                  <p className={`text-xs mt-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                    Last backup: {new Date(lastExportTime).toLocaleString()}
                  </p>
                )}
              </div>

              <div className="flex flex-col gap-2">
                <button
                  onClick={() => {
                    setShowBackupPrompt(null)
                    exportMutation.mutate()
                  }}
                  disabled={exportMutation.isPending}
                  className="w-full px-4 py-3 bg-green-500 hover:bg-green-600 disabled:bg-gray-400 text-white rounded-lg transition-colors flex items-center justify-center gap-2 font-semibold"
                >
                  <FiDownload size={18} />
                  {exportMutation.isPending ? 'Exporting...' : 'Export Backup Now'}
                </button>
                <button
                  onClick={() => {
                    setShowBackupPrompt(null)
                    setShowClearModal(true)
                  }}
                  className={`w-full px-4 py-2 rounded-lg transition-colors text-sm ${
                    isDarkMode
                      ? 'bg-[#2a2a2a] hover:bg-[#3a3a3a] text-gray-300'
                      : 'bg-gray-200 hover:bg-gray-300 text-gray-700'
                  }`}
                >
                  I already have a backup — proceed
                </button>
                <button
                  onClick={() => setShowBackupPrompt(null)}
                  className={`w-full px-4 py-2 rounded-lg transition-colors text-sm ${
                    isDarkMode
                      ? 'text-gray-500 hover:text-gray-300'
                      : 'text-gray-400 hover:text-gray-600'
                  }`}
                >
                  Cancel
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Remote Import Modal */}
      {showRemoteImport && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className={`rounded-xl shadow-2xl max-w-2xl w-full max-h-[90vh] overflow-y-auto ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'}`}>
            <div className="p-6">
              <div className="flex items-center justify-between mb-5">
                <div className="flex items-center gap-3">
                  <div className="p-3 bg-purple-500/10 rounded-lg">
                    <FiGlobe className="text-purple-500" size={24} />
                  </div>
                  <div>
                    <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Remote Import</h3>
                    <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Pull data from another instance</p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button onClick={handleShowHistory} className={`p-2 rounded-lg hover:bg-gray-500/20 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`} title="Import History">
                    <FiClock size={18} />
                  </button>
                  <button onClick={() => { setShowRemoteImport(false); setRemoteProgress(null); setImportResult(null); setConnectionTest(null); setImportCategories(null) }} className={`p-2 rounded-lg hover:bg-gray-500/20 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                    <FiX size={20} />
                  </button>
                </div>
              </div>

              {/* Import Result View */}
              {importResult ? (
                <div className="space-y-4">
                  <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-green-500/10 border border-green-500/20' : 'bg-green-50 border border-green-200'}`}>
                    <div className="flex items-center gap-2 mb-2">
                      <FiCheck className="text-green-500" size={18} />
                      <span className={`font-medium ${isDarkMode ? 'text-green-400' : 'text-green-700'}`}>
                        {importResult.details?.dry_run ? 'Dry Run Complete' : 'Import Successful'}
                      </span>
                    </div>
                    <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{importResult.message}</p>
                    {importResult.duplicate_warning && (
                      <p className={`text-sm mt-2 ${isDarkMode ? 'text-yellow-400' : 'text-yellow-600'}`}>
                        <FiAlertCircle className="inline mr-1" size={14} />{importResult.duplicate_warning}
                      </p>
                    )}
                  </div>
                  {importResult.details && (
                    <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#111] border border-[#333]' : 'bg-gray-50 border border-gray-200'}`}>
                      <h4 className={`text-sm font-medium mb-3 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Import Summary</h4>
                      <div className="grid grid-cols-3 gap-3 mb-3">
                        <div className={`text-center p-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'}`}>
                          <div className="text-lg font-bold text-green-500">{importResult.details.total_inserted || importResult.details.rows_inserted || 0}</div>
                          <div className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Inserted</div>
                        </div>
                        <div className={`text-center p-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'}`}>
                          <div className="text-lg font-bold text-yellow-500">{importResult.details.total_skipped || importResult.details.rows_skipped || 0}</div>
                          <div className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Skipped</div>
                        </div>
                        <div className={`text-center p-2 rounded ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'}`}>
                          <div className="text-lg font-bold text-red-500">{importResult.details.total_failed || importResult.details.rows_failed || 0}</div>
                          <div className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Failed</div>
                        </div>
                      </div>
                      {importResult.details.tables_processed && (
                        <div className={`max-h-40 overflow-y-auto text-xs space-y-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                          {Object.entries(importResult.details.tables_processed).map(([table, info]) => (
                            <div key={table} className="flex justify-between">
                              <span>{table}</span>
                              <span>{typeof info === 'object' ? `${info.inserted || 0} ins / ${info.skipped || 0} skip` : info}</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                  <div className="flex gap-3">
                    <button
                      onClick={() => { setImportResult(null); setConnectionTest(null); setImportCategories(null) }}
                      className="flex-1 px-4 py-2.5 bg-purple-500 hover:bg-purple-600 text-white rounded-lg font-medium"
                    >
                      New Import
                    </button>
                    <button
                      onClick={() => { setShowRemoteImport(false); setImportResult(null); setConnectionTest(null); setImportCategories(null) }}
                      className={`flex-1 px-4 py-2.5 rounded-lg font-medium border ${isDarkMode ? 'border-[#333] text-gray-400 hover:bg-[#2a2a2a]' : 'border-gray-300 text-gray-600 hover:bg-gray-100'}`}
                    >
                      Close
                    </button>
                  </div>
                </div>
              ) : remoteProgress ? (
                <div className="space-y-4">
                  <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-[#111]' : 'bg-gray-50'}`}>
                    <div className="flex items-center gap-3 mb-3">
                      <div className="animate-spin w-5 h-5 border-2 border-purple-500 border-t-transparent rounded-full" />
                      <span className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                        {remoteProgress.phase_label || 'Processing...'}
                      </span>
                    </div>
                    <div className="w-full bg-gray-700/30 rounded-full h-2">
                      <div className="bg-purple-500 h-2 rounded-full transition-all duration-500" style={{ width: `${remoteProgress.percent || 0}%` }} />
                    </div>
                    <div className={`flex justify-between mt-2 text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                      <span>{remoteProgress.percent || 0}%</span>
                      {remoteProgress.rows_inserted > 0 && <span>{remoteProgress.rows_inserted} rows imported</span>}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="space-y-4">
                  {/* Connection fields */}
                  <div>
                    <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      <FiServer className="inline mr-1.5" size={14} />Remote Server URL
                    </label>
                    <input
                      type="text"
                      placeholder="https://192.168.1.100:3000"
                      value={remoteForm.remoteUrl}
                      onChange={e => { setRemoteForm(f => ({ ...f, remoteUrl: e.target.value })); setConnectionTest(null) }}
                      className={`w-full px-3 py-2.5 rounded-lg border text-sm ${
                        isDarkMode ? 'bg-[#111] border-[#333] text-white placeholder-gray-600' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                      } focus:ring-2 focus:ring-purple-500 focus:border-transparent`}
                    />
                  </div>
                  <div>
                    <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      Admin Email
                    </label>
                    <input
                      type="email"
                      placeholder="admin@metis.local"
                      value={remoteForm.email}
                      onChange={e => { setRemoteForm(f => ({ ...f, email: e.target.value })); setConnectionTest(null) }}
                      className={`w-full px-3 py-2.5 rounded-lg border text-sm ${
                        isDarkMode ? 'bg-[#111] border-[#333] text-white placeholder-gray-600' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                      } focus:ring-2 focus:ring-purple-500 focus:border-transparent`}
                    />
                  </div>
                  <div>
                    <label className={`block text-sm font-medium mb-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      <FiLock className="inline mr-1.5" size={14} />Admin Password
                    </label>
                    <div className="relative">
                      <input
                        type={showRemotePassword ? 'text' : 'password'}
                        value={remoteForm.password}
                        onChange={e => { setRemoteForm(f => ({ ...f, password: e.target.value })); setConnectionTest(null) }}
                        className={`w-full px-3 py-2.5 pr-10 rounded-lg border text-sm ${
                          isDarkMode ? 'bg-[#111] border-[#333] text-white' : 'bg-white border-gray-300 text-gray-900'
                        } focus:ring-2 focus:ring-purple-500 focus:border-transparent`}
                      />
                      <button
                        type="button"
                        onClick={() => setShowRemotePassword(!showRemotePassword)}
                        className={`absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded ${isDarkMode ? 'text-gray-500 hover:text-gray-300' : 'text-gray-400 hover:text-gray-600'}`}
                      >
                        {showRemotePassword ? <FiEyeOff size={16} /> : <FiEye size={16} />}
                      </button>
                    </div>
                  </div>

                  {/* TLS Verify + Test Connection */}
                  <div className="flex items-center gap-3">
                    <label className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                      <input
                        type="checkbox"
                        checked={remoteForm.verifyTls}
                        onChange={e => setRemoteForm(f => ({ ...f, verifyTls: e.target.checked }))}
                        className="rounded"
                      />
                      <FiShield className="inline" size={14} />Verify TLS Certificate
                    </label>
                    <div className="flex-1" />
                    <button
                      onClick={handleTestConnection}
                      disabled={!remoteForm.remoteUrl || !remoteForm.email || !remoteForm.password || connectionTest?.loading}
                      className={`px-3 py-1.5 text-sm rounded-lg font-medium border transition-all disabled:opacity-40 ${
                        isDarkMode ? 'border-[#333] text-purple-400 hover:bg-purple-500/10' : 'border-gray-300 text-purple-600 hover:bg-purple-50'
                      }`}
                    >
                      {connectionTest?.loading ? <FiLoader className="animate-spin inline" size={14} /> : <FiZap className="inline mr-1" size={14} />}
                      {connectionTest?.loading ? 'Testing...' : 'Test Connection'}
                    </button>
                  </div>
                  {remoteTransportWarning(remoteForm.remoteUrl, remoteForm.verifyTls) && <p role="status" className={`text-xs ${isDarkMode ? 'text-amber-300' : 'text-amber-700'}`}>{remoteTransportWarning(remoteForm.remoteUrl, remoteForm.verifyTls)}</p>}

                  <label className={`flex items-start gap-2 text-sm ${isDarkMode ? 'text-amber-300' : 'text-amber-700'}`}>
                    <input
                      type="checkbox"
                      checked={remoteForm.allowPrivateRemoteImport}
                      onChange={e => setRemoteForm(f => ({ ...f, allowPrivateRemoteImport: e.target.checked }))}
                      className="mt-0.5 rounded"
                    />
                    <span>Allow private/LAN IP for this import <span className="block text-xs opacity-80">Only enable for a trusted remote server on your private network.</span></span>
                  </label>

                  {/* Connection test result */}
                  {connectionTest && !connectionTest.loading && (
                    <div className={`p-3 rounded-lg text-sm ${
                      connectionTest.success
                        ? isDarkMode ? 'bg-green-500/10 border border-green-500/20 text-green-400' : 'bg-green-50 border border-green-200 text-green-700'
                        : isDarkMode ? 'bg-red-500/10 border border-red-500/20 text-red-400' : 'bg-red-50 border border-red-200 text-red-700'
                    }`}>
                      {connectionTest.success ? (
                        <><FiCheck className="inline mr-1.5" size={14} />Connected successfully</>
                      ) : (
                        <><FiAlertCircle className="inline mr-1.5" size={14} />{connectionTest.error}</>
                      )}
                    </div>
                  )}

                  {/* Import Mode */}
                  <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#111] border border-[#333]' : 'bg-gray-50 border border-gray-200'}`}>
                    <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Import Mode</label>
                    <div className="flex gap-3">
                      <button
                        onClick={() => setRemoteForm(f => ({ ...f, mode: 'merge', allowMissingBackup: false }))}
                        className={`flex-1 px-3 py-2 rounded-lg text-sm font-medium border transition-all ${
                          remoteForm.mode === 'merge'
                            ? 'bg-purple-500/20 border-purple-500 text-purple-400'
                            : isDarkMode ? 'border-[#333] text-gray-400 hover:border-gray-500' : 'border-gray-300 text-gray-600 hover:border-gray-400'
                        }`}
                      >
                        Merge
                      </button>
                      <button
                        onClick={() => setRemoteForm(f => ({ ...f, mode: 'replace' }))}
                        className={`flex-1 px-3 py-2 rounded-lg text-sm font-medium border transition-all ${
                          remoteForm.mode === 'replace'
                            ? 'bg-red-500/20 border-red-500 text-red-400'
                            : isDarkMode ? 'border-[#333] text-gray-400 hover:border-gray-500' : 'border-gray-300 text-gray-600 hover:border-gray-400'
                        }`}
                      >
                        Replace
                      </button>
                    </div>
                    {remoteForm.mode === 'merge' && (
                      <label className={`flex items-center gap-2 mt-3 text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                        <input
                          type="checkbox"
                          checked={remoteForm.mergeUsersByEmail}
                          onChange={e => setRemoteForm(f => ({ ...f, mergeUsersByEmail: e.target.checked }))}
                          className="rounded"
                        />
                        Match existing users by email
                      </label>
                    )}
                    {remoteForm.mode === 'replace' && (
                      <div className={`mt-2 text-sm ${isDarkMode ? 'text-red-400' : 'text-red-700'}`}>
                        <p>Warning: Replace mode will clear all local data before importing.</p>
                        <label className="flex items-start gap-2 mt-2">
                          <input type="checkbox" className="mt-1" checked={remoteForm.allowMissingBackup} onChange={event => setRemoteForm(f => ({ ...f, allowMissingBackup: event.target.checked }))} />
                          <span>Allow replace even if the server cannot create its safety backup. Current data may be permanently lost. Leave unchecked to stop if the safety backup fails.</span>
                        </label>
                      </div>
                    )}
                  </div>

                  {/* Selective Import Categories */}
                  {importCategories && remoteForm.mode === 'merge' && (
                    <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#111] border border-[#333]' : 'bg-gray-50 border border-gray-200'}`}>
                      <div className="flex items-center justify-between mb-2">
                        <label className={`text-sm font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                          <FiList className="inline mr-1.5" size={14} />Selective Import
                        </label>
                        <button
                          onClick={() => setSelectedCategories(prev =>
                            prev.length === Object.keys(importCategories).length ? [] : Object.keys(importCategories)
                          )}
                          className={`text-xs ${isDarkMode ? 'text-purple-400' : 'text-purple-600'}`}
                        >
                          {selectedCategories.length === Object.keys(importCategories).length ? 'Deselect All' : 'Select All'}
                        </button>
                      </div>
                      <div className="grid grid-cols-2 gap-1.5">
                        {Object.entries(importCategories).map(([key, cat]) => (
                          <label key={key} className={`flex items-center gap-2 text-sm p-1.5 rounded ${isDarkMode ? 'text-gray-400 hover:bg-[#1a1a1a]' : 'text-gray-600 hover:bg-gray-100'}`}>
                            <input
                              type="checkbox"
                              checked={selectedCategories.includes(key)}
                              onChange={e => setSelectedCategories(prev =>
                                e.target.checked ? [...prev, key] : prev.filter(c => c !== key)
                              )}
                              className="rounded"
                            />
                            {cat.label}
                            <span className={`text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>({cat.table_count})</span>
                          </label>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Action buttons */}
                  <div className="flex gap-3 pt-2">
                    <button
                      onClick={() => { setShowRemoteImport(false); setConnectionTest(null); setImportCategories(null) }}
                      className={`px-4 py-2.5 rounded-lg font-medium border ${
                        isDarkMode ? 'border-[#333] text-gray-400 hover:bg-[#2a2a2a]' : 'border-gray-300 text-gray-600 hover:bg-gray-100'
                      }`}
                    >
                      Cancel
                    </button>
                    {remoteForm.mode === 'merge' && (
                      <button
                        onClick={() => handleStartImport(true)}
                        disabled={!remoteForm.remoteUrl || !remoteForm.email || !remoteForm.password || remoteImportMutation.isPending}
                        className={`px-4 py-2.5 rounded-lg font-medium border disabled:opacity-40 ${
                          isDarkMode ? 'border-[#333] text-yellow-400 hover:bg-yellow-500/10' : 'border-gray-300 text-yellow-600 hover:bg-yellow-50'
                        }`}
                      >
                        <FiEye className="inline mr-1.5" size={14} />Dry Run
                      </button>
                    )}
                    <button
                      onClick={() => handleStartImport(false)}
                      disabled={!remoteForm.remoteUrl || !remoteForm.email || !remoteForm.password || remoteImportMutation.isPending}
                      className="flex-1 px-4 py-2.5 bg-purple-500 hover:bg-purple-600 disabled:bg-gray-500 disabled:cursor-not-allowed text-white rounded-lg font-medium flex items-center justify-center gap-2"
                    >
                      <FiGlobe size={16} />
                      {remoteImportMutation.isPending ? 'Importing...' : 'Start Import'}
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Import History Modal */}
      {showImportHistory && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className={`rounded-xl shadow-2xl max-w-3xl w-full max-h-[80vh] overflow-y-auto ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'}`}>
            <div className="p-6">
              <div className="flex items-center justify-between mb-5">
                <div className="flex items-center gap-3">
                  <div className="p-3 bg-purple-500/10 rounded-lg">
                    <FiClock className="text-purple-500" size={24} />
                  </div>
                  <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Import History</h3>
                </div>
                <button onClick={() => setShowImportHistory(false)} className={`p-2 rounded-lg hover:bg-gray-500/20 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                  <FiX size={20} />
                </button>
              </div>
              {importHistory.length === 0 ? (
                <p className={`text-sm text-center py-8 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>No import history found</p>
              ) : (
                <div className="space-y-2">
                  {importHistory.map((item, idx) => (
                    <div key={item.id || idx} className={`p-3 rounded-lg border ${isDarkMode ? 'bg-[#111] border-[#333]' : 'bg-gray-50 border-gray-200'}`}>
                      <div className="flex items-center justify-between mb-1">
                        <div className="flex items-center gap-2">
                          <span className={`text-xs px-2 py-0.5 rounded-full font-medium ${
                            item.status === 'completed' ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400'
                          }`}>{item.status}</span>
                          <span className={`text-sm font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{item.mode} import</span>
                        </div>
                        <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                          {item.created_at ? new Date(item.created_at).toLocaleString() : ''}
                        </span>
                      </div>
                      <div className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                        From: {item.source_url || item.source_instance || 'Unknown'} | By: {item.performed_by_name || 'Unknown'}
                        {item.total_inserted > 0 && ` | ${item.total_inserted} inserted`}
                        {item.total_skipped > 0 && ` | ${item.total_skipped} skipped`}
                      </div>
                      {item.error_message && (
                        <p className={`text-xs mt-1 ${isDarkMode ? 'text-red-400' : 'text-red-600'}`}>{item.error_message}</p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Export Progress Modal */}
      {exportMutation.isPending && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm flex items-center justify-center z-50">
          <div className={`rounded-xl p-8 max-w-md w-full mx-4 shadow-2xl ${
            isDarkMode ? 'bg-[#1e1e1e] border border-[#333]' : 'bg-white border border-gray-200'
          }`}>
            <div className="flex flex-col items-center text-center">
              {/* Spinner */}
              <div className="relative mb-6">
                <div className="w-16 h-16 rounded-full border-4 border-green-500/20"></div>
                <div className="absolute inset-0 w-16 h-16 rounded-full border-4 border-transparent border-t-green-500 animate-spin"></div>
                <FiDownload className="absolute inset-0 m-auto text-green-500" size={24} />
              </div>

              <h3 className={`text-xl font-bold mb-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Exporting Database
              </h3>
              <p className={`text-sm mb-4 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                Generating backup file with all investigations, IPAM entries, notebooks, and attachments...
              </p>

              {/* Elapsed Time */}
              <div className={`w-full rounded-lg p-4 mb-4 ${
                isDarkMode ? 'bg-[#252525]' : 'bg-gray-50'
              }`}>
                <div className="flex items-center justify-between">
                  <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Elapsed Time</span>
                  <span className={`text-lg font-mono font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    {Math.floor(exportElapsed / 60).toString().padStart(2, '0')}:{(exportElapsed % 60).toString().padStart(2, '0')}
                  </span>
                </div>
                {healthData?.database_size_pretty && (
                  <div className="flex items-center justify-between mt-2">
                    <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Database Size</span>
                    <span className={`text-sm font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      {healthData.database_size_pretty}
                    </span>
                  </div>
                )}
              </div>

              <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                Please do not close this page. The download will start automatically when ready.
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Import/Export Flyout */}
      <ImportExportFlyout
        isOpen={showImportFlyout}
        onClose={() => setShowImportFlyout(false)}
        onComplete={() => queryClient.invalidateQueries()}
        lastExportTime={lastExportTime}
        onExportTimeUpdate={(time) => {
          setLastExportTime(time)
          localStorage.setItem('lastDbExportTime', time)
        }}
      />

      {/* Database Statistics */}
      {!isLoading && healthData?.stats && (
        <div className={`rounded-lg p-6 mt-6 ${
          isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'
        }`}>
          <h3 className={`text-lg font-semibold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            Database Statistics
          </h3>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div>
              <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Investigations</p>
              <p className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {healthData.stats.investigations || 0}
              </p>
            </div>
            <div>
              <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>IPAM Entries</p>
              <p className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {healthData.stats.ipam_entries || 0}
              </p>
            </div>
            <div>
              <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Analysts</p>
              <p className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {healthData.stats.analysts || 0}
              </p>
            </div>
            <div>
              <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Total Tables</p>
              <p className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                {healthData.stats.total_tables || 0}
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
