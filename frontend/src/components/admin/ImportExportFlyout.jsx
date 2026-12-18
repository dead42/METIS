import { useState, useRef, useEffect, useCallback } from 'react'
import { useMutation } from '@tanstack/react-query'
import {
  FiX, FiUpload, FiDownload, FiFileText, FiAlertCircle, FiCheck,
  FiChevronRight, FiDatabase, FiLoader, FiInfo, FiShield, FiArrowLeft,
  FiClock, FiHardDrive, FiLayers, FiRefreshCw, FiAlertTriangle
} from 'react-icons/fi'
import toast from 'react-hot-toast'
import { previewBackup, importDatabase, exportDatabase, getImportProgress } from '../../api/client'
import { useTheme } from '../../contexts/ThemeContext'
import { replaceBackupOverride } from './backupIntegrity'

/**
 * ImportExportFlyout – A slide-out panel that manages the full database
 * import or export workflow with step-by-step progress and detailed results.
 *
 * Props:
 *   isOpen       – whether the flyout is visible
 *   onClose      – callback to close
 *   onComplete   – callback after successful import (to invalidate queries etc.)
 *   lastExportTime – ISO string of last export (for backup prompt)
 *   onExportTimeUpdate – callback to persist new export timestamp
 */
export default function ImportExportFlyout({
  isOpen,
  onClose,
  onComplete,
  lastExportTime,
  onExportTimeUpdate,
}) {
  const { isDarkMode } = useTheme()

  // ─── State ───
  const [step, setStep] = useState('select') // select | preview | confirm | processing | results
  const [importFile, setImportFile] = useState(null)
  const [importMode, setImportMode] = useState('replace')
  const [mergeUsersByEmail, setMergeUsersByEmail] = useState(false)
  const [backupPreview, setBackupPreview] = useState(null)
  const [importResults, setImportResults] = useState(null)
  const [importError, setImportError] = useState(null)
  const [elapsedTime, setElapsedTime] = useState(0)
  const [hasExportedBackup, setHasExportedBackup] = useState(false)
  const [allowMissingBackup, setAllowMissingBackup] = useState(false)
  const [importProgress, setImportProgress] = useState(null)
  const timerRef = useRef(null)
  const progressRef = useRef(null)
  const fileInputRef = useRef(null)

  // ─── Timer for processing step ───
  const startTimer = useCallback(() => {
    setElapsedTime(0)
    timerRef.current = setInterval(() => {
      setElapsedTime(prev => prev + 1)
    }, 1000)
  }, [])

  const stopTimer = useCallback(() => {
    if (timerRef.current) {
      clearInterval(timerRef.current)
      timerRef.current = null
    }
  }, [])

  useEffect(() => {
    return () => stopTimer()
  }, [stopTimer])

  // ─── Progress polling during processing ───
  useEffect(() => {
    if (step === 'processing') {
      let consecutiveFailures = 0
      const poll = async () => {
        try {
          const data = await getImportProgress()
          if (data && data.active) {
            setImportProgress(data)
          }
          consecutiveFailures = 0
        } catch {
          consecutiveFailures++
          if (consecutiveFailures >= 5) {
            toast.error('Lost connection to server during import')
            if (progressRef.current) {
              clearInterval(progressRef.current)
              progressRef.current = null
            }
          }
        }
      }
      poll() // Initial immediate poll
      progressRef.current = setInterval(poll, 1500)
      return () => {
        if (progressRef.current) {
          clearInterval(progressRef.current)
          progressRef.current = null
        }
      }
    } else {
      setImportProgress(null)
      if (progressRef.current) {
        clearInterval(progressRef.current)
        progressRef.current = null
      }
    }
  }, [step])

  // ─── Reset when opening/closing ───
  useEffect(() => {
    if (!isOpen) {
      // Small delay so animation finishes before clearing state
      const t = setTimeout(() => {
        setStep('select')
        setImportFile(null)
        setImportMode('replace')
        setMergeUsersByEmail(false)
        setBackupPreview(null)
        setImportResults(null)
        setImportError(null)
        setElapsedTime(0)
        setHasExportedBackup(false)
        setAllowMissingBackup(false)
        setImportProgress(null)
        stopTimer()
        if (progressRef.current) {
          clearInterval(progressRef.current)
          progressRef.current = null
        }
      }, 300)
      return () => clearTimeout(t)
    }
  }, [isOpen, stopTimer])

  // ─── Mutations ───
  const previewMutation = useMutation({
    mutationFn: previewBackup,
    onSuccess: (data) => {
      setBackupPreview(data)
      if (data.valid) {
        setStep('preview')
      }
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to analyze backup file')
      setBackupPreview(null)
    },
  })

  const importMutation = useMutation({
    mutationFn: ({ file, mode, mergeUsersByEmail, allowMissingBackup }) => importDatabase(file, mode, mergeUsersByEmail, allowMissingBackup),
    onSuccess: (data) => {
      stopTimer()
      setImportResults(data.details || {})
      setImportError(null)
      setStep('results')
    },
    onError: (error) => {
      stopTimer()
      setImportError(error.response?.data?.detail || 'Import failed. The transaction was rolled back — no data was modified.')
      setStep('results')
    },
  })

  const exportMutation = useMutation({
    mutationFn: exportDatabase,
    onSuccess: ({ blob, filename }) => {
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      document.body.appendChild(a)
      a.click()
      window.URL.revokeObjectURL(url)
      document.body.removeChild(a)
      const now = new Date().toISOString()
      onExportTimeUpdate?.(now)
      setHasExportedBackup(true)
      toast.success('Backup exported successfully')
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to export backup')
    },
  })

  // ─── Handlers ───
  const handleFileSelect = (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    setImportFile(file)
    setBackupPreview(null)
    setImportResults(null)
    setImportError(null)
    previewMutation.mutate(file)
  }

  const handleStartImport = () => {
    if (!importFile) return
    setStep('processing')
    startTimer()
    importMutation.mutate({ 
      file: importFile, 
      mode: importMode,
      mergeUsersByEmail: importMode === 'merge' ? mergeUsersByEmail : false,
      allowMissingBackup: replaceBackupOverride(importMode, allowMissingBackup),
    })
  }

  const handleDone = () => {
    if (importResults && !importError) {
      onComplete?.()
    }
    onClose()
  }

  const formatTime = (seconds) => {
    const m = Math.floor(seconds / 60)
    const s = seconds % 60
    return m > 0 ? `${m}m ${s}s` : `${s}s`
  }

  const formatBytes = (bytes) => {
    if (!bytes) return '0 B'
    const k = 1024
    const sizes = ['B', 'KB', 'MB', 'GB']
    const i = Math.floor(Math.log(bytes) / Math.log(k))
    return (bytes / Math.pow(k, i)).toFixed(1) + ' ' + sizes[i]
  }

  // ─── Style helpers ───
  const card = isDarkMode
    ? 'bg-[#111] border border-[#2a2a2a] rounded-lg'
    : 'bg-white border border-gray-200 rounded-lg shadow-sm'

  const muted = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const heading = isDarkMode ? 'text-white' : 'text-gray-900'
  const subtext = isDarkMode ? 'text-gray-400' : 'text-gray-600'

  // ─── Step indicators ───
  const steps = [
    { key: 'select', label: 'Upload' },
    { key: 'preview', label: 'Review' },
    { key: 'confirm', label: 'Confirm' },
    { key: 'processing', label: 'Import' },
    { key: 'results', label: 'Results' },
  ]
  const stepIndex = steps.findIndex(s => s.key === step)

  // ───────────────────────────────────────────────────────────
  //  RENDER
  // ───────────────────────────────────────────────────────────
  return (
    <>
      {/* Backdrop */}
      {isOpen && (
        <div
          className="fixed inset-0 bg-black/40 backdrop-blur-sm z-40 transition-opacity"
          onClick={step !== 'processing' ? onClose : undefined}
        />
      )}

      {/* Flyout Panel */}
      <div
        className={`fixed top-0 right-0 h-full z-50 transition-transform duration-300 ease-in-out ${
          isOpen ? 'translate-x-0' : 'translate-x-full'
        }`}
        style={{ width: 'min(560px, 95vw)' }}
      >
        <div className={`h-full flex flex-col ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'} shadow-2xl`}>
          {/* ─── Header ─── */}
          <div className={`flex-shrink-0 px-6 py-4 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className="p-2 bg-teal-500/10 rounded-lg">
                  <FiDatabase className="text-teal-500" size={20} />
                </div>
                <div>
                  <h2 className={`text-lg font-bold ${heading}`}>Database Import</h2>
                  <p className={`text-xs ${muted}`}>Import data from a backup file</p>
                </div>
              </div>
              <button
                onClick={step !== 'processing' ? onClose : undefined}
                disabled={step === 'processing'}
                className={`p-2 rounded-lg transition-colors ${
                  step === 'processing'
                    ? 'opacity-30 cursor-not-allowed'
                    : isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-200'
                }`}
              >
                <FiX size={20} className={isDarkMode ? 'text-gray-400' : 'text-gray-600'} />
              </button>
            </div>

            {/* Step indicator */}
            <div className="flex items-center gap-1 mt-4">
              {steps.map((s, i) => (
                <div key={s.key} className="flex items-center flex-1">
                  <div className="flex flex-col items-center flex-1">
                    <div
                      className={`w-full h-1.5 rounded-full transition-colors ${
                        i <= stepIndex
                          ? importError && i === steps.length - 1
                            ? 'bg-red-500'
                            : 'bg-teal-500'
                          : isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'
                      }`}
                    />
                    <span className={`text-[10px] mt-1 ${
                      i === stepIndex
                        ? 'text-teal-500 font-semibold'
                        : i < stepIndex
                          ? isDarkMode ? 'text-gray-400' : 'text-gray-500'
                          : isDarkMode ? 'text-gray-600' : 'text-gray-400'
                    }`}>
                      {s.label}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* ─── Content ─── */}
          <div className="flex-1 overflow-y-auto px-6 py-5 space-y-4">
            {/* ╔══════════════════════════════════════╗
               ║  STEP 1: FILE SELECT                 ║
               ╚══════════════════════════════════════╝ */}
            {step === 'select' && (
              <>
                {/* Drop zone */}
                <div
                  onClick={() => fileInputRef.current?.click()}
                  className={`${card} p-8 text-center cursor-pointer hover:border-teal-500/50 transition-colors group`}
                >
                  <div className="flex flex-col items-center gap-3">
                    <div className={`p-4 rounded-full transition-colors ${
                      isDarkMode ? 'bg-[#1a1a1a] group-hover:bg-teal-500/10' : 'bg-gray-100 group-hover:bg-teal-50'
                    }`}>
                      <FiUpload className={`transition-colors ${isDarkMode ? 'text-gray-500 group-hover:text-teal-400' : 'text-gray-400 group-hover:text-teal-500'}`} size={32} />
                    </div>
                    <div>
                      <p className={`font-medium ${heading}`}>
                        {importFile ? importFile.name : 'Select a backup file'}
                      </p>
                      <p className={`text-sm mt-1 ${muted}`}>
                        {importFile
                          ? formatBytes(importFile.size)
                          : 'Click to browse for a .sql backup file'}
                      </p>
                    </div>
                    {importFile && (
                      <span className="text-xs text-teal-500 font-medium">Click to change file</span>
                    )}
                  </div>
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".sql"
                    onChange={handleFileSelect}
                    className="hidden"
                  />
                </div>

                {/* Analyzing indicator */}
                {previewMutation.isPending && (
                  <div className={`${card} p-4 flex items-center gap-3`}>
                    <FiLoader className="text-teal-500 animate-spin flex-shrink-0" size={20} />
                    <div>
                      <p className={`text-sm font-medium ${heading}`}>Analyzing backup file...</p>
                      <p className={`text-xs ${muted}`}>Parsing SQL statements and counting rows</p>
                    </div>
                  </div>
                )}

                {/* Preview error */}
                {backupPreview && !backupPreview.valid && (
                  <div className={`${card} p-4 flex items-start gap-3 border-red-500/30`}>
                    <FiAlertCircle className="text-red-500 flex-shrink-0 mt-0.5" size={20} />
                    <div>
                      <p className={`text-sm font-medium text-red-500`}>Invalid Backup File</p>
                      <p className={`text-xs mt-1 ${muted}`}>{backupPreview.error}</p>
                    </div>
                  </div>
                )}
              </>
            )}

            {/* ╔══════════════════════════════════════╗
               ║  STEP 2: PREVIEW                     ║
               ╚══════════════════════════════════════╝ */}
            {step === 'preview' && backupPreview && (
              <>
                {/* File info card */}
                <div className={`${card} p-4`}>
                  <div className="flex items-center gap-3 mb-3">
                    <FiFileText className="text-teal-500" size={18} />
                    <span className={`font-semibold ${heading}`}>Backup Summary</span>
                  </div>
                  <div className="grid grid-cols-2 gap-3">
                    <InfoRow icon={FiLayers} label="Tables" value={backupPreview.table_count} isDarkMode={isDarkMode} />
                    <InfoRow icon={FiDatabase} label="Total Rows" value={backupPreview.total_rows?.toLocaleString()} isDarkMode={isDarkMode} />
                    <InfoRow icon={FiHardDrive} label="File Size" value={backupPreview.file_size_pretty} isDarkMode={isDarkMode} />
                    {backupPreview.export_date && (
                      <InfoRow icon={FiClock} label="Exported" value={new Date(backupPreview.export_date).toLocaleDateString()} isDarkMode={isDarkMode} />
                    )}
                    {backupPreview.source_instance && (
                      <InfoRow icon={FiShield} label="Source" value={backupPreview.source_instance} isDarkMode={isDarkMode} accent />
                    )}
                    <InfoRow icon={FiRefreshCw} label="Sequences" value={backupPreview.sequence_updates || 0} isDarkMode={isDarkMode} />
                  </div>
                </div>

                {/* Table breakdown */}
                {backupPreview.tables && Object.keys(backupPreview.tables).length > 0 && (
                  <div className={`${card} p-4`}>
                    <p className={`text-sm font-semibold mb-3 ${heading}`}>Tables in Backup</p>
                    <div className="space-y-1 max-h-48 overflow-y-auto pr-1">
                      {Object.entries(backupPreview.tables)
                        .sort(([, a], [, b]) => b - a)
                        .map(([table, count]) => (
                          <div key={table} className={`flex items-center justify-between py-1.5 px-2 rounded ${
                            isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'
                          }`}>
                            <span className={`text-sm font-mono ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{table}</span>
                            <span className={`text-sm font-medium tabular-nums ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{count.toLocaleString()} rows</span>
                          </div>
                        ))}
                    </div>
                  </div>
                )}

                {/* Import Mode */}
                <div className={`${card} p-4`}>
                  <p className={`text-sm font-semibold mb-3 ${heading}`}>Import Mode</p>
                  <div className="space-y-2">
                    <ModeOption
                      mode="replace"
                      selected={importMode === 'replace'}
                      onSelect={() => setImportMode('replace')}
                      title="Replace"
                      subtitle="Clear all existing data and restore from this backup"
                      icon={FiRefreshCw}
                      color="teal"
                      isDarkMode={isDarkMode}
                    />
                    <ModeOption
                      mode="merge"
                      selected={importMode === 'merge'}
                      onSelect={() => { setImportMode('merge'); setAllowMissingBackup(false) }}
                      title="Merge (Cross-Instance)"
                      subtitle="Add backup data alongside existing data with ID remapping"
                      icon={FiLayers}
                      color="blue"
                      isDarkMode={isDarkMode}
                    />
                  </div>
                </div>

                {/* Mode-specific info */}
                <div className={`${card} p-4 ${
                  importMode === 'replace'
                    ? 'border-red-500/20'
                    : 'border-blue-500/20'
                }`}>
                  {importMode === 'replace' ? (
                    <div className="flex items-start gap-3">
                      <FiAlertTriangle className="text-red-500 flex-shrink-0 mt-0.5" size={18} />
                      <div className={`text-sm ${isDarkMode ? 'text-red-400' : 'text-red-600'}`}>
                        <p className="font-semibold mb-1">Replace Mode Warning</p>
                        <ul className="space-y-1 text-xs list-disc ml-4">
                          <li>All existing data in affected tables will be <strong>permanently deleted</strong></li>
                          <li>Data from the backup will be inserted with original IDs</li>
                          <li>Database sequences will be reset to match the backup</li>
                          <li>The operation runs in a transaction — if it fails, nothing changes</li>
                        </ul>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-start gap-3">
                      <FiInfo className="text-blue-500 flex-shrink-0 mt-0.5" size={18} />
                      <div className={`text-sm ${isDarkMode ? 'text-blue-400' : 'text-blue-600'}`}>
                        <p className="font-semibold mb-1">Merge Mode Details</p>
                        <ul className="space-y-1 text-xs list-disc ml-4">
                          <li>All IDs are <strong>remapped</strong> to avoid conflicts with existing data</li>
                          <li>Foreign key relationships are preserved via remapping</li>
                          <li>Imported investigations are <strong>auto-locked</strong></li>
                          <li>Source tracking columns are populated for audit trail</li>
                          <li>The admin account is always protected (never overwritten)</li>
                        </ul>
                      </div>
                    </div>
                  )}
                </div>

                {/* User Handling Option (merge mode only) */}
                {importMode === 'merge' && (
                  <div className={`${card} p-4`}>
                    <p className={`text-sm font-semibold mb-3 ${heading}`}>User Account Handling</p>
                    <div className="space-y-3">
                      <label className={`flex items-start gap-3 p-3 rounded-lg border cursor-pointer transition-colors ${
                        !mergeUsersByEmail 
                          ? (isDarkMode ? 'border-teal-500/50 bg-teal-500/10' : 'border-teal-500 bg-teal-50')
                          : (isDarkMode ? 'border-[#2a2a2a] hover:border-[#3a3a3a]' : 'border-gray-200 hover:border-gray-300')
                      }`}>
                        <input
                          type="radio"
                          name="userHandling"
                          checked={!mergeUsersByEmail}
                          onChange={() => setMergeUsersByEmail(false)}
                          className="mt-0.5"
                        />
                        <div>
                          <p className={`text-sm font-medium ${heading}`}>Create alias accounts</p>
                          <p className={`text-xs mt-0.5 ${muted}`}>
                            If a user exists with the same email, create an alias (e.g., user+imported@domain.com). 
                            Investigations will be linked to the new alias account.
                          </p>
                        </div>
                      </label>
                      <label className={`flex items-start gap-3 p-3 rounded-lg border cursor-pointer transition-colors ${
                        mergeUsersByEmail 
                          ? (isDarkMode ? 'border-teal-500/50 bg-teal-500/10' : 'border-teal-500 bg-teal-50')
                          : (isDarkMode ? 'border-[#2a2a2a] hover:border-[#3a3a3a]' : 'border-gray-200 hover:border-gray-300')
                      }`}>
                        <input
                          type="radio"
                          name="userHandling"
                          checked={mergeUsersByEmail}
                          onChange={() => setMergeUsersByEmail(true)}
                          className="mt-0.5"
                        />
                        <div>
                          <p className={`text-sm font-medium ${heading}`}>Merge by email</p>
                          <p className={`text-xs mt-0.5 ${muted}`}>
                            If a user exists with the same email, reuse the existing account. 
                            Imported investigations will be assigned to the existing user.
                          </p>
                        </div>
                      </label>
                    </div>
                  </div>
                )}
              </>
            )}

            {/* ╔══════════════════════════════════════╗
               ║  STEP 3: CONFIRM                     ║
               ╚══════════════════════════════════════╝ */}
            {step === 'confirm' && (
              <>
                {/* Backup prompt (only for replace mode) */}
                {importMode === 'replace' && !hasExportedBackup && (
                  <div className={`${card} p-5`}>
                    <div className="flex items-center gap-3 mb-3">
                      <div className="p-2 bg-yellow-500/10 rounded-lg">
                        <FiAlertTriangle className="text-yellow-500" size={20} />
                      </div>
                      <div>
                        <p className={`font-semibold ${heading}`}>Export a backup first?</p>
                        <p className={`text-xs ${muted}`}>
                          Strongly recommended before a replace import
                        </p>
                      </div>
                    </div>
                    {lastExportTime && (
                      <p className={`text-xs mb-3 ${muted}`}>
                        Last backup: {new Date(lastExportTime).toLocaleString()}
                      </p>
                    )}
                    <button
                      onClick={() => exportMutation.mutate()}
                      disabled={exportMutation.isPending}
                      className="w-full px-4 py-2.5 bg-green-500 hover:bg-green-600 disabled:bg-gray-400 text-white rounded-lg transition-colors flex items-center justify-center gap-2 text-sm font-medium"
                    >
                      <FiDownload size={16} />
                      {exportMutation.isPending ? 'Exporting...' : 'Export Current Backup'}
                    </button>
                  </div>
                )}

                {hasExportedBackup && importMode === 'replace' && (
                  <div className={`${card} p-4 border-green-500/20 flex items-center gap-3`}>
                    <FiCheck className="text-green-500 flex-shrink-0" size={20} />
                    <div>
                      <p className={`text-sm font-medium text-green-500`}>Backup exported</p>
                      <p className={`text-xs ${muted}`}>Your current data has been saved</p>
                    </div>
                  </div>
                )}

                {/* Final confirmation summary */}
                <div className={`${card} p-5`}>
                  <p className={`font-semibold mb-4 ${heading}`}>Import Summary</p>
                  <div className={`space-y-3 text-sm ${subtext}`}>
                    <div className="flex justify-between">
                      <span>File</span>
                      <span className={`font-medium ${heading}`}>{importFile?.name}</span>
                    </div>
                    <div className="flex justify-between">
                      <span>Size</span>
                      <span className={`font-medium ${heading}`}>{backupPreview?.file_size_pretty}</span>
                    </div>
                    <div className="flex justify-between">
                      <span>Mode</span>
                      <span className={`font-medium ${importMode === 'replace' ? 'text-teal-500' : 'text-blue-500'}`}>
                        {importMode === 'replace' ? 'Replace' : 'Merge'}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span>Tables</span>
                      <span className={`font-medium ${heading}`}>{backupPreview?.table_count}</span>
                    </div>
                    <div className="flex justify-between">
                      <span>Rows to import</span>
                      <span className={`font-medium ${heading}`}>{backupPreview?.total_rows?.toLocaleString()}</span>
                    </div>
                    {backupPreview?.source_instance && (
                      <div className="flex justify-between">
                        <span>Source instance</span>
                        <span className="font-medium text-teal-500">{backupPreview.source_instance}</span>
                      </div>
                    )}
                  </div>
                </div>

                {/* Final warning */}
                <div className={`rounded-lg p-4 ${
                  importMode === 'replace'
                    ? isDarkMode ? 'bg-red-500/5 border border-red-500/20' : 'bg-red-50 border border-red-200'
                    : isDarkMode ? 'bg-blue-500/5 border border-blue-500/20' : 'bg-blue-50 border border-blue-200'
                }`}>
                  <p className={`text-xs font-medium ${
                    importMode === 'replace'
                      ? isDarkMode ? 'text-red-400' : 'text-red-600'
                      : isDarkMode ? 'text-blue-400' : 'text-blue-600'
                  }`}>
                    {importMode === 'replace'
                      ? 'This will delete all existing data and restore from the backup. The operation is wrapped in a transaction — if anything fails, the database will be rolled back to its current state.'
                      : 'Data will be added alongside your existing records. All IDs will be remapped to avoid conflicts. Imported investigations will be locked for editing.'}
                  </p>
                </div>
                {importMode === 'replace' && (
                  <label className={`flex items-start gap-2 text-sm p-4 rounded-lg ${isDarkMode ? 'bg-red-500/10 text-red-300' : 'bg-red-50 text-red-700'}`}>
                    <input type="checkbox" checked={allowMissingBackup} onChange={event => setAllowMissingBackup(event.target.checked)} className="mt-1" />
                    <span>Allow replace even if the server cannot create its safety backup. Current data may be permanently lost. Leave unchecked to stop if the safety backup fails.</span>
                  </label>
                )}
              </>
            )}

            {/* ╔══════════════════════════════════════╗
               ║  STEP 4: PROCESSING                  ║
               ╚══════════════════════════════════════╝ */}
            {step === 'processing' && (
              <div className="flex flex-col items-center justify-center py-8 space-y-5">
                {/* Spinner */}
                <div className="relative">
                  <div className="w-16 h-16 rounded-full border-4 border-teal-500/20" />
                  <div className="absolute inset-0 w-16 h-16 rounded-full border-4 border-transparent border-t-teal-500 animate-spin" />
                  <div className="absolute inset-0 flex items-center justify-center">
                    <FiDatabase className="text-teal-500" size={20} />
                  </div>
                </div>

                <div className="text-center">
                  <p className={`text-lg font-semibold ${heading}`}>
                    {importProgress?.phase_label || (importMode === 'replace' ? 'Restoring database...' : 'Merging data...')}
                  </p>
                  <p className={`text-sm mt-1 ${muted}`}>
                    {importProgress?.current_table
                      ? <span>Processing <span className="font-mono text-teal-500">{importProgress.current_table}</span></span>
                      : importMode === 'replace'
                        ? 'Clearing existing data and importing backup'
                        : 'Remapping IDs and inserting records'}
                  </p>
                </div>

                {/* Progress bar */}
                {importProgress && importProgress.percent > 0 && (
                  <div className="w-full px-2">
                    <div className="flex items-center justify-between mb-1.5">
                      <span className={`text-xs font-medium ${muted}`}>
                        {importProgress.tables_done != null && importProgress.tables_total
                          ? `Table ${importProgress.tables_done} / ${importProgress.tables_total}`
                          : 'Processing...'}
                      </span>
                      <span className="text-xs font-bold text-teal-500">{importProgress.percent}%</span>
                    </div>
                    <div className={`w-full h-2.5 rounded-full overflow-hidden ${
                      isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-200'
                    }`}>
                      <div
                        className="h-full bg-teal-500 rounded-full transition-all duration-500 ease-out"
                        style={{ width: `${Math.min(importProgress.percent, 100)}%` }}
                      />
                    </div>
                  </div>
                )}

                {/* Live row counters */}
                {importProgress && (importProgress.rows_inserted > 0 || importProgress.rows_skipped > 0 || importProgress.rows_failed > 0) && (
                  <div className="grid grid-cols-3 gap-2 w-full px-2">
                    <div className={`${card} p-3 text-center`}>
                      <p className="text-xs text-green-500 font-medium">Inserted</p>
                      <p className="text-lg font-bold text-green-500 tabular-nums">{(importProgress.rows_inserted || 0).toLocaleString()}</p>
                    </div>
                    <div className={`${card} p-3 text-center`}>
                      <p className="text-xs text-yellow-500 font-medium">Skipped</p>
                      <p className="text-lg font-bold text-yellow-500 tabular-nums">{(importProgress.rows_skipped || 0).toLocaleString()}</p>
                    </div>
                    <div className={`${card} p-3 text-center`}>
                      <p className="text-xs text-red-500 font-medium">Failed</p>
                      <p className="text-lg font-bold text-red-500 tabular-nums">{(importProgress.rows_failed || 0).toLocaleString()}</p>
                    </div>
                  </div>
                )}

                {/* Timer + file info */}
                <div className={`${card} px-5 py-3 flex items-center justify-between w-full`}>
                  <div className="flex items-center gap-2">
                    <FiClock className="text-teal-500" size={14} />
                    <span className={`font-mono text-sm ${heading}`}>{formatTime(elapsedTime)}</span>
                  </div>
                  <div className={`text-right ${muted}`}>
                    <p className="text-xs">{importFile?.name}</p>
                    <p className="text-xs">{backupPreview?.total_rows?.toLocaleString()} rows • {backupPreview?.table_count} tables</p>
                  </div>
                </div>

                <p className={`text-xs ${muted}`}>Do not close this panel or navigate away</p>
              </div>
            )}

            {/* ╔══════════════════════════════════════╗
               ║  STEP 5: RESULTS                     ║
               ╚══════════════════════════════════════╝ */}
            {step === 'results' && (
              <>
                {/* Status banner */}
                {importError ? (
                  <div className={`${card} p-5 border-red-500/30`}>
                    <div className="flex items-start gap-3">
                      <div className="p-2 bg-red-500/10 rounded-full flex-shrink-0">
                        <FiAlertCircle className="text-red-500" size={24} />
                      </div>
                      <div>
                        <p className="text-red-500 font-bold text-lg">Import Failed</p>
                        <p className={`text-sm mt-1 ${muted}`}>
                          The transaction was rolled back. No data was modified.
                        </p>
                        <p className={`text-sm mt-2 font-mono ${isDarkMode ? 'text-red-400' : 'text-red-600'}`}>
                          {importError}
                        </p>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className={`${card} p-5 border-green-500/30`}>
                    <div className="flex items-start gap-3">
                      <div className="p-2 bg-green-500/10 rounded-full flex-shrink-0">
                        <FiCheck className="text-green-500" size={24} />
                      </div>
                      <div>
                        <p className="text-green-500 font-bold text-lg">Import Successful</p>
                        <p className={`text-sm mt-1 ${muted}`}>
                          Completed in {formatTime(elapsedTime)}
                          {importMode === 'merge' && importResults?.source_instance && importResults.source_instance !== 'unknown' && (
                            <> from <span className="text-teal-500 font-medium">{importResults.source_instance}</span></>
                          )}
                        </p>
                      </div>
                    </div>
                  </div>
                )}

                {/* Stats cards */}
                {importResults && !importError && (
                  <>
                    <div className="grid grid-cols-2 gap-3">
                      <StatCard
                        label="Inserted"
                        value={importResults.total_inserted?.toLocaleString() || '0'}
                        color="green"
                        icon={FiCheck}
                        isDarkMode={isDarkMode}
                      />
                      <StatCard
                        label="Skipped"
                        value={importResults.total_skipped?.toLocaleString() || '0'}
                        color="yellow"
                        icon={FiArrowLeft}
                        isDarkMode={isDarkMode}
                      />
                      <StatCard
                        label="Failed"
                        value={importResults.total_failed?.toLocaleString() || '0'}
                        color={importResults.total_failed > 0 ? 'red' : 'gray'}
                        icon={FiAlertCircle}
                        isDarkMode={isDarkMode}
                      />
                      <StatCard
                        label="Sequences"
                        value={importResults.sequences_updated?.toString() || '0'}
                        color="blue"
                        icon={FiRefreshCw}
                        isDarkMode={isDarkMode}
                      />
                    </div>

                    {/* Source instance badge */}
                    {importResults.source_instance && importResults.source_instance !== 'unknown' && importMode === 'merge' && (
                      <div className={`${card} p-3 flex items-center gap-2`}>
                        <FiShield className="text-teal-500 flex-shrink-0" size={16} />
                        <span className={`text-sm ${subtext}`}>
                          Merged from: <span className="font-semibold text-teal-500">{importResults.source_instance}</span>
                          {' — '}imported investigations are locked for editing
                        </span>
                      </div>
                    )}

                    {/* Per-table breakdown */}
                    {importResults.tables_processed && Object.keys(importResults.tables_processed).length > 0 && (
                      <div className={card}>
                        <div className={`px-4 py-3 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                          <p className={`text-sm font-semibold ${heading}`}>Per-Table Breakdown</p>
                        </div>
                        <div className="max-h-64 overflow-y-auto">
                          {Object.entries(importResults.tables_processed).map(([table, stats]) => (
                            <div key={table} className={`flex items-center justify-between px-4 py-2.5 border-b last:border-0 ${
                              isDarkMode ? 'border-[#1a1a1a]' : 'border-gray-100'
                            }`}>
                              <span className={`text-sm font-mono ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{table}</span>
                              <div className="flex items-center gap-3 text-xs font-medium">
                                {stats.inserted > 0 && (
                                  <span className="text-green-500">{stats.inserted} added</span>
                                )}
                                {stats.skipped > 0 && (
                                  <span className="text-yellow-500">{stats.skipped} skipped</span>
                                )}
                                {stats.failed > 0 && (
                                  <span className="text-red-500">{stats.failed} failed</span>
                                )}
                                {stats.inserted === 0 && stats.skipped === 0 && stats.failed === 0 && (
                                  <span className={muted}>—</span>
                                )}
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Errors */}
                    {importResults.errors?.length > 0 && (
                      <div className={`${card} border-red-500/20`}>
                        <div className={`px-4 py-3 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'} flex items-center gap-2`}>
                          <FiAlertCircle className="text-red-500" size={14} />
                          <p className="text-sm font-semibold text-red-500">{importResults.errors.length} Error(s)</p>
                        </div>
                        <div className="max-h-40 overflow-y-auto p-3 space-y-1">
                          {importResults.errors.map((err, i) => (
                            <p key={i} className="text-xs font-mono text-red-500 break-all">{err}</p>
                          ))}
                        </div>
                      </div>
                    )}
                  </>
                )}
              </>
            )}
          </div>

          {/* ─── Footer ─── */}
          <div className={`flex-shrink-0 px-6 py-4 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
            {step === 'select' && (
              <div className="flex gap-3">
                <button
                  onClick={onClose}
                  className={`flex-1 px-4 py-2.5 rounded-lg transition-colors text-sm font-medium ${
                    isDarkMode ? 'bg-[#1a1a1a] hover:bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 hover:bg-gray-300 text-gray-700'
                  }`}
                >
                  Cancel
                </button>
              </div>
            )}

            {step === 'preview' && (
              <div className="flex gap-3">
                <button
                  onClick={() => {
                    setStep('select')
                    setBackupPreview(null)
                    setImportFile(null)
                  }}
                  className={`px-4 py-2.5 rounded-lg transition-colors text-sm font-medium flex items-center gap-2 ${
                    isDarkMode ? 'bg-[#1a1a1a] hover:bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 hover:bg-gray-300 text-gray-700'
                  }`}
                >
                  <FiArrowLeft size={14} />
                  Back
                </button>
                <button
                  onClick={() => setStep('confirm')}
                  className={`flex-1 px-4 py-2.5 rounded-lg transition-colors text-sm font-semibold flex items-center justify-center gap-2 text-white ${
                    importMode === 'replace'
                      ? 'bg-teal-500 hover:bg-teal-600'
                      : 'bg-blue-500 hover:bg-blue-600'
                  }`}
                >
                  Continue
                  <FiChevronRight size={14} />
                </button>
              </div>
            )}

            {step === 'confirm' && (
              <div className="flex gap-3">
                <button
                  onClick={() => setStep('preview')}
                  className={`px-4 py-2.5 rounded-lg transition-colors text-sm font-medium flex items-center gap-2 ${
                    isDarkMode ? 'bg-[#1a1a1a] hover:bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 hover:bg-gray-300 text-gray-700'
                  }`}
                >
                  <FiArrowLeft size={14} />
                  Back
                </button>
                <button
                  onClick={handleStartImport}
                  disabled={importMutation.isPending}
                  className={`flex-1 px-4 py-2.5 rounded-lg transition-colors text-sm font-bold flex items-center justify-center gap-2 text-white ${
                    importMode === 'replace'
                      ? 'bg-teal-500 hover:bg-teal-600 disabled:bg-gray-400'
                      : 'bg-blue-500 hover:bg-blue-600 disabled:bg-gray-400'
                  }`}
                >
                  <FiUpload size={16} />
                  {importMode === 'replace' ? 'Replace & Import' : 'Merge Import'}
                </button>
              </div>
            )}

            {step === 'processing' && (
              <div className={`text-center text-sm ${muted}`}>
                Import in progress — please wait...
              </div>
            )}

            {step === 'results' && (
              <div className="flex gap-3">
                {importError && (
                  <button
                    onClick={() => setStep('confirm')}
                    className={`px-4 py-2.5 rounded-lg transition-colors text-sm font-medium flex items-center gap-2 ${
                      isDarkMode ? 'bg-[#1a1a1a] hover:bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 hover:bg-gray-300 text-gray-700'
                    }`}
                  >
                    <FiArrowLeft size={14} />
                    Try Again
                  </button>
                )}
                <button
                  onClick={handleDone}
                  className="flex-1 px-4 py-2.5 bg-teal-500 hover:bg-teal-600 text-white rounded-lg transition-colors text-sm font-semibold flex items-center justify-center gap-2"
                >
                  <FiCheck size={16} />
                  Done
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </>
  )
}

// ─────────────────────────────────────────────────────────────
//  Sub-components
// ─────────────────────────────────────────────────────────────

function InfoRow({ icon: Icon, label, value, isDarkMode, accent }) {
  return (
    <div className={`flex items-center gap-2 py-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
      <Icon size={14} className={accent ? 'text-teal-500' : isDarkMode ? 'text-gray-600' : 'text-gray-400'} />
      <span className="text-xs">{label}:</span>
      <span className={`text-xs font-semibold ${accent ? 'text-teal-500' : isDarkMode ? 'text-white' : 'text-gray-900'}`}>
        {value}
      </span>
    </div>
  )
}

function ModeOption({ selected, onSelect, title, subtitle, icon: Icon, color, isDarkMode }) {
  const colors = {
    teal: {
      selected: 'border-teal-500 bg-teal-500/5',
      ring: 'ring-teal-500',
      dot: 'bg-teal-500',
      icon: 'text-teal-500',
    },
    blue: {
      selected: 'border-blue-500 bg-blue-500/5',
      ring: 'ring-blue-500',
      dot: 'bg-blue-500',
      icon: 'text-blue-500',
    },
  }
  const c = colors[color]

  return (
    <button
      onClick={onSelect}
      className={`w-full text-left p-3.5 rounded-lg border-2 transition-all flex items-center gap-3 ${
        selected
          ? c.selected
          : isDarkMode
            ? 'border-[#2a2a2a] hover:border-[#3a3a3a]'
            : 'border-gray-200 hover:border-gray-300'
      }`}
    >
      <div className={`w-4 h-4 rounded-full border-2 flex items-center justify-center flex-shrink-0 ${
        selected ? `border-${color}-500` : isDarkMode ? 'border-gray-600' : 'border-gray-300'
      }`}>
        {selected && <div className={`w-2 h-2 rounded-full ${c.dot}`} />}
      </div>
      <Icon className={selected ? c.icon : isDarkMode ? 'text-gray-500' : 'text-gray-400'} size={18} />
      <div>
        <p className={`text-sm font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{title}</p>
        <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{subtitle}</p>
      </div>
    </button>
  )
}

function StatCard({ label, value, color, icon: Icon, isDarkMode }) {
  const colors = {
    green: 'text-green-500 bg-green-500/10',
    yellow: 'text-yellow-500 bg-yellow-500/10',
    red: 'text-red-500 bg-red-500/10',
    blue: 'text-blue-500 bg-blue-500/10',
    gray: isDarkMode ? 'text-gray-400 bg-gray-500/10' : 'text-gray-500 bg-gray-100',
  }
  const c = colors[color] || colors.gray

  return (
    <div className={`rounded-lg p-4 ${isDarkMode ? 'bg-[#111] border border-[#2a2a2a]' : 'bg-white border border-gray-200'}`}>
      <div className="flex items-center gap-2 mb-1">
        <div className={`p-1 rounded ${c.split(' ')[1]}`}>
          <Icon className={c.split(' ')[0]} size={12} />
        </div>
        <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{label}</span>
      </div>
      <p className={`text-2xl font-bold ${c.split(' ')[0]}`}>{value}</p>
    </div>
  )
}
