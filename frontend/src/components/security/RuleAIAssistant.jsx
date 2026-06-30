import { useState, useRef, useEffect, useCallback, useMemo } from 'react'
import {
  FiCpu, FiZap, FiCheckCircle, FiTarget, FiMessageSquare,
  FiX, FiChevronDown, FiChevronUp, FiCopy, FiCheck,
  FiLoader, FiAlertTriangle, FiSend, FiTrash2, FiDownload,
  FiShield, FiBookOpen, FiEdit3, FiRefreshCw
} from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAIFeature } from '../../contexts/AIFeatureContext'
import { aiExplainRule, aiGenerateRule, aiValidateRule, aiAutoMitre, aiRuleChat } from '../../api/client'
import ReactMarkdown from 'react-markdown'

// Strip AI thinking tags from response
const stripThinkingTags = (text) => {
  if (!text) return ''
  return text.replace(/<think>[\s\S]*?<\/think>/gi, '').replace(/<\/?think>/gi, '').trim()
}

// ═══════════════════════════════════════════════════════════════════════════
// Module-scope constants (hoisted out of render — no re-allocation)
// ═══════════════════════════════════════════════════════════════════════════

const GENERATOR_RULE_TYPES = [
  { value: 'sigma', label: 'Sigma', color: 'text-orange-400 bg-orange-500/20 border-orange-500/30' },
  { value: 'suricata', label: 'Suricata', color: 'text-green-400 bg-green-500/20 border-green-500/30' },
  { value: 'yara', label: 'YARA', color: 'text-red-400 bg-red-500/20 border-red-500/30' },
  { value: 'elastic', label: 'Elastic', color: 'text-cyan-400 bg-cyan-500/20 border-cyan-500/30' },
  { value: 'splunk', label: 'Splunk', color: 'text-purple-400 bg-purple-500/20 border-purple-500/30' },
]

const EXAMPLE_PROMPTS = [
  'Detect PowerShell encoded command execution',
  'Alert on DNS tunneling activity',
  'Detect lateral movement via PsExec',
  'Find suspicious outbound traffic to known C2 ports',
  'Detect credential dumping from LSASS',
  'Alert on brute force authentication attempts',
]

const GENERIC_STARTERS = [
  'Help me write a Sigma rule for detecting lateral movement',
  'What Suricata rules would detect DNS tunneling?',
  'Generate a YARA rule for detecting packed PE files',
  'How do I detect credential dumping with Elastic EQL?',
  'Best practices for Splunk detection rules',
  'Explain MITRE T1059.001 and how to detect it',
]

const MAX_CHAT_HISTORY = 20

// ═══════════════════════════════════════════════════════════════════════════
// Shared Flyout Shell
// ═══════════════════════════════════════════════════════════════════════════

function FlyoutPanel({ isOpen, onClose, title, icon: Icon, children, width = 'w-[480px]' }) {
  const { isDarkMode } = useTheme()

  useEffect(() => {
    if (!isOpen) return
    const onKey = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [isOpen, onClose])

  // Prevent body scroll while flyout is open
  useEffect(() => {
    if (isOpen) {
      document.body.style.overflow = 'hidden'
      return () => { document.body.style.overflow = '' }
    }
  }, [isOpen])

  if (!isOpen) return null

  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-label={title}>
      {/* Backdrop */}
      <div className="fixed inset-0 bg-black/40 transition-opacity" onClick={onClose} />
      {/* Panel */}
      <div
        className={`relative ${width} h-full flex flex-col shadow-2xl animate-slide-in-right
          ${isDarkMode ? 'bg-[#0d1117] border-l border-[#2a2a2a]' : 'bg-white border-l border-gray-200'}`}
        style={{ animation: 'slideInRight 0.2s ease-out' }}
      >
        {/* Header */}
        <div className={`flex items-center justify-between px-5 py-3.5 border-b flex-shrink-0 ${
          isDarkMode ? 'bg-gradient-to-r from-teal-500/10 to-cyan-500/10 border-[#2a2a2a]' : 'bg-teal-50 border-teal-100'
        }`}>
          <div className="flex items-center gap-2.5">
            <div className="w-7 h-7 rounded-lg bg-gradient-to-r from-teal-500 to-cyan-500 flex items-center justify-center">
              {Icon && <Icon className="text-white" size={14} />}
            </div>
            <span className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{title}</span>
          </div>
          <button
            onClick={onClose}
            className={`p-1.5 rounded-lg hover:bg-teal-500/20 transition-colors ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}
            aria-label="Close panel"
          >
            <FiX size={18} />
          </button>
        </div>
        {/* Body */}
        <div className="flex-1 overflow-hidden flex flex-col min-h-0">
          {children}
        </div>
      </div>
      <style>{`
        @keyframes slideInRight {
          from { transform: translateX(100%); }
          to   { transform: translateX(0); }
        }
      `}</style>
    </div>
  )
}


// ═══════════════════════════════════════════════════════════════════════════
// 1. EXPLAIN PANEL — in-place rule explanation for the RuleDetailModal
// ═══════════════════════════════════════════════════════════════════════════

export function RuleExplainButton({ rule, className = '' }) {
  const { isDarkMode } = useTheme()
  const { aiEnabled } = useAIFeature()
  const [open, setOpen] = useState(false)
  const [loading, setLoading] = useState(false)
  const [explanation, setExplanation] = useState(null)
  const [error, setError] = useState(null)
  const [copied, setCopied] = useState(false)
  const abortRef = useRef(null)

  // Reset cached state when rule changes (stale-state fix)
  useEffect(() => {
    setExplanation(null)
    setError(null)
    setOpen(false)
    setCopied(false)
  }, [rule?.id])

  // Cleanup abort controller on unmount
  useEffect(() => {
    return () => { if (abortRef.current) abortRef.current.abort() }
  }, [])

  const handleExplain = async () => {
    if (explanation) { setOpen(!open); return }
    if (abortRef.current) abortRef.current.abort()
    const controller = new AbortController()
    abortRef.current = controller
    setLoading(true)
    setError(null)
    setOpen(true)
    try {
      const res = await aiExplainRule({
        rule_id: rule.id,
        rule_content: rule.rule_content,
        rule_type: rule.rule_type,
        rule_name: rule.name,
        severity: rule.severity,
        description: rule.description,
      })
      if (!controller.signal.aborted) setExplanation(res)
    } catch (e) {
      if (!controller.signal.aborted) {
        setError(e?.response?.data?.detail || e.message || 'Failed to explain rule')
      }
    } finally {
      if (!controller.signal.aborted) setLoading(false)
    }
  }

  const handleRefresh = async () => {
    if (abortRef.current) abortRef.current.abort()
    const controller = new AbortController()
    abortRef.current = controller
    setExplanation(null)
    setError(null)
    setLoading(true)
    try {
      const res = await aiExplainRule({
        rule_id: rule.id,
        rule_content: rule.rule_content,
        rule_type: rule.rule_type,
        rule_name: rule.name,
        severity: rule.severity,
        description: rule.description,
      })
      if (!controller.signal.aborted) setExplanation(res)
    } catch (e) {
      if (!controller.signal.aborted) {
        setError(e?.response?.data?.detail || e.message || 'Failed to explain rule')
      }
    } finally {
      if (!controller.signal.aborted) setLoading(false)
    }
  }

  const copyText = () => {
    if (explanation?.explanation) {
      navigator.clipboard.writeText(explanation.explanation)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    }
  }

  return (
    <div className={className}>
      <button
        onClick={aiEnabled ? handleExplain : undefined}
        disabled={loading || !aiEnabled}
        className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm font-medium transition-all
          ${!aiEnabled ? 'opacity-40 cursor-not-allowed bg-gray-500/10 text-gray-500 border border-gray-500/20'
            : loading ? 'opacity-60 cursor-wait bg-gradient-to-r from-blue-500/20 to-cyan-500/20 text-blue-400 border border-blue-500/30'
            : 'hover:scale-[1.02] bg-gradient-to-r from-blue-500/20 to-cyan-500/20 text-blue-400 border border-blue-500/30 hover:border-blue-400/50'
          }`}
        title={aiEnabled ? 'AI-powered rule explanation' : 'AI features disabled by administrator'}
        aria-label={aiEnabled ? 'Explain this rule with AI' : 'AI features disabled'}
      >
        {!aiEnabled ? <><FiCpu size={14} /> AI Off</>
          : loading ? <><FiLoader className="animate-spin" size={14} /> Analyzing...</>
          : <><FiBookOpen size={14} /> {explanation ? (open ? 'Hide Explanation' : 'Show Explanation') : 'Explain Rule'}</>
        }
      </button>

      {open && (
        <div className={`mt-3 rounded-lg border overflow-hidden ${
          isDarkMode ? 'bg-[#0d1117] border-blue-500/20' : 'bg-blue-50 border-blue-200'
        }`}>
          <div className={`flex items-center justify-between px-4 py-2.5 border-b ${
            isDarkMode ? 'bg-blue-500/10 border-blue-500/20' : 'bg-blue-100 border-blue-200'
          }`}>
            <div className="flex items-center gap-2">
              <FiCpu className="text-blue-400" size={14} />
              <span className={`text-sm font-medium ${isDarkMode ? 'text-blue-300' : 'text-blue-700'}`}>
                AI Explanation
              </span>
              {explanation && (
                <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                  ({explanation.model}{explanation.duration_ms ? ` · ${(explanation.duration_ms / 1000).toFixed(1)}s` : ''})
                </span>
              )}
            </div>
            <div className="flex items-center gap-1">
              {explanation && (
                <>
                  <button onClick={handleRefresh}
                    className={`p-1.5 rounded hover:bg-blue-500/20 transition-colors ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}
                    title="Re-analyze rule" aria-label="Refresh explanation">
                    <FiRefreshCw size={13} />
                  </button>
                  <button onClick={copyText}
                    className={`p-1.5 rounded hover:bg-blue-500/20 transition-colors ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}
                    title="Copy explanation" aria-label="Copy to clipboard">
                    {copied ? <FiCheck size={13} className="text-green-400" /> : <FiCopy size={13} />}
                  </button>
                </>
              )}
              <button onClick={() => setOpen(false)}
                className={`p-1.5 rounded hover:bg-blue-500/20 transition-colors ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}
                aria-label="Close explanation">
                <FiX size={14} />
              </button>
            </div>
          </div>
          <div className="px-4 py-3 max-h-[500px] overflow-y-auto">
            {loading && (
              <div className="flex items-center gap-3 py-6 justify-center">
                <FiLoader className="animate-spin text-blue-400" size={20} />
                <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                  Analyzing rule logic, MITRE mappings, and detection coverage...
                </span>
              </div>
            )}
            {error && (
              <div className="flex items-center gap-2 py-3 text-red-400" role="alert">
                <FiAlertTriangle size={16} />
                <span className="text-sm">{error}</span>
              </div>
            )}
            {explanation && (
              <div className={`prose prose-sm max-w-none ${isDarkMode ? 'prose-invert' : ''}`}>
                <ReactMarkdown>{stripThinkingTags(explanation.explanation)}</ReactMarkdown>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}


// ═══════════════════════════════════════════════════════════════════════════
// 2. VALIDATE BUTTON — inline rule validation
// ═══════════════════════════════════════════════════════════════════════════

export function RuleValidateButton({ ruleContent, ruleType, className = '' }) {
  const { isDarkMode } = useTheme()
  const { aiEnabled } = useAIFeature()
  const [open, setOpen] = useState(false)
  const [loading, setLoading] = useState(false)
  const [validation, setValidation] = useState(null)
  const [error, setError] = useState(null)
  const [copied, setCopied] = useState(false)
  const abortRef = useRef(null)

  useEffect(() => {
    return () => { if (abortRef.current) abortRef.current.abort() }
  }, [])

  const handleValidate = async () => {
    if (!ruleContent?.trim()) return
    if (abortRef.current) abortRef.current.abort()
    const controller = new AbortController()
    abortRef.current = controller
    setLoading(true)
    setError(null)
    setOpen(true)
    setValidation(null)
    try {
      const res = await aiValidateRule({ rule_content: ruleContent, rule_type: ruleType })
      if (!controller.signal.aborted) setValidation(res)
    } catch (e) {
      if (!controller.signal.aborted) {
        setError(e?.response?.data?.detail || e.message || 'Validation failed')
      }
    } finally {
      if (!controller.signal.aborted) setLoading(false)
    }
  }

  const copyResult = () => {
    if (validation?.validation) {
      navigator.clipboard.writeText(validation.validation)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    }
  }

  return (
    <div className={className}>
      <button
        onClick={aiEnabled ? handleValidate : undefined}
        disabled={loading || !ruleContent?.trim() || !aiEnabled}
        className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm font-medium transition-all
          ${!aiEnabled ? 'opacity-40 cursor-not-allowed bg-gray-500/10 text-gray-500 border border-gray-500/20'
            : loading ? 'opacity-60 cursor-wait bg-gradient-to-r from-green-500/20 to-emerald-500/20 text-green-400 border border-green-500/30'
            : !ruleContent?.trim() ? 'opacity-40 cursor-not-allowed bg-gradient-to-r from-green-500/20 to-emerald-500/20 text-green-400 border border-green-500/30'
            : 'hover:scale-[1.02] bg-gradient-to-r from-green-500/20 to-emerald-500/20 text-green-400 border border-green-500/30 hover:border-green-400/50'
          }`}
        title={aiEnabled ? 'AI-powered rule validation' : 'AI features disabled by administrator'}
        aria-label={aiEnabled ? 'Validate rule with AI' : 'AI features disabled'}
      >
        {!aiEnabled ? <><FiCpu size={14} /> AI Off</>
          : loading ? <><FiLoader className="animate-spin" size={14} /> Validating...</>
          : <><FiCheckCircle size={14} /> Validate Rule</>
        }
      </button>

      {open && (
        <div className={`mt-3 rounded-lg border overflow-hidden ${
          isDarkMode ? 'bg-[#0d1117] border-green-500/20' : 'bg-green-50 border-green-200'
        }`}>
          <div className={`flex items-center justify-between px-4 py-2.5 border-b ${
            isDarkMode ? 'bg-green-500/10 border-green-500/20' : 'bg-green-100 border-green-200'
          }`}>
            <div className="flex items-center gap-2">
              <FiCheckCircle className="text-green-400" size={14} />
              <span className={`text-sm font-medium ${isDarkMode ? 'text-green-300' : 'text-green-700'}`}>
                Rule Validation
              </span>
              {validation && (
                <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                  ({validation.model}{validation.duration_ms ? ` · ${(validation.duration_ms / 1000).toFixed(1)}s` : ''})
                </span>
              )}
            </div>
            <div className="flex items-center gap-1">
              {validation && (
                <button onClick={copyResult}
                  className={`p-1.5 rounded hover:bg-green-500/20 transition-colors ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}
                  title="Copy validation result" aria-label="Copy validation">
                  {copied ? <FiCheck size={13} className="text-green-400" /> : <FiCopy size={13} />}
                </button>
              )}
              <button onClick={() => setOpen(false)}
                className={`p-1.5 rounded hover:bg-green-500/20 transition-colors ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}
                aria-label="Close validation">
                <FiX size={14} />
              </button>
            </div>
          </div>
          <div className="px-4 py-3 max-h-[400px] overflow-y-auto">
            {loading && (
              <div className="flex items-center gap-3 py-6 justify-center">
                <FiLoader className="animate-spin text-green-400" size={20} />
                <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                  Checking syntax, logic, performance, and evasion risks...
                </span>
              </div>
            )}
            {error && (
              <div className="flex items-center gap-2 py-3 text-red-400" role="alert">
                <FiAlertTriangle size={16} /> <span className="text-sm">{error}</span>
              </div>
            )}
            {validation && (
              <div className={`prose prose-sm max-w-none ${isDarkMode ? 'prose-invert' : ''}`}>
                <ReactMarkdown>{stripThinkingTags(validation.validation)}</ReactMarkdown>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}


// ═══════════════════════════════════════════════════════════════════════════
// 3. AUTO-MITRE BUTTON — auto-populate MITRE fields
// ═══════════════════════════════════════════════════════════════════════════

export function AutoMitreButton({ ruleContent, ruleType, ruleName, description, onApply, className = '' }) {
  const { isDarkMode } = useTheme()
  const { aiEnabled } = useAIFeature()
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)
  const [showResult, setShowResult] = useState(false)
  const [copied, setCopied] = useState(false)
  const abortRef = useRef(null)

  // Reset when ruleContent changes (stale-state fix)
  useEffect(() => {
    setResult(null)
    setError(null)
    setShowResult(false)
  }, [ruleContent])

  useEffect(() => {
    return () => { if (abortRef.current) abortRef.current.abort() }
  }, [])

  const handleAutoMitre = async () => {
    if (!ruleContent?.trim()) return
    if (abortRef.current) abortRef.current.abort()
    const controller = new AbortController()
    abortRef.current = controller
    setLoading(true)
    setError(null)
    setResult(null)
    setShowResult(true)
    try {
      const res = await aiAutoMitre({
        rule_content: ruleContent,
        rule_type: ruleType,
        rule_name: ruleName || '',
        description: description || '',
      })
      if (!controller.signal.aborted) setResult(res.mappings)
    } catch (e) {
      if (!controller.signal.aborted) {
        setError(e?.response?.data?.detail || e.message || 'Auto-mapping failed')
      }
    } finally {
      if (!controller.signal.aborted) setLoading(false)
    }
  }

  const applyMappings = () => {
    if (result && onApply) {
      onApply({
        mitre_techniques: result.mitre_techniques || [],
        mitre_tactics: result.mitre_tactics || [],
      })
      setShowResult(false)
    }
  }

  const copyMappings = () => {
    if (result) {
      const text = `Techniques: ${(result.mitre_techniques || []).join(', ')}\nTactics: ${(result.mitre_tactics || []).join(', ')}`
      navigator.clipboard.writeText(text)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    }
  }

  return (
    <div className={className}>
      <button
        onClick={aiEnabled ? handleAutoMitre : undefined}
        disabled={loading || !ruleContent?.trim() || !aiEnabled}
        className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm font-medium transition-all
          ${!aiEnabled ? 'opacity-40 cursor-not-allowed bg-gray-500/10 text-gray-500 border border-gray-500/20'
            : loading ? 'opacity-60 cursor-wait bg-gradient-to-r from-purple-500/20 to-violet-500/20 text-purple-400 border border-purple-500/30'
            : !ruleContent?.trim() ? 'opacity-40 cursor-not-allowed bg-gradient-to-r from-purple-500/20 to-violet-500/20 text-purple-400 border border-purple-500/30'
            : 'hover:scale-[1.02] bg-gradient-to-r from-purple-500/20 to-violet-500/20 text-purple-400 border border-purple-500/30 hover:border-purple-400/50'
          }`}
        title={aiEnabled ? 'Auto-detect MITRE ATT&CK mappings' : 'AI features disabled by administrator'}
        aria-label={aiEnabled ? 'Auto-detect MITRE mappings' : 'AI features disabled'}
      >
        {!aiEnabled ? <><FiCpu size={14} /> AI Off</>
          : loading ? <><FiLoader className="animate-spin" size={14} /> Mapping...</>
          : <><FiTarget size={14} /> Auto-MITRE</>
        }
      </button>

      {showResult && (
        <div className={`mt-3 rounded-lg border overflow-hidden ${
          isDarkMode ? 'bg-[#0d1117] border-purple-500/20' : 'bg-purple-50 border-purple-200'
        }`}>
          <div className={`flex items-center justify-between px-4 py-2.5 border-b ${
            isDarkMode ? 'bg-purple-500/10 border-purple-500/20' : 'bg-purple-100 border-purple-200'
          }`}>
            <div className="flex items-center gap-2">
              <FiTarget className="text-purple-400" size={14} />
              <span className={`text-sm font-medium ${isDarkMode ? 'text-purple-300' : 'text-purple-700'}`}>
                MITRE ATT&CK Mappings
              </span>
            </div>
            <div className="flex items-center gap-1">
              {result && (
                <button onClick={copyMappings}
                  className={`p-1.5 rounded hover:bg-purple-500/20 transition-colors ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}
                  title="Copy mappings" aria-label="Copy MITRE mappings">
                  {copied ? <FiCheck size={13} className="text-green-400" /> : <FiCopy size={13} />}
                </button>
              )}
              <button onClick={() => setShowResult(false)}
                className={`p-1.5 rounded hover:bg-purple-500/20 transition-colors ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}
                aria-label="Close MITRE mappings">
                <FiX size={14} />
              </button>
            </div>
          </div>
          <div className="px-4 py-3">
            {loading && (
              <div className="flex items-center gap-3 py-4 justify-center">
                <FiLoader className="animate-spin text-purple-400" size={20} />
                <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                  Analyzing rule for MITRE ATT&CK mappings...
                </span>
              </div>
            )}
            {error && (
              <div className="flex items-center gap-2 py-3 text-red-400" role="alert">
                <FiAlertTriangle size={16} /> <span className="text-sm">{error}</span>
              </div>
            )}
            {result && (
              <div className="space-y-3">
                {result.mitre_techniques?.length > 0 && (
                  <div>
                    <p className={`text-xs font-medium mb-1.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Techniques</p>
                    <div className="flex flex-wrap gap-1.5">
                      {result.mitre_techniques.map(t => (
                        <span key={t} className="px-2 py-0.5 rounded-full text-xs font-mono bg-purple-500/20 text-purple-300 border border-purple-500/30">
                          {t}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
                {result.mitre_tactics?.length > 0 && (
                  <div>
                    <p className={`text-xs font-medium mb-1.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Tactics</p>
                    <div className="flex flex-wrap gap-1.5">
                      {result.mitre_tactics.map(t => (
                        <span key={t} className="px-2 py-0.5 rounded-full text-xs bg-violet-500/20 text-violet-300 border border-violet-500/30">
                          {t}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
                {result.confidence && (
                  <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                    Confidence: <span className={`font-medium ${
                      result.confidence === 'high' ? 'text-green-400' :
                      result.confidence === 'medium' ? 'text-yellow-400' : 'text-red-400'
                    }`}>{result.confidence}</span>
                    {result.reasoning && ` — ${result.reasoning}`}
                  </p>
                )}
                {onApply && (
                  <button
                    onClick={applyMappings}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm font-medium
                      bg-purple-500 text-white hover:bg-purple-600 transition-colors"
                    aria-label="Apply MITRE mappings to rule"
                  >
                    <FiCheck size={14} /> Apply to Rule
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}


// ═══════════════════════════════════════════════════════════════════════════
// 4. RULE GENERATOR PANEL — AI-powered full rule generation (Flyout)
// ═══════════════════════════════════════════════════════════════════════════

export function RuleGeneratorPanel({ onApplyGenerated, onClose, isOpen }) {
  const { isDarkMode } = useTheme()
  const [prompt, setPrompt] = useState('')
  const [ruleType, setRuleType] = useState('sigma')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)
  const inputRef = useRef(null)
  const abortRef = useRef(null)

  useEffect(() => {
    if (isOpen) setTimeout(() => inputRef.current?.focus(), 100)
  }, [isOpen])

  useEffect(() => {
    return () => { if (abortRef.current) abortRef.current.abort() }
  }, [])

  const handleGenerate = async () => {
    if (!prompt.trim() || loading) return
    if (abortRef.current) abortRef.current.abort()
    const controller = new AbortController()
    abortRef.current = controller
    setLoading(true)
    setError(null)
    setResult(null)
    try {
      const res = await aiGenerateRule({ prompt: prompt.trim(), rule_type: ruleType })
      if (controller.signal.aborted) return
      if (res.generated) {
        setResult(res)
      } else if (res.error) {
        setError(res.error)
      }
    } catch (e) {
      if (!controller.signal.aborted) {
        setError(e?.response?.data?.detail || e.message || 'Generation failed')
      }
    } finally {
      if (!controller.signal.aborted) setLoading(false)
    }
  }

  const handleApply = () => {
    if (result?.generated && onApplyGenerated) {
      onApplyGenerated(result.generated)
    }
  }

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      handleGenerate()
    }
  }

  return (
    <FlyoutPanel isOpen={isOpen} onClose={onClose} title="AI Rule Generator" icon={FiZap}>
      <div className="flex flex-col h-full overflow-y-auto">
        {/* Rule Type Selector */}
        <div className="px-5 pt-4 pb-2">
          <p className={`text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Rule Type</p>
          <div className="flex flex-wrap gap-2">
            {GENERATOR_RULE_TYPES.map(t => (
              <button
                key={t.value}
                onClick={() => setRuleType(t.value)}
                className={`px-3 py-1 rounded-full text-xs font-medium border transition-all ${
                  ruleType === t.value
                    ? t.color + ' ring-1 ring-current'
                    : isDarkMode ? 'text-gray-500 bg-[#1a1a1a] border-[#2a2a2a] hover:text-gray-300' : 'text-gray-500 bg-gray-100 border-gray-200 hover:text-gray-700'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>
        </div>

        {/* Prompt Input */}
        <div className="px-5 py-3">
          <textarea
            ref={inputRef}
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Describe what the rule should detect..."
            rows={3}
            className={`w-full px-3 py-2.5 rounded-lg text-sm resize-none border transition-colors ${
              isDarkMode
                ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white placeholder:text-gray-600 focus:border-teal-500/50'
                : 'bg-gray-50 border-gray-200 text-gray-900 placeholder:text-gray-400 focus:border-teal-500'
            } outline-none`}
          />

          {!result && !loading && (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {EXAMPLE_PROMPTS.map((ep, i) => (
                <button
                  key={i}
                  onClick={() => setPrompt(ep)}
                  className={`text-xs px-2.5 py-1 rounded-full border transition-colors ${
                    isDarkMode
                      ? 'text-gray-500 bg-[#1a1a1a] border-[#2a2a2a] hover:text-teal-400 hover:border-teal-500/30'
                      : 'text-gray-500 bg-white border-gray-200 hover:text-teal-600 hover:border-teal-300'
                  }`}
                >
                  {ep}
                </button>
              ))}
            </div>
          )}

          <button
            onClick={handleGenerate}
            disabled={loading || !prompt.trim()}
            className={`mt-3 w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg text-sm font-semibold transition-all
              ${loading ? 'opacity-70 cursor-wait' : !prompt.trim() ? 'opacity-40 cursor-not-allowed' : 'hover:brightness-110'}
              bg-gradient-to-r from-teal-500 to-cyan-500 text-white`}
          >
            {loading ? (
              <><FiLoader className="animate-spin" size={15} /> Generating {ruleType.charAt(0).toUpperCase() + ruleType.slice(1)} Rule...</>
            ) : (
              <><FiZap size={15} /> Generate Rule</>
            )}
          </button>
        </div>

        {/* Error */}
        {error && (
          <div className="px-5 pb-3">
            <div className="flex items-start gap-2 p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm" role="alert">
              <FiAlertTriangle size={16} className="flex-shrink-0 mt-0.5" />
              <span className="whitespace-pre-wrap">{error}</span>
            </div>
          </div>
        )}

        {/* Result */}
        {result?.generated && (
          <div className={`mx-5 mb-4 rounded-lg border overflow-hidden ${
            isDarkMode ? 'bg-[#161b22] border-teal-500/20' : 'bg-teal-50/50 border-teal-200'
          }`}>
            <div className={`px-4 py-2.5 border-b ${isDarkMode ? 'border-teal-500/20' : 'border-teal-200'}`}>
              <div className="flex items-center justify-between">
                <span className={`text-sm font-semibold ${isDarkMode ? 'text-teal-300' : 'text-teal-700'}`}>
                  Generated: {result.generated.name}
                </span>
                <span className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
                  {result.model}{result.duration_ms ? ` · ${(result.duration_ms / 1000).toFixed(1)}s` : ''}
                </span>
              </div>
              <p className={`text-xs mt-0.5 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                {result.generated.description}
              </p>
            </div>

            <div className="px-4 py-3 space-y-2 text-sm max-h-[300px] overflow-y-auto">
              <div className="flex flex-wrap gap-1.5">
                <span className={`px-2 py-0.5 rounded text-xs font-medium ${
                  { critical: 'bg-red-500/20 text-red-400', high: 'bg-orange-500/20 text-orange-400',
                    medium: 'bg-yellow-500/20 text-yellow-400', low: 'bg-blue-500/20 text-blue-400'
                  }[result.generated.severity] || 'bg-gray-500/20 text-gray-400'
                }`}>{result.generated.severity}</span>
                <span className="px-2 py-0.5 rounded text-xs font-medium bg-teal-500/20 text-teal-400">
                  {result.generated.rule_type}
                </span>
                {result.generated.false_positive_rate && (
                  <span className="px-2 py-0.5 rounded text-xs bg-gray-500/20 text-gray-400">
                    FP: {result.generated.false_positive_rate}
                  </span>
                )}
              </div>
              {result.generated.mitre_techniques?.length > 0 && (
                <div className="flex flex-wrap gap-1">
                  {result.generated.mitre_techniques.map(t => (
                    <span key={t} className="px-1.5 py-0.5 rounded text-xs font-mono bg-purple-500/15 text-purple-300">
                      {t}
                    </span>
                  ))}
                </div>
              )}
              <pre className={`text-xs p-3 rounded-lg overflow-x-auto max-h-[180px] ${
                isDarkMode ? 'bg-[#0d1117] text-gray-300' : 'bg-gray-900 text-gray-200'
              }`}>
                {result.generated.rule_content}
              </pre>
            </div>

            <div className={`flex items-center gap-2 px-4 py-3 border-t ${isDarkMode ? 'border-teal-500/20' : 'border-teal-200'}`}>
              <button
                onClick={handleApply}
                className="flex-1 flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold
                  bg-teal-500 text-white hover:bg-teal-600 transition-colors"
              >
                <FiDownload size={14} /> Load into Rule Editor
              </button>
              <button
                onClick={() => { setResult(null); setPrompt('') }}
                className={`px-3 py-2 rounded-lg text-sm ${
                  isDarkMode ? 'bg-[#1a1a1a] text-gray-400 hover:text-white' : 'bg-gray-200 text-gray-600 hover:text-gray-900'
                } transition-colors`}
                aria-label="Clear result"
              >
                <FiTrash2 size={14} />
              </button>
            </div>
          </div>
        )}
      </div>
    </FlyoutPanel>
  )
}


// ═══════════════════════════════════════════════════════════════════════════
// 5. RULE CHAT PANEL — conversational assistant (Flyout)
// ═══════════════════════════════════════════════════════════════════════════

export function RuleChatPanel({ ruleContext, onClose, isOpen, messagesState }) {
  const { isDarkMode } = useTheme()
  // Lift state: if caller provides messagesState, use it; else use local
  const [localMessages, setLocalMessages] = useState([])
  const messages = messagesState ? messagesState[0] : localMessages
  const setMessages = messagesState ? messagesState[1] : setLocalMessages
  const [input, setInput] = useState('')
  const [loading, setLoading] = useState(false)
  const bottomRef = useRef(null)
  const inputRef = useRef(null)
  const abortRef = useRef(null)

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [messages])

  useEffect(() => {
    if (isOpen) setTimeout(() => inputRef.current?.focus(), 100)
  }, [isOpen])

  useEffect(() => {
    return () => { if (abortRef.current) abortRef.current.abort() }
  }, [])

  const starters = useMemo(() => {
    if (!ruleContext) return GENERIC_STARTERS
    const conversionTarget = ruleContext.rule_type === 'sigma' ? 'Suricata'
      : ruleContext.rule_type === 'suricata' ? 'Sigma'
      : ruleContext.rule_type === 'yara' ? 'Sigma'
      : ruleContext.rule_type === 'elastic' ? 'Sigma'
      : 'Sigma'
    return [
      'Explain this rule in simple terms',
      'How could an attacker evade this detection?',
      'Suggest improvements to reduce false positives',
      `Convert this to ${conversionTarget} format`,
      'What MITRE techniques does this cover?',
      'Write a more aggressive version of this rule',
    ]
  }, [ruleContext?.rule_type, ruleContext?.name])

  const sendMessage = async (text) => {
    const userMsg = text || input.trim()
    if (!userMsg || loading) return

    if (abortRef.current) abortRef.current.abort()
    const controller = new AbortController()
    abortRef.current = controller

    const newUserMsg = { role: 'user', content: userMsg }
    setMessages(prev => [...prev, newUserMsg])
    setInput('')
    setLoading(true)

    try {
      const trimmedHistory = [...messages, newUserMsg].slice(-MAX_CHAT_HISTORY)
      const res = await aiRuleChat({
        message: userMsg,
        history: trimmedHistory,
        rule_context: ruleContext || undefined,
      })
      if (!controller.signal.aborted) {
        setMessages(prev => [...prev, {
          role: 'assistant',
          content: res.response,
          model: res.model,
          duration_ms: res.duration_ms,
        }])
      }
    } catch (e) {
      if (!controller.signal.aborted) {
        setMessages(prev => [...prev, {
          role: 'assistant',
          content: `Error: ${e?.response?.data?.detail || e.message || 'Request failed'}`,
          error: true,
        }])
      }
    } finally {
      if (!controller.signal.aborted) {
        setLoading(false)
        inputRef.current?.focus()
      }
    }
  }

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      sendMessage()
    }
  }

  return (
    <FlyoutPanel isOpen={isOpen} onClose={onClose} title="Detection Engineering Chat" icon={FiMessageSquare}>
      <div className="flex flex-col h-full">
        {/* Rule context banner */}
        {ruleContext && (
          <div className={`px-4 py-2 flex items-center gap-2 border-b flex-shrink-0 ${
            isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'
          }`}>
            <span className={`text-xs px-2 py-0.5 rounded-full ${isDarkMode ? 'bg-teal-500/20 text-teal-400' : 'bg-teal-100 text-teal-700'}`}>
              {ruleContext.rule_type}
            </span>
            <span className={`text-xs truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}
              title={ruleContext.name}>
              {ruleContext.name}
            </span>
          </div>
        )}

        {/* Controls */}
        {messages.length > 0 && (
          <div className={`px-4 py-1.5 flex justify-end border-b flex-shrink-0 ${
            isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'
          }`}>
            <button onClick={() => setMessages([])}
              className={`flex items-center gap-1 px-2 py-1 rounded text-xs transition-colors ${
                isDarkMode ? 'text-gray-500 hover:text-red-400 hover:bg-red-500/10' : 'text-gray-400 hover:text-red-500 hover:bg-red-50'
              }`}
              aria-label="Clear chat history">
              <FiTrash2 size={11} /> Clear
            </button>
          </div>
        )}

        {/* Messages */}
        <div className="flex-1 overflow-y-auto px-4 py-3 space-y-4 min-h-0" role="log">
          {messages.length === 0 && (
            <div className="space-y-3 pt-2">
              <div className="text-center">
                <FiCpu className={`mx-auto mb-2 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`} size={28} />
                <p className={`text-sm font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                  {ruleContext ? 'Ask me about this rule' : 'How can I help with detection engineering?'}
                </p>
              </div>
              <div className="grid grid-cols-1 gap-1.5">
                {starters.map((s, i) => (
                  <button
                    key={i}
                    onClick={() => sendMessage(s)}
                    className={`text-left text-xs px-3 py-2 rounded-lg border transition-colors ${
                      isDarkMode
                        ? 'text-gray-400 bg-[#1a1a1a] border-[#2a2a2a] hover:text-teal-400 hover:border-teal-500/30'
                        : 'text-gray-600 bg-gray-50 border-gray-200 hover:text-teal-600 hover:border-teal-300'
                    }`}
                  >
                    {s}
                  </button>
                ))}
              </div>
            </div>
          )}

          {messages.map((msg, i) => (
            <div key={i} className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}>
              <div className={`max-w-[90%] rounded-lg px-3 py-2 text-sm ${
                msg.role === 'user'
                  ? (isDarkMode ? 'bg-teal-500/20 text-teal-100 border border-teal-500/30' : 'bg-teal-100 text-teal-900')
                  : msg.error
                    ? (isDarkMode ? 'bg-red-500/10 text-red-300 border border-red-500/20' : 'bg-red-50 text-red-700')
                    : (isDarkMode ? 'bg-[#161b22] text-gray-200 border border-[#2a2a2a]' : 'bg-gray-50 text-gray-800 border border-gray-200')
              }`}>
                {msg.role === 'assistant' ? (
                  <div className={`prose prose-sm max-w-none ${isDarkMode ? 'prose-invert' : ''}`}>
                    <ReactMarkdown>{stripThinkingTags(msg.content)}</ReactMarkdown>
                  </div>
                ) : (
                  <p className="whitespace-pre-wrap">{msg.content}</p>
                )}
                {msg.model && (
                  <p className={`text-[10px] mt-1.5 text-right ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
                    {msg.model}{msg.duration_ms ? ` · ${(msg.duration_ms / 1000).toFixed(1)}s` : ''}
                  </p>
                )}
              </div>
            </div>
          ))}

          {loading && (
            <div className="flex justify-start">
              <div className={`rounded-lg px-3 py-2 text-sm ${isDarkMode ? 'bg-[#161b22] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
                <div className="flex items-center gap-2">
                  <FiLoader className="animate-spin text-teal-400" size={14} />
                  <span className={isDarkMode ? 'text-gray-400' : 'text-gray-600'}>Thinking...</span>
                </div>
              </div>
            </div>
          )}

          <div ref={bottomRef} />
        </div>

        {/* Input */}
        <div className={`px-4 py-3 border-t flex-shrink-0 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div className="flex items-end gap-2">
            <textarea
              ref={inputRef}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder="Ask about rules, MITRE techniques, detection logic..."
              rows={1}
              className={`flex-1 px-3 py-2 rounded-lg text-sm resize-none border outline-none transition-colors ${
                isDarkMode
                  ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white placeholder:text-gray-600 focus:border-teal-500/50'
                  : 'bg-gray-50 border-gray-200 text-gray-900 placeholder:text-gray-400 focus:border-teal-500'
              }`}
              style={{ maxHeight: '120px' }}
              onInput={(e) => {
                e.target.style.height = 'auto'
                e.target.style.height = Math.min(e.target.scrollHeight, 120) + 'px'
              }}
            />
            <button
              onClick={() => sendMessage()}
              disabled={loading || !input.trim()}
              className={`p-2 rounded-lg transition-all ${
                loading || !input.trim()
                  ? 'opacity-40 cursor-not-allowed bg-gray-500/20 text-gray-500'
                  : 'bg-teal-500 text-white hover:bg-teal-600'
              }`}
              aria-label="Send message"
            >
              <FiSend size={16} />
            </button>
          </div>
        </div>
      </div>
    </FlyoutPanel>
  )
}


// ═══════════════════════════════════════════════════════════════════════════
// 6. AI TOOLBAR — combined quick-action bar for rule detail view
// ═══════════════════════════════════════════════════════════════════════════

export function RuleAIToolbar({ rule, className = '' }) {
  const { isDarkMode } = useTheme()
  const { aiEnabled } = useAIFeature()
  const [showChat, setShowChat] = useState(false)
  // Lift chat messages so they survive panel toggle
  const chatMessagesState = useState([])

  const ruleContext = rule ? {
    name: rule.name,
    rule_type: rule.rule_type,
    rule_content: rule.rule_content,
    severity: rule.severity,
    description: rule.description,
    mitre_techniques: rule.mitre_techniques || [],
    mitre_tactics: rule.mitre_tactics || [],
  } : null

  return (
    <div className={className}>
      {/* Quick Action Buttons Row */}
      <div className={`flex items-center gap-2 p-3 rounded-lg ${
        isDarkMode ? 'bg-[#0d1117] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'
      }`}>
        <div className="flex items-center gap-1.5 mr-2">
          <FiCpu className={aiEnabled ? 'text-teal-400' : 'text-gray-500'} size={14} />
          <span className={`text-xs font-semibold ${!aiEnabled ? 'text-gray-500' : isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            {aiEnabled ? 'AI' : 'AI Off'}
          </span>
        </div>
        <RuleExplainButton rule={rule} />
        <RuleValidateButton ruleContent={rule?.rule_content} ruleType={rule?.rule_type} />
        <AutoMitreButton
          ruleContent={rule?.rule_content}
          ruleType={rule?.rule_type}
          ruleName={rule?.name}
          description={rule?.description}
          onApply={null}
        />
        <div className="flex-1" />
        <button
          onClick={() => { if (aiEnabled) setShowChat(!showChat) }}
          disabled={!aiEnabled}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-sm font-medium transition-all
            ${!aiEnabled
              ? 'opacity-40 cursor-not-allowed ' + (isDarkMode ? 'bg-[#1a1a1a] text-gray-500 border border-[#2a2a2a]' : 'bg-white text-gray-400 border border-gray-200')
              : showChat
                ? 'bg-teal-500 text-white'
                : isDarkMode
                  ? 'bg-[#1a1a1a] text-gray-400 hover:text-teal-400 border border-[#2a2a2a] hover:border-teal-500/30'
                  : 'bg-white text-gray-500 hover:text-teal-600 border border-gray-200 hover:border-teal-300'
            }`}
          aria-label={aiEnabled ? 'Toggle AI chat' : 'AI features disabled'}
          aria-expanded={showChat}
          title={aiEnabled ? undefined : 'AI features disabled by administrator'}
        >
          <FiMessageSquare size={14} />
          {aiEnabled ? 'Chat' : 'AI Off'}
        </button>
      </div>

      {/* Chat Panel as Flyout — state preserved via lifted messagesState */}
      <RuleChatPanel
        ruleContext={ruleContext}
        onClose={() => setShowChat(false)}
        isOpen={showChat}
        messagesState={chatMessagesState}
      />
    </div>
  )
}
