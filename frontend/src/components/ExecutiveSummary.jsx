import { useState, useRef, useEffect } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  FiX, FiClock, FiFileText, FiLoader, FiDownload,
  FiAlertCircle, FiCheckCircle, FiCalendar, FiCpu, FiArchive
} from 'react-icons/fi'
import { useTheme } from '../contexts/ThemeContext'
import { generateExecutiveSummary, aiSSEFormPost, getExecutiveSummaryHistory } from '../api/client'
import ReactMarkdown from 'react-markdown'
import { useMissionId } from './missions/missionScope'

// Strip AI thinking tags from response
const stripThinkingTags = (text) => {
  if (!text) return ''
  return text.replace(/<think>[\s\S]*?<\/think>/gi, '').replace(/<\/?think>/gi, '').trim()
}

const TIME_RANGES = [
  { days: 1, label: '24 Hours', description: 'Last day of activity' },
  { days: 7, label: '7 Days', description: 'Past week overview' },
  { days: 30, label: '30 Days', description: 'Monthly summary' },
]

export default function ExecutiveSummary({ isOpen, onClose }) {
  const { isDarkMode } = useTheme()
  const missionId = useMissionId()
  const [selectedRange, setSelectedRange] = useState(null)
  const [result, setResult] = useState(null)
  const [progress, setProgress] = useState([])
  const [showHistory, setShowHistory] = useState(false)
  const contentRef = useRef(null)

  // B4: past scheduled digests, stored server-side (no email — view here instead)
  const { data: historyData, isLoading: historyLoading } = useQuery({
    queryKey: ['exec-summary-history'],
    queryFn: () => getExecutiveSummaryHistory(10),
    enabled: isOpen && showHistory,
    staleTime: 60000,
  })

  const summaryMutation = useMutation({
    mutationFn: async ({ days }) => {
      setProgress([])
      let finalResult = null
      let receivedAnyEvent = false
      try {
        await aiSSEFormPost(
          '/ai/executive-summary/stream',
          { days },
          (eventType, data) => {
            receivedAnyEvent = true
            if (eventType === 'status') {
              setProgress(prev => [...prev, data.message])
            } else if (eventType === 'done') {
              finalResult = data
            } else if (eventType === 'error') {
              throw new Error(data.error || 'Executive summary generation failed')
            }
          },
        )
      } catch (err) {
        // Only fall back if the stream never opened / produced no events at all;
        // a mid-stream error after progress started may mean generation already ran.
        if (receivedAnyEvent) throw err
        finalResult = null
      }
      if (finalResult) return finalResult
      return generateExecutiveSummary(days)
    },
    onSuccess: (data) => {
      setResult(data)
    },
  })

  // Reset when closed
  useEffect(() => {
    if (!isOpen) {
      // Small delay to allow close animation
      const timer = setTimeout(() => {
        setSelectedRange(null)
        setResult(null)
        setProgress([])
        setShowHistory(false)
        summaryMutation.reset()
      }, 300)
      return () => clearTimeout(timer)
    }
  }, [isOpen])


  const handleGenerate = (days) => {
    setSelectedRange(days)
    setResult(null)
    summaryMutation.mutate({ days })
  }

  const handleExportText = () => {
    if (!result?.summary) return
    const cleanSummary = stripThinkingTags(result.summary)
    const text = `METIS Global Executive Summary — ${result.time_range}\nGenerated: ${result.generated_at}\nModel: ${result.model}\n\n${cleanSummary}`
    const blob = new Blob([text], { type: 'text/plain' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `METIS_Executive_Summary_${result.days}d_${new Date().toISOString().slice(0, 10)}.txt`
    a.click()
    URL.revokeObjectURL(url)
  }

  // B4: PDF export — reuses the InvestigationReport.jsx title-page/footer conventions.
  const handleExportPDF = async (summaryData) => {
    const data = summaryData || result
    if (!data?.summary) return
    const { jsPDF } = await import('jspdf')
    const doc = new jsPDF('p', 'mm', 'a4')
    const pageW = doc.internal.pageSize.getWidth()
    const pageH = doc.internal.pageSize.getHeight()
    const margin = 15
    const contentW = pageW - margin * 2
    let y = margin

    const addPage = () => { doc.addPage(); y = margin }
    const checkPage = (needed = 10) => { if (y + needed > pageH - margin) addPage() }

    // Title page header (same style as Investigation Report PDF export)
    doc.setFillColor(20, 25, 35)
    doc.rect(0, 0, pageW, 45, 'F')
    doc.setFontSize(22)
    doc.setFont('helvetica', 'bold')
    doc.setTextColor(255, 255, 255)
    doc.text('Global Executive Summary', margin, 22)
    doc.setFontSize(11)
    doc.setFont('helvetica', 'normal')
    doc.setTextColor(0, 200, 180)
    doc.text(data.time_range || '', margin, 32)
    doc.setFontSize(8)
    doc.setTextColor(160, 160, 160)
    doc.text(`Generated ${data.generated_at ? new Date(data.generated_at).toLocaleString() : ''} · Model: ${data.model || 'n/a'}`, margin, 40)
    y = 55

    const cleanSummary = stripThinkingTags(data.summary)
    for (const rawLine of cleanSummary.split('\n')) {
      const line = rawLine.trim()
      if (!line) { y += 3; continue }
      if (line.startsWith('## ')) {
        checkPage(15)
        y += 2
        doc.setDrawColor(0, 180, 160)
        doc.setLineWidth(0.5)
        doc.line(margin, y, margin + contentW, y)
        y += 5
        doc.setFontSize(13)
        doc.setFont('helvetica', 'bold')
        doc.setTextColor(0, 150, 136)
        doc.text(line.replace(/^##\s*/, ''), margin, y)
        y += 7
        continue
      }
      doc.setFontSize(9)
      doc.setFont('helvetica', line.startsWith('- ') || line.startsWith('* ') ? 'normal' : 'normal')
      doc.setTextColor(60, 60, 60)
      const text = line.replace(/^[-*]\s*/, line.startsWith('- ') || line.startsWith('* ') ? '• ' : '').replace(/\*\*/g, '')
      const lines = doc.splitTextToSize(text, contentW)
      lines.forEach((l) => {
        checkPage(6)
        doc.text(l, margin, y)
        y += 4.2
      })
    }

    const pageCount = doc.internal.getNumberOfPages()
    for (let i = 1; i <= pageCount; i++) {
      doc.setPage(i)
      doc.setFontSize(7)
      doc.setTextColor(150, 150, 150)
      doc.text(`Page ${i} of ${pageCount}`, pageW / 2, pageH - 8, { align: 'center' })
      doc.text('METIS Global Executive Summary', margin, pageH - 8)
    }

    doc.save(`METIS_Executive_Summary_${data.days || ''}d_${new Date().toISOString().slice(0, 10)}.pdf`)
  }

  // Theme classes
  const bg = isDarkMode ? 'bg-[#0a0a0a]' : 'bg-white'
  const border = isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'
  const heading = isDarkMode ? 'text-white' : 'text-gray-900'
  const muted = isDarkMode ? 'text-gray-500' : 'text-gray-500'
  const subtext = isDarkMode ? 'text-gray-400' : 'text-gray-600'
  const cardBg = isDarkMode ? 'bg-[#111]' : 'bg-gray-50'
  const hoverBg = isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-100'

  return (
    <>
      {/* Backdrop */}
      <div
        className={`fixed inset-0 z-50 transition-opacity duration-300 ${
          isOpen ? 'opacity-100 pointer-events-auto' : 'opacity-0 pointer-events-none'
        }`}
        style={{ backgroundColor: 'rgba(0,0,0,0.5)', backdropFilter: 'blur(2px)' }}
        onClick={onClose}
      />

      {/* Flyout Panel */}
      <div
        className={`fixed top-0 right-0 h-full z-50 flex flex-col border-l ${border} ${bg} shadow-2xl transition-transform duration-300 ease-in-out ${
          isOpen ? 'translate-x-0' : 'translate-x-full'
        }`}
        style={{ width: 'min(680px, 90vw)' }}
      >
        {/* Header */}
        <div className={`flex items-center justify-between px-6 py-4 border-b ${border}`}>
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-teal-500/10">
              <FiFileText className="text-teal-500" size={20} />
            </div>
            <div>
              <h2 className={`text-lg font-bold ${heading}`}>Executive Summary</h2>
              <p className={`text-xs ${muted}`}>
                Global AI-generated leadership report{missionId ? ' — not limited to the selected workspace' : ''}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-1">
            <button
              onClick={() => setShowHistory((v) => !v)}
              className={`p-2 rounded-lg transition-colors ${showHistory ? 'text-teal-500' : ''} ${isDarkMode ? 'hover:bg-[#1a1a1a] text-gray-500 hover:text-gray-300' : 'hover:bg-gray-100 text-gray-400 hover:text-gray-600'}`}
              title="Past scheduled digests"
            >
              <FiArchive size={18} />
            </button>
            <button
              onClick={onClose}
              className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a] text-gray-500 hover:text-gray-300' : 'hover:bg-gray-100 text-gray-400 hover:text-gray-600'}`}
            >
              <FiX size={20} />
            </button>
          </div>
        </div>

        {/* B4: Past scheduled digests */}
        {showHistory && (
          <div className={`px-6 py-4 border-b ${border} max-h-56 overflow-y-auto`}>
            <p className={`text-sm font-medium ${subtext} mb-2`}>Past scheduled digests</p>
            {historyLoading ? (
              <div className="flex items-center gap-2 text-xs"><FiLoader className="animate-spin" size={14} />Loading...</div>
            ) : !historyData?.history?.length ? (
              <p className={`text-xs ${muted}`}>No scheduled digests have run yet. Enable the recurring digest in Admin Settings → AI.</p>
            ) : (
              <div className="space-y-1.5">
                {historyData.history.map((item) => (
                  <button
                    key={item.id}
                    onClick={() => {
                      setResult({ ...item, generated_at: item.created_at })
                      setSelectedRange(item.days)
                      setShowHistory(false)
                    }}
                    className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-left transition-colors ${cardBg} ${hoverBg}`}
                  >
                    <span className={`text-xs ${subtext}`}>{item.time_range}</span>
                    <span className={`text-[11px] ${muted}`}>{item.created_at ? new Date(item.created_at).toLocaleString() : ''}</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Time Range Selection */}
        <div className={`px-6 py-4 border-b ${border}`}>
          <p className={`text-sm font-medium ${subtext} mb-3`}>Select time range to summarize:</p>
          <div className="grid grid-cols-3 gap-3">
            {TIME_RANGES.map(({ days, label, description }) => {
              const isActive = selectedRange === days
              const isLoading = isActive && summaryMutation.isPending

              return (
                <button
                  key={days}
                  onClick={() => handleGenerate(days)}
                  disabled={summaryMutation.isPending}
                  className={`relative flex flex-col items-center gap-1.5 px-4 py-3.5 rounded-xl border-2 transition-all duration-200 ${
                    isActive
                      ? 'border-teal-500 bg-teal-500/10 shadow-lg shadow-teal-500/10'
                      : `${isDarkMode ? 'border-[#2a2a2a] bg-[#111] hover:border-[#333]' : 'border-gray-200 bg-white hover:border-gray-300'}`
                  } ${summaryMutation.isPending && !isActive ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer'}`}
                >
                  {isLoading ? (
                    <FiLoader className="animate-spin text-teal-500" size={22} />
                  ) : (
                    <FiClock className={isActive ? 'text-teal-500' : isDarkMode ? 'text-gray-500' : 'text-gray-400'} size={22} />
                  )}
                  <span className={`text-sm font-bold ${isActive ? 'text-teal-500' : heading}`}>{label}</span>
                  <span className={`text-[11px] ${muted}`}>{description}</span>
                </button>
              )
            })}
          </div>
        </div>

        {/* Content Area */}
        <div className="flex-1 overflow-y-auto px-6 py-4" ref={contentRef}>
          {/* Initial State */}
          {!selectedRange && !summaryMutation.isPending && (
            <div className="flex flex-col items-center justify-center h-full text-center">
              <div className={`p-4 rounded-2xl mb-4 ${cardBg}`}>
                <FiCalendar className={muted} size={40} />
              </div>
              <p className={`text-lg font-semibold ${heading} mb-2`}>Choose a Time Range</p>
              <p className={`text-sm ${muted} max-w-xs`}>
                Select a period above to generate an AI-powered executive summary of all system activity, 
                including investigations, detection rules, IPAM, and message board discussions.
              </p>
            </div>
          )}

          {/* Loading State */}
          {summaryMutation.isPending && (
            <div className="flex flex-col items-center justify-center h-full text-center">
              <div className="relative mb-6">
                <div className="w-16 h-16 rounded-2xl bg-teal-500/10 flex items-center justify-center">
                  <FiCpu className="text-teal-500 animate-pulse" size={28} />
                </div>
                <div className="absolute -bottom-1 -right-1 w-6 h-6 rounded-full bg-teal-500 flex items-center justify-center">
                  <FiLoader className="animate-spin text-white" size={12} />
                </div>
              </div>
              <p className={`text-lg font-semibold ${heading} mb-2`}>Generating Summary...</p>
              <p className={`text-sm ${muted} max-w-xs`}>
                METIS AI is analyzing all activity across investigations, detection rules, IPAM, 
                and message boards for the {TIME_RANGES.find(t => t.days === selectedRange)?.label || ''} period.
              </p>
              {progress.length > 0 ? (
                <ul className="mt-4 space-y-1 text-left max-w-xs">
                  {progress.map((msg, i) => (
                    <li key={i} className={`text-xs ${i === progress.length - 1 ? 'text-teal-500 font-medium' : muted}`}>
                      {i === progress.length - 1 ? '→ ' : '✓ '}{msg}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className={`text-xs ${muted} mt-3`}>This typically takes 15-60 seconds</p>
              )}
            </div>
          )}

          {/* Error State */}
          {summaryMutation.isError && (
            <div className="flex flex-col items-center justify-center h-full text-center">
              <div className="p-4 rounded-2xl bg-red-500/10 mb-4">
                <FiAlertCircle className="text-red-500" size={36} />
              </div>
              <p className={`text-lg font-semibold ${heading} mb-2`}>Generation Failed</p>
              <p className={`text-sm text-red-400 max-w-sm mb-4`}>
                {summaryMutation.error?.response?.data?.detail || summaryMutation.error?.message || 'An unexpected error occurred.'}
              </p>
              <button
                onClick={() => handleGenerate(selectedRange)}
                className="px-4 py-2 bg-teal-600 hover:bg-teal-700 text-white text-sm font-medium rounded-lg transition-colors"
              >
                Retry
              </button>
            </div>
          )}

          {/* Result */}
          {result && !summaryMutation.isPending && (
            <div className="space-y-4">
              {/* Meta bar */}
              <div className={`flex items-center justify-between p-3 rounded-lg ${cardBg}`}>
                <div className="flex items-center gap-4">
                  <div className="flex items-center gap-1.5">
                    <FiCheckCircle className="text-emerald-500" size={14} />
                    <span className={`text-xs font-medium ${subtext}`}>{result.time_range}</span>
                  </div>
                  <span className={`text-xs ${muted}`}>
                    {(result.duration_ms / 1000).toFixed(1)}s · {result.model}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={handleExportText}
                    className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                      isDarkMode ? 'bg-[#1a1a1a] hover:bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 hover:bg-gray-300 text-gray-700'
                    }`}
                    title="Export as text file"
                  >
                    <FiDownload size={12} />
                    Text
                  </button>
                  <button
                    onClick={() => handleExportPDF()}
                    className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                      isDarkMode ? 'bg-[#1a1a1a] hover:bg-[#2a2a2a] text-gray-300' : 'bg-gray-200 hover:bg-gray-300 text-gray-700'
                    }`}
                    title="Export as PDF"
                  >
                    <FiFileText size={12} />
                    PDF
                  </button>
                </div>
              </div>

              {/* Summary Content */}
              <div className={`prose prose-sm max-w-none ${isDarkMode ? 'prose-invert' : ''} 
                [&_h1]:text-xl [&_h1]:font-bold [&_h1]:mb-3 [&_h1]:mt-6
                [&_h2]:text-lg [&_h2]:font-bold [&_h2]:mb-2 [&_h2]:mt-5 [&_h2]:text-teal-500
                [&_h3]:text-base [&_h3]:font-semibold [&_h3]:mb-2 [&_h3]:mt-4
                [&_p]:mb-3 [&_p]:leading-relaxed
                [&_ul]:mb-3 [&_ul]:space-y-1
                [&_li]:leading-relaxed
                [&_strong]:font-semibold
                [&_hr]:my-4 [&_hr]:border-[#2a2a2a]
              `}>
                <ReactMarkdown>{stripThinkingTags(result.summary)}</ReactMarkdown>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        {result && !summaryMutation.isPending && (
          <div className={`px-6 py-3 border-t ${border} flex items-center justify-between`}>
            <p className={`text-xs ${muted}`}>
              Generated {new Date(result.generated_at).toLocaleString()}
            </p>
            <div className="flex items-center gap-2">
              {TIME_RANGES.filter(t => t.days !== selectedRange).map(({ days, label }) => (
                <button
                  key={days}
                  onClick={() => handleGenerate(days)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                    isDarkMode ? 'bg-[#1a1a1a] hover:bg-[#2a2a2a] text-gray-400 hover:text-gray-200' : 'bg-gray-100 hover:bg-gray-200 text-gray-600 hover:text-gray-800'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    </>
  )
}
