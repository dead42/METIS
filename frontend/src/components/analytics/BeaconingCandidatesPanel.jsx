import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FiActivity, FiRefreshCw, FiAlertCircle, FiLoader, FiSearch, FiWifi } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { getBeaconingCandidates } from '../../api/client'

const TIME_RANGES = ['24h', '7d', '30d']

// B3: "Analyze for C2 Beaconing" — direct invocation of the
// get_beaconing_candidates tool (no LLM round trip). Works dashboard-wide
// (scans recently discovered IPs) or scoped to a single IP.
export default function BeaconingCandidatesPanel() {
  const { isDarkMode } = useTheme()
  const [ipAddress, setIpAddress] = useState('')
  const [timeRange, setTimeRange] = useState('7d')
  const [queryArgs, setQueryArgs] = useState({ ipAddress: '', timeRange: '7d' })

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['dashboard-beaconing-candidates', queryArgs.ipAddress, queryArgs.timeRange],
    queryFn: () => getBeaconingCandidates({ ipAddress: queryArgs.ipAddress, timeRange: queryArgs.timeRange }),
    staleTime: 5 * 60 * 1000,
    retry: 1,
  })

  const cardBg = isDarkMode ? 'bg-[#0f0f0f]' : 'bg-gray-50'
  const muted = isDarkMode ? 'text-gray-500' : 'text-gray-500'
  const heading = isDarkMode ? 'text-white' : 'text-gray-900'
  const inputCls = isDarkMode
    ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white placeholder-gray-600'
    : 'bg-white border-gray-200 text-gray-900 placeholder-gray-400'
  const candidates = data?.candidates || []

  const handleScan = (e) => {
    e?.preventDefault()
    setQueryArgs({ ipAddress: ipAddress.trim(), timeRange })
  }

  return (
    <div className="card">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-2">
          <div className="w-10 h-10 rounded-lg bg-rose-500/20 flex items-center justify-center">
            <FiActivity className="text-rose-500" size={20} />
          </div>
          <div>
            <h4 className={`font-semibold ${heading}`}>C2 Beaconing Candidates</h4>
            <p className={`text-xs ${muted}`}>Periodic-callback detection across observed traffic</p>
          </div>
        </div>
        <button
          onClick={() => refetch()}
          disabled={isFetching}
          className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a] text-gray-500' : 'hover:bg-gray-100 text-gray-400'}`}
          title="Refresh"
        >
          <FiRefreshCw size={14} className={isFetching ? 'animate-spin' : ''} />
        </button>
      </div>

      <form onSubmit={handleScan} className="flex items-center gap-2 mb-4">
        <input
          type="text"
          value={ipAddress}
          onChange={(e) => setIpAddress(e.target.value)}
          placeholder="Optional IP to inspect (e.g. 10.0.0.5)"
          className={`flex-1 text-sm px-3 py-1.5 rounded-lg border ${inputCls}`}
        />
        <select
          value={timeRange}
          onChange={(e) => setTimeRange(e.target.value)}
          className={`text-sm px-2 py-1.5 rounded-lg border ${inputCls}`}
        >
          {TIME_RANGES.map((tr) => <option key={tr} value={tr}>{tr}</option>)}
        </select>
        <button
          type="submit"
          className="flex items-center gap-1 text-sm px-3 py-1.5 rounded-lg bg-rose-500/15 text-rose-400 border border-rose-500/30 hover:bg-rose-500/25 transition-colors"
        >
          <FiSearch size={12} /> Scan
        </button>
      </form>

      {isLoading || isFetching ? (
        <div className="flex items-center justify-center py-8">
          <FiLoader className="animate-spin text-rose-500" size={22} />
        </div>
      ) : isError ? (
        <div className="flex items-start gap-2 p-3 rounded-lg bg-red-500/10 border border-red-500/20">
          <FiAlertCircle className="text-red-500 flex-shrink-0 mt-0.5" size={16} />
          <p className="text-xs text-red-400">
            {error?.response?.data?.detail || error?.message || 'Failed to analyze beaconing candidates.'}
          </p>
        </div>
      ) : candidates.length === 0 ? (
        <p className={`text-center py-8 text-sm ${muted}`}>
          No beaconing candidates detected ({data?.scanned_ips ?? 0} IP{data?.scanned_ips === 1 ? '' : 's'} scanned).
        </p>
      ) : (
        <div className="space-y-2 max-h-80 overflow-y-auto">
          {candidates.map((c, i) => (
            <div key={i} className={`p-3 rounded-lg ${cardBg}`}>
              <div className="flex items-center justify-between mb-1">
                <div className="flex items-center gap-1.5">
                  <FiWifi className="text-rose-400" size={12} />
                  <span className={`text-sm font-mono ${heading}`}>{c.source_ip}</span>
                  <span className={muted}>→</span>
                  <span className={`text-sm font-mono ${heading}`}>{c.destination}</span>
                </div>
                <span className="text-[10px] font-semibold px-2 py-0.5 rounded-full bg-rose-500/10 text-rose-400">
                  {Math.round((c.confidence || 0) * 100)}% confidence
                </span>
              </div>
              <div className={`flex flex-wrap gap-3 text-[10px] ${muted}`}>
                {c.ports?.length > 0 && <span>Ports: {c.ports.join(', ')}</span>}
                {c.duty_cycle != null && <span>Duty cycle: {(c.duty_cycle * 100).toFixed(0)}%</span>}
                {c.cov != null && <span>CoV: {Number(c.cov).toFixed(2)}</span>}
                {c.active_hours != null && <span>Active hrs: {c.active_hours}</span>}
              </div>
            </div>
          ))}
        </div>
      )}

      {data?.duration_ms != null && (
        <p className={`text-[10px] mt-3 text-right ${muted}`}>
          {data.scanned_ips ?? 0} IP{data?.scanned_ips === 1 ? '' : 's'} scanned · Direct query · {(data.duration_ms / 1000).toFixed(2)}s
        </p>
      )}
    </div>
  )
}
