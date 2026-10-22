import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { FiUsers, FiRefreshCw, FiAlertCircle, FiLoader, FiTag, FiHash, FiServer } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { getAICampaignClusters } from '../../api/client'
import { SEVERITY_HEX } from '../common/statusColors'

// B2: "Find Related Investigations" — direct invocation of the
// get_campaign_clusters tool (no LLM round trip) surfaced as a dashboard panel.
export default function CampaignClustersPanel() {
  const { isDarkMode } = useTheme()
  const navigate = useNavigate()

  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['dashboard-campaign-clusters'],
    queryFn: getAICampaignClusters,
    staleTime: 5 * 60 * 1000,
    retry: 1,
  })

  const cardBg = isDarkMode ? 'bg-[#0f0f0f]' : 'bg-gray-50'
  const muted = isDarkMode ? 'text-gray-500' : 'text-gray-500'
  const heading = isDarkMode ? 'text-white' : 'text-gray-900'
  const clusters = data?.clusters || []

  return (
    <div className="card">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-2">
          <div className="w-10 h-10 rounded-lg bg-indigo-500/20 flex items-center justify-center">
            <FiUsers className="text-indigo-500" size={20} />
          </div>
          <div>
            <h4 className={`font-semibold ${heading}`}>Related Investigations</h4>
            <p className={`text-xs ${muted}`}>Auto-clustered by shared IOCs, systems & tags</p>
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

      {isLoading ? (
        <div className="flex items-center justify-center py-8">
          <FiLoader className="animate-spin text-indigo-500" size={22} />
        </div>
      ) : isError ? (
        <div className="flex items-start gap-2 p-3 rounded-lg bg-red-500/10 border border-red-500/20">
          <FiAlertCircle className="text-red-500 flex-shrink-0 mt-0.5" size={16} />
          <p className="text-xs text-red-400">
            {error?.response?.data?.detail || error?.message || 'Failed to load campaign clusters.'}
          </p>
        </div>
      ) : clusters.length === 0 ? (
        <p className={`text-center py-8 text-sm ${muted}`}>
          No related investigation clusters found — no shared IOCs, systems, or tags detected.
        </p>
      ) : (
        <div className="space-y-3 max-h-96 overflow-y-auto">
          {clusters.map((cluster) => (
            <div key={cluster.id} className={`p-3 rounded-lg ${cardBg}`}>
              <div className="flex items-center justify-between mb-2">
                <span className={`text-sm font-semibold ${heading}`}>
                  {cluster.investigation_count} related investigations
                </span>
                <span className={`text-[10px] ${muted}`}>
                  {cluster.first_seen ? new Date(cluster.first_seen).toLocaleDateString() : ''}
                  {cluster.last_seen ? ` – ${new Date(cluster.last_seen).toLocaleDateString()}` : ''}
                </span>
              </div>
              <div className="flex flex-wrap gap-1.5 mb-2">
                {cluster.shared_iocs_count > 0 && (
                  <span className="flex items-center gap-1 text-[10px] px-2 py-0.5 rounded-full bg-red-500/10 text-red-400">
                    <FiHash size={9} /> {cluster.shared_iocs_count} shared IOC{cluster.shared_iocs_count !== 1 ? 's' : ''}
                  </span>
                )}
                {(cluster.shared_systems || []).slice(0, 3).map((sys) => (
                  <span key={sys} className="flex items-center gap-1 text-[10px] px-2 py-0.5 rounded-full bg-cyan-500/10 text-cyan-400">
                    <FiServer size={9} /> {sys}
                  </span>
                ))}
                {(cluster.shared_tags || []).slice(0, 4).map((tag) => (
                  <span key={tag} className="flex items-center gap-1 text-[10px] px-2 py-0.5 rounded-full bg-teal-500/10 text-teal-400">
                    <FiTag size={9} /> {tag}
                  </span>
                ))}
              </div>
              <div className="space-y-1">
                {(cluster.investigations || []).slice(0, 5).map((inv) => (
                  <div
                    key={inv.id}
                    onClick={() => navigate(`/investigations/${inv.id}`)}
                    className={`flex items-center justify-between px-2 py-1 rounded cursor-pointer transition-colors ${isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-100'}`}
                  >
                    <span className={`text-xs truncate flex-1 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                      #{inv.id} {inv.title}
                    </span>
                    <span
                      className="text-[10px] font-medium px-1.5 py-0.5 rounded ml-2"
                      style={{ color: SEVERITY_HEX[inv.severity] || '#6b7280', backgroundColor: `${SEVERITY_HEX[inv.severity] || '#6b7280'}1a` }}
                    >
                      {inv.severity}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}

      {data?.duration_ms != null && (
        <p className={`text-[10px] mt-3 text-right ${muted}`}>
          Direct query · {(data.duration_ms / 1000).toFixed(2)}s
        </p>
      )}
    </div>
  )
}
