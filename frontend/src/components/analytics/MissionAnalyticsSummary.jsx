import { useQuery } from '@tanstack/react-query'
import { useTheme } from '../../contexts/ThemeContext'
import { getInvestigations, getIntelRequestStats } from '../../api/client'
import {
  summarizeMissionInvestigations,
  summarizeMissionIntelStats,
} from './missionAnalytics'

function MetricCard({ label, value, color, isDarkMode }) {
  return (
    <div className={`rounded-lg border p-4 ${isDarkMode ? 'border-[#2a2a2a] bg-[#141414]' : 'border-gray-200 bg-white'}`}>
      <p className={`text-sm font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{label}</p>
      <p className={`mt-2 text-3xl font-bold ${color || (isDarkMode ? 'text-white' : 'text-gray-900')}`}>{value}</p>
    </div>
  )
}

function QueryError({ message, onRetry, isDarkMode }) {
  return (
    <div role="alert" className={`rounded-lg border p-4 text-sm ${isDarkMode ? 'border-red-900 bg-red-950/30 text-red-300' : 'border-red-200 bg-red-50 text-red-700'}`}>
      <p>{message} No partial counts are shown.</p>
      <button type="button" onClick={onRetry} className="mt-2 font-semibold underline underline-offset-2">
        Retry
      </button>
    </div>
  )
}

export default function MissionAnalyticsSummary({ missionId }) {
  const { isDarkMode } = useTheme()
  const investigationsQuery = useQuery({
    queryKey: ['workspaceAnalytics', 'investigations', missionId],
    queryFn: async () => summarizeMissionInvestigations(
      await getInvestigations({ mission_id: missionId }),
    ),
    enabled: Boolean(missionId),
    staleTime: 5 * 60 * 1000,
  })
  const intelStatsQuery = useQuery({
    queryKey: ['workspaceAnalytics', 'intelRequestStats', missionId],
    queryFn: async () => summarizeMissionIntelStats(
      await getIntelRequestStats({ missionId }),
    ),
    enabled: Boolean(missionId),
    staleTime: 5 * 60 * 1000,
  })

  const headingClass = isDarkMode ? 'text-white' : 'text-gray-900'
  const secondaryClass = isDarkMode ? 'text-gray-400' : 'text-gray-600'

  return (
    <section aria-labelledby="workspace-analytics-heading" className="space-y-5">
      <div>
        <h3 id="workspace-analytics-heading" className={`text-xl font-semibold ${headingClass}`}>
          Hunt Workspace Summary
        </h3>
        <p className={`mt-1 text-sm ${secondaryClass}`}>
          Mission #{missionId} · Counts below use mission-scoped Investigations and Intel Request APIs.
        </p>
      </div>

      <section aria-labelledby="workspace-investigations-heading" className="space-y-3">
        <div>
          <h4 id="workspace-investigations-heading" className={`font-semibold ${headingClass}`}>Investigations</h4>
          <p className={`text-xs ${secondaryClass}`}>Non-merged investigations in this workspace</p>
          <p className={`mt-1 text-xs ${secondaryClass}`}>
            The investigations API excludes Merged records by default; all counts below reflect only records returned by that endpoint.
          </p>
        </div>
        {investigationsQuery.isLoading ? (
          <p role="status" className={`text-sm ${secondaryClass}`}>Loading workspace investigations…</p>
        ) : investigationsQuery.isError ? (
          <QueryError
            message="Could not load complete workspace investigation totals."
            onRetry={investigationsQuery.refetch}
            isDarkMode={isDarkMode}
          />
        ) : (
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
            <MetricCard label="Total (excluding Merged)" value={investigationsQuery.data.total} isDarkMode={isDarkMode} />
            <MetricCard label="Open" value={investigationsQuery.data.open} color="text-blue-500" isDarkMode={isDarkMode} />
            <MetricCard label="In Progress" value={investigationsQuery.data.inProgress} color="text-yellow-500" isDarkMode={isDarkMode} />
            <MetricCard label="Closed" value={investigationsQuery.data.closed} color="text-green-500" isDarkMode={isDarkMode} />
            <MetricCard label="Other Status" value={investigationsQuery.data.other} color="text-gray-500" isDarkMode={isDarkMode} />
          </div>
        )}
      </section>

      <section aria-labelledby="workspace-intel-heading" className="space-y-3">
        <div>
          <h4 id="workspace-intel-heading" className={`font-semibold ${headingClass}`}>Intel Requests</h4>
          <p className={`text-xs ${secondaryClass}`}>All Intel Requests in this workspace</p>
        </div>
        {intelStatsQuery.isLoading ? (
          <p role="status" className={`text-sm ${secondaryClass}`}>Loading workspace Intel Request statistics…</p>
        ) : intelStatsQuery.isError ? (
          <QueryError
            message="Could not load complete workspace Intel Request statistics."
            onRetry={intelStatsQuery.refetch}
            isDarkMode={isDarkMode}
          />
        ) : (
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <MetricCard label="Total" value={intelStatsQuery.data.total} isDarkMode={isDarkMode} />
            <MetricCard label="Open" value={intelStatsQuery.data.open} color="text-blue-500" isDarkMode={isDarkMode} />
            <MetricCard label="Completed" value={intelStatsQuery.data.completed} color="text-green-500" isDarkMode={isDarkMode} />
            <MetricCard label="Critical Open" value={intelStatsQuery.data.criticalOpen} color="text-red-500" isDarkMode={isDarkMode} />
          </div>
        )}
      </section>
    </section>
  )
}
