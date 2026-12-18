import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { FiPlus, FiFileText, FiClock, FiUser, FiChevronRight } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { getInvestigationIntelRequests } from '../../api/client'
import IntelRequestForm from './IntelRequestForm'
import { useMissionId, useMissionNavigate, useMissions } from '../missions/missionScope'

const PRIORITY_DOT = {
  critical: 'bg-red-500',
  high: 'bg-orange-500',
  medium: 'bg-yellow-500',
  low: 'bg-green-500',
}

const STATUS_LABELS = {
  submitted: 'Submitted',
  assigned: 'Assigned',
  in_progress: 'In Progress',
  completed: 'Completed',
  rejected: 'Rejected',
  cancelled: 'Cancelled',
}

export default function IntelRequestPanel({ investigationId, investigation }) {
  const { isDarkMode } = useTheme()
  const navigate = useMissionNavigate()
  const missionId = useMissionId()
  const { data: missions = [] } = useMissions()
  const [showForm, setShowForm] = useState(false)

  const cardBg = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const textPrimary = isDarkMode ? 'text-white' : 'text-gray-900'
  const textSecondary = isDarkMode ? 'text-gray-400' : 'text-gray-500'

  const { data: requests = [], isLoading, error } = useQuery({
    queryKey: ['investigationIntelRequests', investigationId, missionId],
    queryFn: () => getInvestigationIntelRequests(investigationId, missionId),
    enabled: !!investigationId,
  })

  return (
    <>
      <div className={`rounded-xl border ${cardBg} overflow-hidden`}>
        <div className="flex items-center justify-between px-4 py-3 border-b border-inherit">
          <h3 className={`text-sm font-semibold ${textPrimary} flex items-center gap-2`}>
            <FiFileText size={14} className="text-teal-400" />
            Intel Requests
            {requests.length > 0 && (
              <span className={`text-xs px-1.5 py-0.5 rounded-full ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-100'} ${textSecondary}`}>
                {requests.length}
              </span>
            )}
          </h3>
          <button
            onClick={() => setShowForm(true)}
            className="text-teal-400 hover:text-teal-300 transition-colors"
            title="New Intel Request"
          >
            <FiPlus size={16} />
          </button>
        </div>

        <div className="max-h-[280px] overflow-y-auto">
          {isLoading ? (
            <div className="flex items-center justify-center py-6"><div className="spinner" /></div>
          ) : error ? (
            <div className={`px-4 py-6 text-center`}>
              <p className={`text-xs text-red-400`}>Failed to load intel requests</p>
            </div>
          ) : requests.length === 0 ? (
            <div className={`px-4 py-6 text-center`}>
              <p className={`text-xs ${textSecondary}`}>No intel requests for this investigation.</p>
              <button onClick={() => setShowForm(true)} className="text-xs text-teal-400 hover:underline mt-1">
                Create one
              </button>
            </div>
          ) : (
            <div className="divide-y divide-inherit">
              {requests.map(req => {
                const overdue = req.due_date && !['completed', 'rejected', 'cancelled'].includes(req.status) && new Date(req.due_date) < new Date()
                return (
                <div
                  key={req.id}
                  onClick={() => navigate(`/intel-requests/${req.id}`)}
                  className={`px-4 py-3 cursor-pointer ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-50'} transition-colors`}
                >
                  <div className="flex items-center gap-2">
                    <span className={`w-2 h-2 rounded-full flex-shrink-0 ${PRIORITY_DOT[req.priority]}`} />
                    <span className={`text-sm font-medium ${textPrimary} truncate flex-1`}>{req.title}</span>
                    {overdue && <span className="text-[9px] text-red-400 font-medium">OVERDUE</span>}
                    <FiChevronRight size={12} className={textSecondary} />
                  </div>
                  <div className={`flex items-center gap-3 mt-1 ml-4 text-[10px] ${textSecondary}`}>
                    <span>{STATUS_LABELS[req.status] || req.status}</span>
                    <span>Origin: {req.origin_mission_id ? (missions.find(m => m.id === req.origin_mission_id)?.name || `Mission #${req.origin_mission_id}`) : 'Global Operations'}</span>
                    {req.assigned_to && <span className="flex items-center gap-0.5"><FiUser size={9} />{req.assigned_to}</span>}
                    <span className="flex items-center gap-0.5"><FiClock size={9} />{new Date(req.created_at).toLocaleDateString()}</span>
                  </div>
                </div>
                )
              })}
            </div>
          )}
        </div>
      </div>

      {showForm && (
        <IntelRequestForm
          investigationId={investigationId}
          investigation={investigation}
          onClose={() => setShowForm(false)}
        />
      )}
    </>
  )
}
