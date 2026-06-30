import { useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTheme } from '../../contexts/ThemeContext'
import { useNavigate } from 'react-router-dom'
import { getInvestigations, getMitreTechniqueMap } from '../../api/client'
import { FiChevronRight } from 'react-icons/fi'

const KILL_CHAIN_PHASES = [
  { id: 'reconnaissance', label: 'Reconnaissance', color: '#6366f1', tactics: ['reconnaissance'] },
  { id: 'weaponization', label: 'Weaponization', color: '#8b5cf6', tactics: ['resource-development'] },
  { id: 'delivery', label: 'Delivery', color: '#ef4444', tactics: ['initial-access'] },
  { id: 'exploitation', label: 'Exploitation', color: '#f97316', tactics: ['execution'] },
  { id: 'installation', label: 'Installation', color: '#eab308', tactics: ['persistence', 'privilege-escalation'] },
  { id: 'c2', label: 'Command & Control', color: '#22c55e', tactics: ['command-and-control'] },
  { id: 'lateral', label: 'Lateral Movement', color: '#06b6d4', tactics: ['lateral-movement', 'discovery', 'credential-access'] },
  { id: 'collection', label: 'Collection', color: '#3b82f6', tactics: ['collection', 'defense-evasion'] },
  { id: 'exfiltration', label: 'Exfiltration', color: '#ec4899', tactics: ['exfiltration'] },
  { id: 'impact', label: 'Impact', color: '#f43f5e', tactics: ['impact'] },
]

// Keyword-to-phase mapping for incident_type fallback (word-boundary matching)
const INCIDENT_TYPE_KEYWORDS = {
  'phishing': 'delivery',
  'malware': 'exploitation',
  'ransomware': 'impact',
  'data breach': 'exfiltration',
  'data theft': 'exfiltration',
  'brute force': 'lateral',
  'denial of service': 'impact',
  'dos': 'impact',
  'insider threat': 'collection',
  'unauthorized access': 'delivery',
  'command and control': 'c2',
  'c2': 'c2',
  'lateral movement': 'lateral',
  'privilege escalation': 'installation',
  'reconnaissance': 'reconnaissance',
  'supply chain': 'weaponization',
}

export default function KillChainTab() {
  const { isDarkMode } = useTheme()
  const navigate = useNavigate()

  const { data: investigations = [] } = useQuery({
    queryKey: ['investigations'],
    queryFn: getInvestigations,
    staleTime: 5 * 60 * 1000,
  })

  const { data: techniqueMap = {} } = useQuery({
    queryKey: ['mitre-technique-map'],
    queryFn: () => getMitreTechniqueMap(),
    staleTime: 10 * 60 * 1000,
  })

  const allInvestigations = investigations?.investigations || investigations || []

  const phaseData = useMemo(() => {
    const phases = KILL_CHAIN_PHASES.map(phase => ({
      ...phase,
      investigations: [],
    }))

    allInvestigations.forEach(inv => {
      const techniques = inv.mitre_techniques || []
      const incidentType = (inv.incident_type || '').toLowerCase()
      let matched = false

      // Resolve T-code strings to tactics via the technique map
      techniques.forEach(techId => {
        const id = typeof techId === 'string' ? techId : String(techId)
        const info = techniqueMap[id]
        if (!info) return
        const tacticIds = info.tactic_ids || []
        tacticIds.forEach(tactic => {
          phases.forEach(phase => {
            if (phase.tactics.includes(tactic) && !phase.investigations.find(i => i.id === inv.id)) {
              phase.investigations.push(inv)
              matched = true
            }
          })
        })
      })

      // Fallback: map by incident_type using keyword matching
      if (!matched && incidentType) {
        for (const [keyword, phaseId] of Object.entries(INCIDENT_TYPE_KEYWORDS)) {
          if (incidentType.includes(keyword)) {
            const phase = phases.find(p => p.id === phaseId)
            if (phase && !phase.investigations.find(i => i.id === inv.id)) {
              phase.investigations.push(inv)
            }
            break
          }
        }
      }
    })

    return phases
  }, [allInvestigations])

  const maxCount = Math.max(1, ...phaseData.map(p => p.investigations.length))

  return (
    <div className="space-y-6">
      <div>
        <h3 className={`text-lg font-semibold mb-1 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
          Unified Kill Chain Timeline
        </h3>
        <p className={`text-sm ${isDarkMode ? 'text-gray-500' : 'text-gray-600'}`}>
          Investigations mapped to Cyber Kill Chain phases via MITRE ATT&CK tactics
        </p>
      </div>

      {/* Phase Flow */}
      <div className="flex items-stretch gap-1 overflow-x-auto pb-2">
        {phaseData.map((phase, idx) => {
          const pct = (phase.investigations.length / maxCount) * 100
          return (
            <div key={phase.id} className="flex items-center flex-1 min-w-[100px]">
              <div
                className={`flex-1 rounded-lg p-3 text-center transition-all cursor-default ${
                  isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white border border-gray-200'
                }`}
              >
                <div className="text-xs font-medium mb-1" style={{ color: phase.color }}>{phase.label}</div>
                <div className={`text-2xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  {phase.investigations.length}
                </div>
                <div className="mt-1 h-1.5 rounded-full overflow-hidden" style={{ backgroundColor: isDarkMode ? '#2a2a2a' : '#e5e7eb' }}>
                  <div className="h-full rounded-full transition-all" style={{ width: `${pct}%`, backgroundColor: phase.color }} />
                </div>
              </div>
              {idx < phaseData.length - 1 && (
                <FiChevronRight className={`flex-shrink-0 mx-0.5 ${isDarkMode ? 'text-gray-700' : 'text-gray-300'}`} size={16} />
              )}
            </div>
          )
        })}
      </div>

      {/* Phase Details */}
      <div className="space-y-4">
        {phaseData.filter(p => p.investigations.length > 0).map(phase => (
          <div
            key={phase.id}
            className={`rounded-lg border p-4 ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}
          >
            <div className="flex items-center gap-2 mb-3">
              <div className="w-3 h-3 rounded-full" style={{ backgroundColor: phase.color }} />
              <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{phase.label}</h4>
              <span className={`text-xs px-2 py-0.5 rounded-full ${isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-600'}`}>
                {phase.investigations.length}
              </span>
            </div>
            <div className="space-y-2">
              {phase.investigations.slice(0, 10).map(inv => (
                <div
                  key={inv.id}
                  onClick={() => navigate(`/investigations/${inv.id}`)}
                  className={`flex items-center justify-between p-2.5 rounded-lg cursor-pointer transition-colors ${
                    isDarkMode ? 'hover:bg-[#1a1a1a] bg-[#0a0a0a]' : 'hover:bg-gray-50 bg-gray-50/50'
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span className={`text-xs font-mono ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>#{inv.id}</span>
                    <span className={`text-sm truncate ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>{inv.title}</span>
                  </div>
                  <div className="flex items-center gap-2 flex-shrink-0">
                    <span className={`text-xs px-2 py-0.5 rounded ${
                      inv.severity === 'Critical' ? 'bg-red-500/20 text-red-400' :
                      inv.severity === 'High' ? 'bg-orange-500/20 text-orange-400' :
                      inv.severity === 'Medium' ? 'bg-yellow-500/20 text-yellow-400' :
                      isDarkMode ? 'bg-gray-700 text-gray-400' : 'bg-gray-200 text-gray-600'
                    }`}>{inv.severity}</span>
                    <span className={`text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>{inv.status}</span>
                  </div>
                </div>
              ))}
              {phase.investigations.length > 10 && (
                <p className={`text-xs text-center ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`}>
                  +{phase.investigations.length - 10} more
                </p>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
