import { Link, useLocation, useParams } from 'react-router-dom'
import { useMissionId, withMission } from '../missions/missionScope'
import { useQuery } from '@tanstack/react-query'
import { FiChevronRight, FiHome } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { getInvestigation } from '../../api/client'

const ROUTE_LABELS = {
  '': 'Dashboard',
  'investigations': 'Investigations',
  'create': 'New Investigation',
  'edit': 'Edit',
  'timeline': 'Timeline',
  'analytics': 'Analytics',
  'knowledge-graph': 'Knowledge Graph',
  'message-board': 'Message Board',
  'ipam': 'IPAM',
  'rules': 'Detection Engineering',
  'hunt-ops': 'Hunt Ops',
  'mitre': 'MITRE ATT&CK',
  'resources': 'Resources',
  'correlations': 'Correlation Hub',
  'export': 'Export Reports',
  'admin': 'Admin Settings',
}

function useBreadcrumbs() {
  const location = useLocation()
  const params = useParams()
  const segments = location.pathname.split('/').filter(Boolean)

  // Fetch investigation title if we're on an investigation-related page
  const investigationId = params.id && segments.includes('investigations') ? params.id : null
  const { data: investigation } = useQuery({
    queryKey: ['investigation', investigationId],
    queryFn: () => getInvestigation(investigationId),
    enabled: !!investigationId,
    staleTime: 5 * 60 * 1000,
  })

  const crumbs = [{ label: 'Dashboard', path: '/', icon: FiHome }]

  let currentPath = ''
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]
    currentPath += `/${seg}`

    // If this is a numeric ID under investigations, use investigation title
    if (/^\d+$/.test(seg) && segments[i - 1] === 'investigations') {
      crumbs.push({
        label: investigation?.title ? (investigation.title.length > 50 ? investigation.title.substring(0, 50) + '...' : investigation.title) : `INV-${seg}`,
        path: currentPath,
      })
    } else if (ROUTE_LABELS[seg]) {
      crumbs.push({ label: ROUTE_LABELS[seg], path: currentPath })
    }
    // Hunt ops ID
    else if (/^\d+$/.test(seg) && segments[i - 1] === 'hunt-ops') {
      crumbs.push({ label: `Hunt #${seg}`, path: currentPath })
    }
  }

  return crumbs
}

export default function Breadcrumbs() {
  const missionId = useMissionId()
  const { isDarkMode } = useTheme()
  const crumbs = useBreadcrumbs()

  if (crumbs.length <= 1) return null

  return (
    <nav aria-label="Breadcrumb" className="flex items-center gap-1 text-sm overflow-x-auto no-scrollbar">
      {crumbs.map((crumb, i) => {
        const isLast = i === crumbs.length - 1
        const Icon = crumb.icon
        return (
          <span key={crumb.path} className="flex items-center gap-1 whitespace-nowrap">
            {i > 0 && <FiChevronRight size={14} className={isDarkMode ? 'text-gray-600' : 'text-gray-400'} />}
            {isLast ? (
              <span className={`font-medium ${isDarkMode ? 'text-gray-200' : 'text-gray-800'}`}>
                {Icon && <Icon size={14} className="inline mr-1 -mt-0.5" />}
                {crumb.label}
              </span>
            ) : (
              <Link
                to={withMission(crumb.path, missionId)}
                className={`hover:text-teal-500 transition-colors ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}
              >
                {Icon && <Icon size={14} className="inline mr-1 -mt-0.5" />}
                {crumb.label}
              </Link>
            )}
          </span>
        )
      })}
    </nav>
  )
}
