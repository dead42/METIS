import { FiSearch, FiPlus, FiInbox, FiFilter, FiDatabase, FiCrosshair, FiShield, FiShare2 } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'

const PRESETS = {
  'no-results': {
    icon: FiSearch,
    title: 'No results found',
    description: 'Try adjusting your search or filters to find what you\'re looking for.',
    iconColor: 'text-gray-400 dark:text-gray-600'
  },
  'empty-list': {
    icon: FiInbox,
    title: 'Nothing here yet',
    description: 'Get started by creating your first item.',
    iconColor: 'text-gray-400 dark:text-gray-600'
  },
  'no-investigations': {
    icon: FiDatabase,
    title: 'No investigations found',
    description: 'Create a new investigation to start tracking security incidents.',
    iconColor: 'text-teal-400'
  },
  'no-hunts': {
    icon: FiCrosshair,
    title: 'No hunts yet',
    description: 'Start a new threat hunt to proactively search for adversaries in your environment.',
    iconColor: 'text-amber-400'
  },
  'no-rules': {
    icon: FiShield,
    title: 'No detection rules',
    description: 'Create detection rules to identify threats across your environment.',
    iconColor: 'text-blue-400'
  },
  'no-graph-data': {
    icon: FiShare2,
    title: 'No graph data',
    description: 'Add investigations with IOCs and systems to populate the knowledge graph.',
    iconColor: 'text-purple-400'
  },
  'filtered-empty': {
    icon: FiFilter,
    title: 'No matching items',
    description: 'Your current filters returned no results. Try broadening your search criteria.',
    iconColor: 'text-gray-400 dark:text-gray-600'
  }
}

export default function EmptyState({ preset, icon: CustomIcon, title, description, action, actionLabel, iconColor, className = '' }) {
  const { isDarkMode } = useTheme()
  const config = preset ? PRESETS[preset] || PRESETS['empty-list'] : {}
  const Icon = CustomIcon || config.icon || FiInbox
  const displayTitle = title || config.title || 'Nothing here yet'
  const displayDesc = description || config.description || ''
  const displayIconColor = iconColor || config.iconColor || 'text-gray-400 dark:text-gray-600'

  return (
    <div className={`text-center py-16 ${className}`}>
      <div className={`w-20 h-20 rounded-full flex items-center justify-center mx-auto mb-6 ${
        isDarkMode ? 'bg-gray-800' : 'bg-gray-100'
      }`}>
        <Icon size={40} className={displayIconColor} />
      </div>
      <p className={`text-lg font-semibold mb-2 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
        {displayTitle}
      </p>
      {displayDesc && (
        <p className={`text-sm max-w-md mx-auto mb-6 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
          {displayDesc}
        </p>
      )}
      {action && actionLabel && (
        <button onClick={action} className="btn-primary inline-flex items-center gap-2">
          <FiPlus size={16} />
          {actionLabel}
        </button>
      )}
    </div>
  )
}
