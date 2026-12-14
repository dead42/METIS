import { useState, lazy, Suspense } from 'react'
import { FiUsers, FiDatabase, FiShield, FiDroplet, FiActivity, FiServer, FiGlobe, FiClock, FiZap, FiCpu, FiBell, FiLoader, FiLink, FiMessageSquare, FiRadio } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import { useQuery } from '@tanstack/react-query'
import { getPendingRegistrations } from '../../api/client'

const UserManagement = lazy(() => import('./UserManagement'))
const DatabaseManagement = lazy(() => import('./DatabaseManagement'))
const ThemeCustomization = lazy(() => import('./ThemeCustomization'))
const AuditLog = lazy(() => import('./AuditLog'))
const SystemInfo = lazy(() => import('./SystemInfo'))
const RuleRepository = lazy(() => import('./RuleRepository'))
const SessionSettings = lazy(() => import('./SessionSettings'))
const DataSourcesSettings = lazy(() => import('./DataSourcesSettings'))
const AISettings = lazy(() => import('./AISettings'))
const IPAMDiscoveryPermissions = lazy(() => import('./IPAMDiscoveryPermissions'))
const IPAMPassiveSchedule = lazy(() => import('./IPAMPassiveSchedule'))
const SystemNotifications = lazy(() => import('./SystemNotifications'))
const WebhookSettings = lazy(() => import('./WebhookSettings'))
const ChatSettings = lazy(() => import('./ChatSettings'))

export default function AdminSettings() {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const [activeTab, setActiveTab] = useState('users')

  // Get pending count for badge
  const { data: pendingUsers = [] } = useQuery({
    queryKey: ['pending-registrations'],
    queryFn: getPendingRegistrations,
    enabled: user?.is_admin === true,
  })

  if (!user?.is_admin) {
    return (
      <div className={`min-h-screen flex items-center justify-center ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
        <div className="text-center">
          <FiShield className={`mx-auto h-16 w-16 mb-4 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`} />
          <p className={`text-lg font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
            Administrator Access Required
          </p>
          <p className={`text-sm mt-2 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
            You do not have permission to access admin settings.
          </p>
        </div>
      </div>
    )
  }

  const tabs = [
    {
      id: 'users',
      label: 'User Management',
      icon: FiUsers,
      badge: pendingUsers.length > 0 ? pendingUsers.length : null,
      description: 'Manage analysts, approvals, and user accounts'
    },
    {
      id: 'audit',
      label: 'Audit Log',
      icon: FiActivity,
      badge: null,
      description: 'Track all administrative actions and events'
    },
    {
      id: 'database',
      label: 'Database',
      icon: FiDatabase,
      badge: null,
      description: 'Database health, backups, and maintenance'
    },
    {
      id: 'system',
      label: 'System',
      icon: FiServer,
      badge: null,
      description: 'System information and runtime details'
    },
    {
      id: 'theme',
      label: 'Theme',
      icon: FiDroplet,
      badge: null,
      description: 'Customize colors and appearance'
    },
    {
      id: 'repository',
      label: 'Rule Repo',
      icon: FiGlobe,
      badge: null,
      description: 'Manage rule distribution for external tools'
    },
    {
      id: 'session',
      label: 'Session',
      icon: FiClock,
      badge: null,
      description: 'Configure auto-logout timeout for all users'
    },
    {
      id: 'data-sources',
      label: 'Data Sources',
      icon: FiZap,
      badge: null,
      description: 'Manage external data connections (Elasticsearch, PostgreSQL, etc.)'
    },
    {
      id: 'ipam-discovery-permissions',
      label: 'IPAM Discovery RBAC',
      icon: FiRadio,
      badge: null,
      description: 'Configure discovery operations by role, team, and user'
    },
    {
      id: 'ipam-passive-schedule',
      label: 'IPAM Discovery Schedule',
      icon: FiClock,
      badge: null,
      description: 'Schedule passive discovery and review run history'
    },
    {
      id: 'ai',
      label: 'AI Assistant',
      icon: FiCpu,
      badge: null,
      description: 'Manage local LLM models and AI configuration'
    },
    {
      id: 'notifications',
      label: 'Notifications',
      icon: FiBell,
      badge: null,
      description: 'Send system-wide notifications to all users'
    },
    {
      id: 'webhooks',
      label: 'Webhooks',
      icon: FiLink,
      badge: null,
      description: 'Configure outbound webhook integrations'
    },
    {
      id: 'chat',
      label: 'Chat',
      icon: FiMessageSquare,
      badge: null,
      description: 'Enable or disable the instant messaging feature'
    }
  ]

  return (
    <div className={`min-h-screen ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
      <div className="w-full px-6">
        {/* Header */}
        <div className="mb-6 pt-6">
          <div className="flex items-center gap-3 mb-2">
            <div className="p-3 bg-teal-500/10 rounded-lg">
              <FiShield className="text-teal-500" size={28} />
            </div>
            <div>
              <h1 className={`text-3xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Admin Settings
              </h1>
              <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                System administration and configuration
              </p>
            </div>
          </div>
        </div>

        {/* Tab Navigation */}
        <div className={`border-b mb-6 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <nav className="-mb-px flex gap-4" aria-label="Tabs">
            {tabs.map((tab) => {
              const Icon = tab.icon
              const isActive = activeTab === tab.id
              return (
                <button
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id)}
                  className={`group inline-flex items-center gap-2 px-4 py-3 border-b-2 font-medium text-sm transition-colors ${
                    isActive
                      ? 'border-teal-500 text-teal-500'
                      : isDarkMode
                        ? 'border-transparent text-gray-400 hover:text-gray-300 hover:border-gray-600'
                        : 'border-transparent text-gray-600 hover:text-gray-900 hover:border-gray-300'
                  }`}
                >
                  <Icon size={18} />
                  <span>{tab.label}</span>
                  {tab.badge && (
                    <span className={`ml-1 px-2 py-0.5 text-xs font-semibold rounded-full ${
                      isActive
                        ? 'bg-teal-500 text-white'
                        : isDarkMode
                          ? 'bg-blue-500/20 text-blue-400'
                          : 'bg-blue-100 text-blue-700'
                    }`}>
                      {tab.badge}
                    </span>
                  )}
                </button>
              )
            })}
          </nav>
        </div>

        {/* Tab Content */}
        <div className="pb-6">
          <Suspense fallback={<div className="flex items-center justify-center py-12"><FiLoader className="animate-spin text-2xl text-teal-400 mr-2" /> Loading...</div>}>
            {activeTab === 'users' && <UserManagement />}
            {activeTab === 'audit' && <AuditLog />}
            {activeTab === 'database' && <DatabaseManagement />}
            {activeTab === 'system' && <SystemInfo />}
            {activeTab === 'theme' && <ThemeCustomization />}
            {activeTab === 'repository' && <RuleRepository />}
            {activeTab === 'session' && <SessionSettings />}
            {activeTab === 'data-sources' && <DataSourcesSettings />}
            {activeTab === 'ipam-discovery-permissions' && <IPAMDiscoveryPermissions />}
            {activeTab === 'ipam-passive-schedule' && <IPAMPassiveSchedule />}
            {activeTab === 'ai' && <AISettings />}
            {activeTab === 'notifications' && <SystemNotifications />}
            {activeTab === 'webhooks' && <WebhookSettings />}
            {activeTab === 'chat' && <ChatSettings />}
          </Suspense>
        </div>
      </div>
    </div>
  )
}
