import { useState, lazy, Suspense } from 'react'
import { FiUsers, FiDatabase, FiShield, FiDroplet, FiActivity, FiServer, FiGlobe, FiClock, FiZap, FiCpu, FiBell, FiLoader, FiLink, FiMessageSquare, FiRadio } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import { useQuery } from '@tanstack/react-query'
import { getPendingRegistrations } from '../../api/client'
import { Link, useSearchParams } from 'react-router-dom'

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
const IntegrationHealth = lazy(() => import('./IntegrationHealth'))

export default function AdminSettings() {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const [searchParams] = useSearchParams()
  const [search, setSearch] = useState('')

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
      id: 'integration-health',
      label: 'Integration Health',
      icon: FiActivity,
      badge: null,
      description: 'Review recorded integration health and linked consumers'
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
  const activeTab = tabs.some(tab => tab.id === searchParams.get('section')) ? searchParams.get('section') : 'users'
  const groups = [
    { label: 'Access & security', ids: ['users', 'session', 'audit', 'ipam-discovery-permissions'] },
    { label: 'System & appearance', ids: ['database', 'system', 'theme'] },
    { label: 'Integrations & discovery', ids: ['integration-health', 'data-sources', 'repository', 'ipam-passive-schedule', 'webhooks'] },
    { label: 'Communication & AI', ids: ['ai', 'notifications', 'chat'] },
  ]
  const matchingGroups = groups.map(group => ({
    ...group,
    tabs: group.ids.map(id => tabs.find(tab => tab.id === id)).filter(tab =>
      `${tab.label} ${tab.description} ${group.label}`.toLowerCase().includes(search.trim().toLowerCase())),
  })).filter(group => group.tabs.length)
  const sectionUrl = id => {
    const next = new URLSearchParams(searchParams)
    next.set('section', id)
    return `?${next}`
  }

  return (
    <div className={`min-h-screen ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
      <div className="w-full px-4 sm:px-6">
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

        <div className="flex flex-col lg:flex-row gap-6 items-start">
        <nav className={`w-full lg:w-64 lg:shrink-0 rounded-lg border p-3 ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`} aria-label="Admin settings sections">
          <label htmlFor="admin-section-search" className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Search settings</label>
          <input id="admin-section-search" type="search" value={search} onChange={event => setSearch(event.target.value)} placeholder="Search sections" className={`w-full rounded-md border px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-teal-500 ${isDarkMode ? 'bg-[#111] border-gray-700 text-white' : 'bg-white border-gray-300 text-gray-900'}`} />
          {matchingGroups.length === 0 && <p className={`text-sm mt-4 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>No matching settings.</p>}
          {matchingGroups.map(group => (
            <div key={group.label} className="mt-4">
              <h2 className={`px-2 text-xs font-semibold uppercase tracking-wide ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{group.label}</h2>
              <div className="mt-1 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-1 gap-1">
            {group.tabs.map((tab) => {
              const Icon = tab.icon
              const isActive = activeTab === tab.id
              return (
                <Link
                  key={tab.id}
                  to={sectionUrl(tab.id)}
                  aria-current={isActive ? 'page' : undefined}
                  className={`w-full text-left inline-flex items-center gap-2 px-2 py-2 rounded-md font-medium text-sm transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 ${
                    isActive
                      ? isDarkMode ? 'bg-teal-500/20 text-teal-300' : 'bg-teal-50 text-teal-800'
                      : isDarkMode
                        ? 'text-gray-300 hover:bg-gray-800'
                        : 'text-gray-700 hover:bg-gray-100'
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
                </Link>
              )
            })}
              </div>
            </div>
          ))}
        </nav>

        {/* Tab Content */}
        <div className="pb-6 min-w-0 w-full">
          <p className={`mb-4 text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>{tabs.find(tab => tab.id === activeTab)?.description}</p>
          <Suspense fallback={<div className="flex items-center justify-center py-12"><FiLoader className="animate-spin text-2xl text-teal-400 mr-2" /> Loading...</div>}>
            {activeTab === 'users' && <UserManagement />}
            {activeTab === 'audit' && <AuditLog />}
            {activeTab === 'database' && <DatabaseManagement />}
            {activeTab === 'system' && <SystemInfo />}
            {activeTab === 'theme' && <ThemeCustomization />}
            {activeTab === 'repository' && <RuleRepository />}
            {activeTab === 'session' && <SessionSettings />}
            {activeTab === 'data-sources' && <DataSourcesSettings />}
            {activeTab === 'integration-health' && <IntegrationHealth />}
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
    </div>
  )
}
