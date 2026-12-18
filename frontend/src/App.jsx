import { BrowserRouter as Router, Routes, Route, Link, Navigate, useLocation } from 'react-router-dom'
import { FiHome, FiList, FiBarChart2, FiMoon, FiSun, FiShare2, FiSettings, FiMenu, FiChevronLeft, FiChevronDown, FiServer, FiDownload, FiLogOut, FiUser, FiMessageSquare, FiShield, FiGlobe, FiTarget, FiCrosshair, FiLayers, FiFileText } from 'react-icons/fi'
import { useTheme, ThemeProvider } from './contexts/ThemeContext'
import { useAuth } from './contexts/AuthContext'
import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query'
import { Toaster, toast } from 'react-hot-toast'
import { lazy, Suspense, useState, useEffect } from 'react'
import ErrorBoundary from './components/common/ErrorBoundary'
import GlobalSearch from './components/common/GlobalSearch'
import Breadcrumbs from './components/common/Breadcrumbs'
import CorrelationWorkspaceRail from './components/common/CorrelationWorkspaceRail'
import ChangePasswordModal from './components/common/ChangePasswordModal'
import SessionTimeoutWarning from './components/common/SessionTimeoutWarning'
import { ConfirmDialogProvider } from './hooks/useConfirm'
import { useAppStore } from './stores/appStore'
import { getChatEnabled } from './api/client'
import MissionWorkspace, { MissionSwitcher } from './components/missions/MissionWorkspace'
import { HuntWorkspaceNavigationContext } from './components/missions/HuntWorkspaceNavigationContext'
import { WorkspaceNavigationBoundary } from './components/missions/WorkspaceNavigationBoundary'
import { useMissionId, withMission } from './components/missions/missionScope'
const ChatPanel = lazy(() => import('./components/common/ChatPanel'))

// Create QueryClient instance
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
      staleTime: 30000,
    },
  },
})

// Clear all cached server state when the user logs out so the next user can't
// briefly see the previous user's data. AuthContext dispatches these events.
//
// IMPORTANT: cancelQueries() must run BEFORE clear() so any in-flight requests
// don't repopulate the cache with the prior user's data after a clear().
// We also scrub auth-sensitive localStorage keys (theme, sidebar state stay)
// so the next user starts with a clean slate.
if (typeof window !== 'undefined') {
  const AUTH_PRESERVE_LS_KEYS = new Set(['theme', 'isDarkMode', 'sidebarCollapsed', 'language'])
  const _scrubLocalStorage = () => {
    try {
      const keysToRemove = []
      for (let i = 0; i < localStorage.length; i += 1) {
        const key = localStorage.key(i)
        if (key && !AUTH_PRESERVE_LS_KEYS.has(key)) keysToRemove.push(key)
      }
      keysToRemove.forEach((k) => localStorage.removeItem(k))
    } catch {
      /* storage may be unavailable in some contexts */
    }
  }
  const _clearCache = async () => {
    try { await queryClient.cancelQueries() } catch { /* no-op */ }
    try { queryClient.clear() } catch { /* no-op */ }
    _scrubLocalStorage()
  }
  window.addEventListener('auth:logout', _clearCache)
  window.addEventListener('auth:inactivity-logout', _clearCache)
  window.addEventListener('auth:unauthorized', _clearCache)
}

// Lazy load components for better initial load performance
const Dashboard = lazy(() => import('./components/analytics/Dashboard'))
const InvestigationList = lazy(() => import('./components/investigations/InvestigationList'))
const InvestigationForm = lazy(() => import('./components/investigations/InvestigationForm'))
const InvestigationView = lazy(() => import('./components/investigations/InvestigationView'))
const Timeline = lazy(() => import('./components/investigations/Timeline'))
const Analytics = lazy(() => import('./components/analytics/Analytics'))
const KnowledgeGraph = lazy(() => import('./components/security/KnowledgeGraph'))
const AdminSettings = lazy(() => import('./components/admin/AdminSettings'))
const IPAM = lazy(() => import('./components/ipam/IPAM'))
const NotificationToast = lazy(() => import('./components/common/NotificationToast'))
const SystemAlertPopup = lazy(() => import('./components/common/SystemAlertPopup'))
const ExportReports = lazy(() => import('./components/analytics/ExportReports'))
const MessageBoard = lazy(() => import('./components/collaboration/MessageBoard'))
const SecurityRules = lazy(() => import('./components/security/DetectionEngineering'))
const ResourceDirectory = lazy(() => import('./components/collaboration/ResourceDirectory'))
const CorrelationHub = lazy(() => import('./components/security/CorrelationHub'))
const HuntOps = lazy(() => import('./components/huntops/HuntOps'))
const HuntTemplateLibrary = lazy(() => import('./components/huntops/HuntTemplateLibrary'))
const MitreAttack = lazy(() => import('./components/mitre/MitreAttack'))
const IntelRequestHub = lazy(() => import('./components/intel/IntelRequestHub'))
const LoginPage = lazy(() => import('./components/auth/LoginPage'))

// Loading fallback component
function LoadingFallback() {
  return (
    <div className="flex items-center justify-center min-h-screen">
      <div className="text-center">
        <div className="spinner mb-4"></div>
        <p className="text-gray-600 dark:text-gray-400">Loading...</p>
      </div>
    </div>
  )
}

function Navigation({ isCollapsed, setIsCollapsed }) {
  const location = useLocation()
  const missionId = useMissionId()
  const { isDarkMode, toggleTheme } = useTheme()
  const { user, logout } = useAuth()
  
  // R10: Collapsible sidebar sections
  const [collapsedSections, setCollapsedSections] = useState(() => {
    try { return JSON.parse(localStorage.getItem('sidebar-sections') || '{}') } catch { return {} }
  })
  const toggleSection = (section) => {
    setCollapsedSections(prev => {
      const next = { ...prev, [section]: !prev[section] }
      try { localStorage.setItem('sidebar-sections', JSON.stringify(next)) } catch {}
      return next
    })
  }
  
  const isActive = (path) => {
    if (path === '/') return location.pathname === '/'
    return location.pathname === path || location.pathname.startsWith(path + '/')
  }
  
  const linkClass = (path) => {
    const active = isActive(path)
    if (isCollapsed) {
      return `flex items-center justify-center w-10 h-10 mx-auto rounded-xl transition-all ${
        active
          ? 'sidebar-link-active text-white'
          : isDarkMode
            ? 'text-gray-400 sidebar-link-hover hover:text-white'
            : 'text-gray-500 hover:bg-gray-100 hover:text-gray-900'
      }`
    }
    return `flex items-center gap-3 px-4 py-3 rounded-lg transition-all ${
      active 
        ? 'sidebar-link-active text-white shadow-lg' 
        : isDarkMode 
          ? 'text-gray-300 sidebar-link-hover hover:text-white' 
          : 'text-gray-700 hover:bg-gray-100 hover:text-gray-900'
    }`
  }
  
  return (
    <aside 
      className={`fixed left-0 top-0 h-screen flex flex-col transition-all duration-300 ease-in-out ${
        isCollapsed ? 'w-16' : 'w-64'
      } ${
        isDarkMode ? 'border-r border-[#2a2a2a]' : 'bg-white border-r border-gray-200'
      } shadow-lg z-40 overflow-hidden`}
      style={isDarkMode ? { backgroundColor: 'var(--color-sidebar-bg)' } : {}}
    >
      {/* Logo Section */}
      <div className={`${isCollapsed ? 'p-3' : 'p-6'} border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'} flex items-center ${isCollapsed ? 'justify-center' : 'justify-between'} transition-all duration-300`}>
        {isCollapsed ? (
          <img src="/assets/metis-logo.svg" alt="METIS" className="w-8 h-8 rounded-lg mb-1" title="METIS" />
        ) : (
          <div className="flex items-center gap-3 min-w-0 flex-1">
            <img src="/assets/metis-logo.svg" alt="METIS" className="w-10 h-10 flex-shrink-0 rounded-lg" />
            <h1 className={`text-lg font-bold whitespace-nowrap overflow-hidden text-ellipsis ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
              METIS
            </h1>
          </div>
        )}
        <button
          onClick={() => setIsCollapsed(!isCollapsed)}
          className={`p-2 rounded-lg transition-all flex-shrink-0 ${
            isDarkMode ? 'hover:bg-[#2a2a2a] text-gray-300' : 'hover:bg-gray-100 text-gray-700'
          }`}
          title={isCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {isCollapsed ? <FiMenu size={20} /> : <FiChevronLeft size={20} />}
        </button>
      </div>

      {/* User Info */}
      {user && (
        <div className={`${isCollapsed ? 'py-3 flex justify-center' : 'p-4'} border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div className={`flex items-center ${isCollapsed ? 'justify-center' : 'gap-3'}`}>
            <div className="w-8 h-8 bg-blue-500 rounded-full flex items-center justify-center flex-shrink-0" title={isCollapsed ? user.name : undefined}>
              <FiUser size={16} className="text-white" />
            </div>
            {!isCollapsed && (
              <div className="flex-1 min-w-0">
                <p className={`text-sm font-medium truncate ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                  {user.name}
                </p>
                <p className={`text-xs truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                  {user.email}
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Navigation Links */}
      <nav className={`flex-1 overflow-y-auto ${isCollapsed ? 'px-1 py-3' : 'p-4'} custom-scrollbar`}>
        <div className={`${isCollapsed ? 'space-y-2 flex flex-col items-center' : 'space-y-1'}`}>
          <Link to={withMission('/', missionId)} className={linkClass('/')} title="Dashboard">
            <FiHome size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">Dashboard</span>}
          </Link>

          {/* Operations */}
          {isCollapsed
            ? <div className={`w-6 border-t ${isDarkMode ? 'border-[#333]' : 'border-gray-200'}`} />
            : <button onClick={() => toggleSection('operations')} className={`w-full flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider px-4 pt-4 pb-1 ${isDarkMode ? 'text-gray-600 hover:text-gray-400' : 'text-gray-400 hover:text-gray-600'} transition-colors`}>
                <span>Operations</span>
                <FiChevronDown size={12} className={`transition-transform ${collapsedSections.operations ? '-rotate-90' : ''}`} />
              </button>
          }
          {(!collapsedSections.operations || isCollapsed) && (<>
          <Link to={withMission('/hunt-ops', missionId)} className={linkClass('/hunt-ops')} title="Hunt Ops">
            <FiCrosshair size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">Hunt Ops</span>}
          </Link>
          <Link to={withMission('/investigations', missionId)} className={linkClass('/investigations')} title="Investigations">
            <FiList size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">Investigations</span>}
          </Link>
          <Link to={withMission('/ipam', missionId)} className={linkClass('/ipam')} title="IPAM">
            <FiServer size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">IPAM</span>}
          </Link>
          <Link to={withMission('/resources', missionId)} className={linkClass('/resources')} title="Resources">
            <FiGlobe size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">Resources</span>}
          </Link>
          <Link to={withMission('/message-board', missionId)} className={linkClass('/message-board')} title="Message Board">
            <FiMessageSquare size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">Message Board</span>}
          </Link>
          <Link to={withMission('/intel-requests', missionId)} className={linkClass('/intel-requests')} title="Intel Requests">
            <FiFileText size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">Intel Requests</span>}
          </Link>
          </>)}

          {/* Intelligence */}
          {isCollapsed
            ? <div className={`w-6 border-t ${isDarkMode ? 'border-[#333]' : 'border-gray-200'}`} />
            : <button onClick={() => toggleSection('intelligence')} className={`w-full flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider px-4 pt-4 pb-1 ${isDarkMode ? 'text-gray-600 hover:text-gray-400' : 'text-gray-400 hover:text-gray-600'} transition-colors`}>
                <span>Intelligence</span>
                <FiChevronDown size={12} className={`transition-transform ${collapsedSections.intelligence ? '-rotate-90' : ''}`} />
              </button>
          }
          {(!collapsedSections.intelligence || isCollapsed) && (<>
          <Link to={withMission('/analytics', missionId)} className={linkClass('/analytics')} title="Analytics">
            <FiBarChart2 size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">Analytics</span>}
          </Link>
          <Link to={withMission('/knowledge-graph', missionId)} className={linkClass('/knowledge-graph')} title="Knowledge Graph">
            <FiShare2 size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">Knowledge Graph</span>}
          </Link>
          </>)}

          {/* Tools */}
          {isCollapsed
            ? <div className={`w-6 border-t ${isDarkMode ? 'border-[#333]' : 'border-gray-200'}`} />
            : <button onClick={() => toggleSection('tools')} className={`w-full flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider px-4 pt-4 pb-1 ${isDarkMode ? 'text-gray-600 hover:text-gray-400' : 'text-gray-400 hover:text-gray-600'} transition-colors`}>
                <span>Tools</span>
                <FiChevronDown size={12} className={`transition-transform ${collapsedSections.tools ? '-rotate-90' : ''}`} />
              </button>
          }
          {(!collapsedSections.tools || isCollapsed) && (<>
          <Link to={withMission('/mitre', missionId)} className={linkClass('/mitre')} title="MITRE ATT&CK">
            <FiLayers size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">MITRE ATT&CK</span>}
          </Link>
          <Link to={withMission('/rules', missionId)} className={linkClass('/rules')} title="Detection Engineering">
            <FiShield size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">Detection Engineering</span>}
          </Link>
          <Link to={withMission('/correlations', missionId)} className={linkClass('/correlations')} title="Correlation Hub">
            <FiTarget size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">Correlation Hub</span>}
          </Link>
          <Link to={withMission('/export', missionId)} className={linkClass('/export')} title="Export Reports">
            <FiDownload size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">Export Reports</span>}
          </Link>
          </>)}

          {/* Admin */}
          {user?.is_admin && (
            <>
              {isCollapsed
                ? <div className={`w-6 border-t ${isDarkMode ? 'border-[#333]' : 'border-gray-200'}`} />
                : <button onClick={() => toggleSection('admin')} className={`w-full flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider px-4 pt-4 pb-1 ${isDarkMode ? 'text-gray-600 hover:text-gray-400' : 'text-gray-400 hover:text-gray-600'} transition-colors`}>
                    <span>Admin</span>
                    <FiChevronDown size={12} className={`transition-transform ${collapsedSections.admin ? '-rotate-90' : ''}`} />
                  </button>
              }
              {(!collapsedSections.admin || isCollapsed) && (
              <Link to={withMission('/admin', missionId)} className={linkClass('/admin')} title="Admin Settings">
                <FiSettings size={20} className="flex-shrink-0" />
                {!isCollapsed && <span className="whitespace-nowrap">Admin Settings</span>}
              </Link>
              )}
            </>
          )}
        </div>
      </nav>

      {/* Theme Toggle at Bottom */}
      <div className={`${isCollapsed ? 'p-2' : 'p-4'} border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'} transition-all duration-300 space-y-2`}>
        <button
          onClick={toggleTheme}
          className={`${isCollapsed ? 'w-auto mx-auto p-2' : 'w-full px-4 py-3'} flex items-center ${isCollapsed ? 'justify-center' : 'gap-3'} rounded-lg transition-all ${
            isDarkMode 
              ? 'text-gray-300 sidebar-link-hover hover:text-white' 
              : 'bg-gray-100 text-gray-700 hover:bg-gray-200 hover:text-gray-900'
          }`}
          title={isDarkMode ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
        >
          {isDarkMode ? <FiSun size={20} className="flex-shrink-0" /> : <FiMoon size={20} className="flex-shrink-0" />}
          {!isCollapsed && <span className="whitespace-nowrap">{isDarkMode ? 'Light Mode' : 'Dark Mode'}</span>}
        </button>
        
        {user && (
          <button
            onClick={logout}
            className={`${isCollapsed ? 'w-auto mx-auto p-2' : 'w-full px-4 py-3'} flex items-center ${isCollapsed ? 'justify-center' : 'gap-3'} rounded-lg transition-all ${
              isDarkMode 
                ? 'bg-red-900/20 text-red-400 hover:bg-red-900/30 hover:text-red-300' 
                : 'bg-red-50 text-red-700 hover:bg-red-100 hover:text-red-800'
            }`}
            title="Logout"
          >
            <FiLogOut size={20} className="flex-shrink-0" />
            {!isCollapsed && <span className="whitespace-nowrap">Logout</span>}
          </button>
        )}
      </div>
    </aside>
  )
}

function AppContent() {
  const { isDarkMode } = useTheme()
  const { user, loading } = useAuth()
  const missionId = useMissionId()
  const correlationRailOpen = useAppStore((s) => s.correlationRailOpen)
  const [hasUnsavedHuntChanges, setHasUnsavedHuntChanges] = useState(false)
  const [isCollapsed, setIsCollapsed] = useState(() => {
    try { return localStorage.getItem('sidebar-collapsed') === 'true' } catch { return false }
  })
  const [showPasswordChangeModal, setShowPasswordChangeModal] = useState(false)

  // Check if chat feature is enabled
  const { data: chatStatus } = useQuery({
    queryKey: ['chat-enabled'],
    queryFn: getChatEnabled,
    enabled: !!user,
    staleTime: 60000,
  })
  const chatEnabled = chatStatus?.chat_enabled ?? false

  // Persist sidebar collapse state
  useEffect(() => {
    try { localStorage.setItem('sidebar-collapsed', isCollapsed) } catch { /* localStorage may be unavailable */ }
  }, [isCollapsed])
  
  // Check if user must change password
  useEffect(() => {
    if (user?.must_change_password) {
      setShowPasswordChangeModal(true)
    }
  }, [user])
  
  // Listen for inactivity logout event
  useEffect(() => {
    const handleInactivityLogout = () => {
      toast('You were logged out due to inactivity', {
        icon: '🔒',
        duration: 5000,
      })
    }
    
    window.addEventListener('auth:inactivity-logout', handleInactivityLogout)
    return () => window.removeEventListener('auth:inactivity-logout', handleInactivityLogout)
  }, [])
  
  // Show login page if not authenticated
  if (loading) {
    return <LoadingFallback />
  }

  const handlePasswordChangeSuccess = () => {
    toast.success('Password changed successfully!')
  }

  // Show standalone login page when not authenticated
  if (!user) {
    return (
      <Suspense fallback={<LoadingFallback />}>
        <LoginPage onShowPasswordChange={() => setShowPasswordChangeModal(true)} />
      </Suspense>
    )
  }
  
  return (
    <div className={`min-h-screen ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
      {showPasswordChangeModal && user && (
        <ChangePasswordModal 
          onClose={() => setShowPasswordChangeModal(false)}
          onSuccess={handlePasswordChangeSuccess}
          isRequired={user.must_change_password}
        />
      )}
      
      <Navigation isCollapsed={isCollapsed} setIsCollapsed={setIsCollapsed} />
      <HuntWorkspaceNavigationContext.Provider value={{ hasUnsavedChanges: hasUnsavedHuntChanges, setHasUnsavedChanges: setHasUnsavedHuntChanges }}>
      <div
        className={`transition-all duration-300 ease-in-out min-h-screen ${
          isCollapsed ? 'ml-16' : 'ml-64'
        }`}
        style={{ marginRight: `calc(var(--chat-panel-width, 0px) + ${correlationRailOpen ? '320px' : '40px'})` }}
      >
        {/* Global Search Bar */}
        <div className={`sticky top-0 z-30 ${isDarkMode ? 'bg-[#0a0a0a] border-b border-[#2a2a2a]' : 'bg-white border-b border-gray-200'} shadow-sm`}>
          <div className="w-full px-6 py-4">
            <MissionSwitcher />
            {missionId && <p className="mb-1 text-xs text-gray-600 dark:text-gray-400">Search is limited to this workspace and its assigned sources.</p>}
            <GlobalSearch />
          </div>
          <Breadcrumbs />
        </div>
        
        {/* Main Content */}
        <main className={`w-full ${location.pathname === '/message-board' ? 'px-0 py-0' : 'px-6 py-6'}`}>
          <ErrorBoundary>
            <Suspense fallback={<LoadingFallback />}>
              <Routes>
                <Route path="/" element={<Dashboard />} />
                <Route path="/missions" element={<MissionWorkspace />} />
                <Route path="/missions/:missionId" element={<MissionWorkspace />} />
                <Route path="/investigations" element={<InvestigationList />} />
                <Route path="/create" element={<InvestigationForm />} />
                <Route path="/investigations/:id" element={<InvestigationView />} />
                <Route path="/investigations/:id/edit" element={<InvestigationForm />} />
                <Route path="/investigations/:id/timeline" element={<Timeline />} />
                <Route path="/analytics" element={<Analytics />} />
                <Route path="/knowledge-graph" element={<KnowledgeGraph />} />
                <Route path="/message-board" element={<MessageBoard />} />
                <Route path="/ipam" element={<IPAM />} />
                <Route path="/rules" element={<SecurityRules />} />
                <Route path="/hunt-ops" element={<HuntOps />} />
                <Route path="/hunt-ops/templates" element={<HuntTemplateLibrary />} />
                <Route path="/hunt-ops/:id" element={<HuntOps />} />
                <Route path="/mitre" element={<MitreAttack />} />
                <Route path="/resources" element={<ResourceDirectory />} />
                <Route path="/intel-requests" element={<IntelRequestHub />} />
                <Route path="/intel-requests/:id" element={<IntelRequestHub />} />
                <Route path="/correlations" element={<CorrelationHub />} />
                <Route path="/export" element={<ExportReports />} />
                <Route path="/admin" element={user?.is_admin ? <AdminSettings /> : <Navigate to="/" replace />} />
                <Route path="*" element={
                  <div className="flex flex-col items-center justify-center py-32">
                    <h1 className={`text-7xl font-bold mb-4 ${isDarkMode ? 'text-gray-700' : 'text-gray-300'}`}>404</h1>
                    <p className={`text-lg mb-6 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Page not found</p>
                    <Link to="/" className="px-6 py-2.5 bg-teal-500 text-white rounded-lg font-medium hover:bg-teal-600 transition-colors">Go to Dashboard</Link>
                  </div>
                } />
              </Routes>
            </Suspense>
          </ErrorBoundary>
        </main>
      </div>
      </HuntWorkspaceNavigationContext.Provider>

      {/* Real-time notification toasts */}
      <Suspense fallback={null}>
        <NotificationToast />
      </Suspense>
      
      {/* System alert popup (requires acknowledgement) */}
      <Suspense fallback={null}>
        <SystemAlertPopup />
      </Suspense>
      
      {/* Session timeout warning */}
      <SessionTimeoutWarning />
      
      {/* Chat panel */}
      {chatEnabled && (
        <Suspense fallback={null}>
          <ChatPanel />
        </Suspense>
      )}

      {/* Correlation workspace rail */}
      <CorrelationWorkspaceRail />
      
      {/* Global confirm dialog */}
      <ConfirmDialogProvider />
      
      {/* Toast notifications */}
      <Toaster 
        position="top-right"
        toastOptions={{
          duration: 4000,
          style: {
            background: isDarkMode ? '#1a1a1a' : '#ffffff',
            color: isDarkMode ? '#fff' : '#000',
            border: `1px solid ${isDarkMode ? '#2a2a2a' : '#e5e7eb'}`,
          },
          success: {
            iconTheme: {
              primary: '#14B8A6',
              secondary: '#fff',
            },
          },
          error: {
            iconTheme: {
              primary: '#ff4757',
              secondary: '#fff',
            },
          },
        }}
      />
    </div>
  )
}

function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <Router>
          <WorkspaceNavigationBoundary>
            <AppContent />
          </WorkspaceNavigationBoundary>
        </Router>
      </ThemeProvider>
    </QueryClientProvider>
  )
}

export default App
