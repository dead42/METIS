import { useState, useMemo, useEffect, useRef } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiEdit2, FiUserCheck, FiUserX, FiKey, FiPlus, FiX, FiMail, FiUsers, FiMapPin, FiClock, FiCheckCircle, FiXCircle, FiEye, FiEyeOff, FiShield, FiUser, FiSearch, FiFilter, FiAlertTriangle, FiTrash2, FiArrowRight, FiUpload } from 'react-icons/fi'
import { CheckCircleIcon, XCircleIcon } from '@heroicons/react/24/outline'
import { useTheme } from '../../contexts/ThemeContext'
import { getAnalystName } from '../../utils/analysts'
import { useAuth } from '../../contexts/AuthContext'
import { getPendingRegistrations, approveRegistration, rejectRegistration, deactivateAnalyst, hardDeleteAnalyst, getAnalystInvestigationCount, getOnlineUsers } from '../../api/client'
import { format, formatDistanceToNow } from 'date-fns'
import api from '../../api/client'
import toast from 'react-hot-toast'
import { useConfirm } from '../../hooks/useConfirm'

export default function UserManagement() {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const [activeSubTab, setActiveSubTab] = useState('analysts')
  const [showForm, setShowForm] = useState(false)
  const [editingId, setEditingId] = useState(null)
  const [showPasswordModal, setShowPasswordModal] = useState(false)
  const [selectedAnalystId, setSelectedAnalystId] = useState(null)
  const [resetPassword, setResetPassword] = useState('')
  const [confirmResetPassword, setConfirmResetPassword] = useState('')
  const [showResetPassword, setShowResetPassword] = useState(false)
  const [showDeactivateConfirm, setShowDeactivateConfirm] = useState(null)
  const [showHardDeleteConfirm, setShowHardDeleteConfirm] = useState(null)
  const [showToggleAdminConfirm, setShowToggleAdminConfirm] = useState(null)
  const [deactivateReason, setDeactivateReason] = useState('')
  const [rejectReason, setRejectReason] = useState('')
  const [deleteReason, setDeleteReason] = useState('')
  const [transferToAnalystId, setTransferToAnalystId] = useState('')
  const [investigationCount, setInvestigationCount] = useState(0)
  const [formData, setFormData] = useState({
    first_name: '',
    last_name: '',
    team_name: '',
    location: '',
    email: '',
    password: '',
    confirm_password: '',
    is_admin: false,
    can_manage_ipam_discovery: false,
    create_with_password: false
  })
  const [searchQuery, setSearchQuery] = useState('')
  const [filterStatus, setFilterStatus] = useState('all')
  const [showRejectConfirm, setShowRejectConfirm] = useState(null)
  const csvInputRef = useRef(null)
  const [showPassword, setShowPassword] = useState(false)
  const [showConfirmPassword, setShowConfirmPassword] = useState(false)
  const [passwordStrength, setPasswordStrength] = useState({
    hasMinLength: false,
    hasUpperCase: false,
    hasLowerCase: false,
    hasDigit: false,
    hasSpecialChar: false
  })

  // Fetch pending registrations
  // Fetch analysts via useQuery (consistent with pending registrations)
  const { data: analysts = [], isLoading: loading } = useQuery({
    queryKey: ['analysts'],
    queryFn: async () => {
      const response = await api.get('/analysts?active_only=false')
      return response.data
    },
    enabled: activeSubTab === 'analysts',
  })

  const { data: pendingUsers = [], isLoading: pendingLoading } = useQuery({
    queryKey: ['pending-registrations'],
    queryFn: getPendingRegistrations,
    enabled: user?.is_admin === true && activeSubTab === 'approvals',
  })

  // Bulk-approve/reject selection (reduces N one-at-a-time clicks to a single batch action)
  const [selectedPendingIds, setSelectedPendingIds] = useState(new Set())
  useEffect(() => { setSelectedPendingIds(new Set()) }, [activeSubTab, pendingUsers.length])
  const toggleSelectPending = (id) => {
    setSelectedPendingIds(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id); else next.add(id)
      return next
    })
  }
  const toggleSelectAllPending = () => {
    setSelectedPendingIds(prev => prev.size === pendingUsers.length ? new Set() : new Set(pendingUsers.map(r => r.id)))
  }

  // Poll online/active status every 30 seconds
  const { data: onlineStatus = { online: [], recently_active: [] } } = useQuery({
    queryKey: ['online-users'],
    queryFn: getOnlineUsers,
    enabled: user?.is_admin === true && activeSubTab === 'analysts',
    refetchInterval: 30000,
  })

  const getStatusInfo = (analystId) => {
    if (onlineStatus.online.includes(analystId)) {
      return { label: 'Online', color: 'text-green-500', bg: 'bg-green-500', ring: 'ring-green-500/30' }
    }
    if (onlineStatus.recently_active.includes(analystId)) {
      return { label: 'Active', color: 'text-yellow-500', bg: 'bg-yellow-500', ring: 'ring-yellow-500/30' }
    }
    return { label: 'Offline', color: 'text-gray-500', bg: 'bg-gray-500', ring: 'ring-gray-500/30' }
  }

  const approveMutation = useMutation({
    mutationFn: approveRegistration,
    onSuccess: (data) => {
      const userName = data.approved_analyst 
        ? getAnalystName(data.approved_analyst, 'User') 
        : 'User'
      toast.success(`${userName} has been approved`)
      queryClient.invalidateQueries({ queryKey: ['pending-registrations'] })
      queryClient.invalidateQueries({ queryKey: ['analysts'] })
    },
    onError: (error) => {
      toast.error(error.message || 'Failed to approve user')
    },
  })

  const rejectMutation = useMutation({
    mutationFn: ({ id, reason }) => rejectRegistration(id, reason),
    onSuccess: () => {
      toast.success('Registration request has been rejected')
      queryClient.invalidateQueries({ queryKey: ['pending-registrations'] })
      setRejectReason('')
    },
    onError: (error) => {
      toast.error(error.message || 'Failed to reject user')
    },
  })

  const bulkApproveMutation = useMutation({
    mutationFn: async (ids) => {
      const results = await Promise.allSettled(ids.map((id) => approveRegistration(id)))
      const failed = results.filter(r => r.status === 'rejected').length
      return { total: ids.length, failed }
    },
    onSuccess: ({ total, failed }) => {
      const succeeded = total - failed
      if (succeeded > 0) toast.success(`Approved ${succeeded} of ${total} user${total === 1 ? '' : 's'}`)
      if (failed > 0) toast.error(`${failed} approval${failed === 1 ? '' : 's'} failed`)
      queryClient.invalidateQueries({ queryKey: ['pending-registrations'] })
      queryClient.invalidateQueries({ queryKey: ['analysts'] })
      setSelectedPendingIds(new Set())
    },
    onError: () => toast.error('Bulk approval failed'),
  })

  const bulkRejectMutation = useMutation({
    mutationFn: async ({ ids, reason }) => {
      const results = await Promise.allSettled(ids.map((id) => rejectRegistration(id, reason || null)))
      const failed = results.filter(r => r.status === 'rejected').length
      return { total: ids.length, failed }
    },
    onSuccess: ({ total, failed }) => {
      const succeeded = total - failed
      if (succeeded > 0) toast.success(`Rejected ${succeeded} of ${total} request${total === 1 ? '' : 's'}`)
      if (failed > 0) toast.error(`${failed} rejection${failed === 1 ? '' : 's'} failed`)
      queryClient.invalidateQueries({ queryKey: ['pending-registrations'] })
      setSelectedPendingIds(new Set())
      setRejectReason('')
    },
    onError: () => toast.error('Bulk rejection failed'),
  })

  const handleBulkApprove = async () => {
    const ids = Array.from(selectedPendingIds)
    if (!ids.length) return
    const ok = await confirm({
      title: 'Approve Selected Users',
      message: `Approve ${ids.length} selected registration${ids.length === 1 ? '' : 's'}?`,
      severity: 'info',
      confirmLabel: 'Approve All',
    })
    if (ok) bulkApproveMutation.mutate(ids)
  }

  const handleInputChange = (e) => {
    const { name, value, type, checked } = e.target
    const newValue = type === 'checkbox' ? checked : value
    setFormData(prev => ({ ...prev, [name]: newValue }))
    
    if (name === 'password') {
      setPasswordStrength({
        hasMinLength: value.length >= 8,
        hasUpperCase: /[A-Z]/.test(value),
        hasLowerCase: /[a-z]/.test(value),
        hasDigit: /\d/.test(value),
        hasSpecialChar: /[!@#$%^&*()_+\-=\[\]{}|;:'",.\//<>?]/.test(value)
      })
    }
  }

  const handleCsvImport = async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    e.target.value = ''
    
    const formData = new FormData()
    formData.append('file', file)
    
    try {
      const { data } = await api.post('/analysts/bulk-import', formData, {
        headers: { 'Content-Type': 'multipart/form-data' }
      })
      if (data.created > 0) {
        toast.success(`Imported ${data.created} users${data.skipped ? `, ${data.skipped} skipped` : ''}`)
        queryClient.invalidateQueries({ queryKey: ['analysts'] })
      } else {
        toast.error(data.errors?.[0] || 'No users imported')
      }
      if (data.errors?.length > 0) {
        // Show first few errors as toasts; full list available in server response
        data.errors.slice(0, 3).forEach(err => toast.error(String(err).slice(0, 200), { duration: 6000 }))
        if (data.errors.length > 3) {
          toast(`+${data.errors.length - 3} more errors`, { icon: 'ℹ️' })
        }
      }
    } catch (err) {
      toast.error(err.response?.data?.detail || 'Failed to import CSV')
    }
  }

  const handleSubmit = async (e) => {
    e.preventDefault()
    
    if (!formData.first_name || !formData.last_name || !formData.team_name || !formData.location) {
      toast.error('Please fill in all required fields')
      return
    }

    if (formData.create_with_password && !editingId) {
      if (!formData.email) {
        toast.error('Email is required when creating account with password')
        return
      }
      if (!formData.password) {
        toast.error('Password is required')
        return
      }
      if (formData.password !== formData.confirm_password) {
        toast.error('Passwords do not match')
        return
      }
      if (!Object.values(passwordStrength).every(v => v)) {
        toast.error('Password does not meet all requirements')
        return
      }
    }

    try {
      if (editingId) {
        await api.put(`/analysts/${editingId}`, formData)
        toast.success('Analyst updated successfully')
      } else if (formData.create_with_password) {
        await api.post('/analysts/create-with-password', {
          first_name: formData.first_name,
          last_name: formData.last_name,
          email: formData.email,
          password: formData.password,
          team_name: formData.team_name,
          location: formData.location,
          is_admin: formData.is_admin,
          can_manage_ipam_discovery: formData.can_manage_ipam_discovery
        })
        toast.success('Account created successfully. User must change password on first login.')
      } else {
        await api.post('/analysts', formData)
        toast.success('Analyst profile created successfully')
      }
      
      resetForm()
      queryClient.invalidateQueries({ queryKey: ['analysts'] })
    } catch (err) {
      const errorMsg = err.response?.data?.detail || (editingId ? 'Failed to update analyst' : 'Failed to create analyst')
      toast.error(errorMsg)
    }
  }

  const resetForm = () => {
    setFormData({
      first_name: '',
      last_name: '',
      team_name: '',
      location: '',
      email: '',
      password: '',
      confirm_password: '',
      is_admin: false,
      can_manage_ipam_discovery: false,
      create_with_password: false
    })
    setShowForm(false)
    setEditingId(null)
  }

  // Filtered analysts based on search and filter
  const filteredAnalysts = useMemo(() => {
    return analysts.filter(a => {
      const matchesSearch = !searchQuery || 
        getAnalystName(a, '').toLowerCase().includes(searchQuery.toLowerCase()) ||
        (a.email && a.email.toLowerCase().includes(searchQuery.toLowerCase())) ||
        a.team_name.toLowerCase().includes(searchQuery.toLowerCase()) ||
        a.location.toLowerCase().includes(searchQuery.toLowerCase())
      
      const matchesFilter = filterStatus === 'all' ||
        (filterStatus === 'active' && a.is_active) ||
        (filterStatus === 'inactive' && !a.is_active) ||
        (filterStatus === 'admin' && a.is_admin)
      
      return matchesSearch && matchesFilter
    })
  }, [analysts, searchQuery, filterStatus])

  const handleEdit = (analyst) => {
    setFormData({
      first_name: analyst.first_name,
      last_name: analyst.last_name,
      team_name: analyst.team_name,
      location: analyst.location,
      email: analyst.email || '',
      password: '',
      confirm_password: '',
      is_admin: analyst.is_admin || false,
      can_manage_ipam_discovery: analyst.can_manage_ipam_discovery || false,
      create_with_password: false
    })
    setEditingId(analyst.id)
    setShowForm(true)
  }

  const handleDeactivate = (analyst) => {
    setDeactivateReason('')
    setShowDeactivateConfirm(analyst)
  }

  const confirmDeactivate = async () => {
    if (!showDeactivateConfirm) return
    try {
      await deactivateAnalyst(showDeactivateConfirm.id, deactivateReason || null)
      toast.success('Analyst deactivated')
      queryClient.invalidateQueries({ queryKey: ['analysts'] })
    } catch (err) {
      toast.error(err.response?.data?.detail || 'Failed to deactivate analyst')
    } finally {
      setShowDeactivateConfirm(null)
      setDeactivateReason('')
    }
  }

  const handleHardDelete = async (analyst) => {
    setDeleteReason('')
    setTransferToAnalystId('')
    setShowHardDeleteConfirm(analyst)
    // Fetch investigation count
    try {
      const count = await getAnalystInvestigationCount(analyst.id)
      setInvestigationCount(count)
    } catch (err) {
      setInvestigationCount(0)
    }
  }

  const confirmHardDelete = async () => {
    if (!showHardDeleteConfirm) return
    try {
      const result = await hardDeleteAnalyst(showHardDeleteConfirm.id, {
        reason: deleteReason || null,
        transferToAnalystId: transferToAnalystId ? parseInt(transferToAnalystId) : null
      })
      const msg = result.transferred_count > 0 
        ? `Analyst deleted. ${result.transferred_count} investigations transferred.`
        : 'Analyst permanently deleted'
      toast.success(msg)
      queryClient.invalidateQueries({ queryKey: ['analysts'] })
    } catch (err) {
      toast.error(err.response?.data?.detail || 'Failed to delete analyst')
    } finally {
      setShowHardDeleteConfirm(null)
      setDeleteReason('')
      setTransferToAnalystId('')
      setInvestigationCount(0)
    }
  }

  const handleActivate = async (id) => {
    try {
      await api.put(`/analysts/${id}`, { is_active: true, deactivation_reason: null })
      toast.success('Analyst activated')
      queryClient.invalidateQueries({ queryKey: ['analysts'] })
    } catch (err) {
      toast.error('Failed to activate analyst')
    }
  }

  const handleToggleAdmin = (analyst) => {
    setShowToggleAdminConfirm(analyst)
  }

  const confirmToggleAdmin = async () => {
    if (!showToggleAdminConfirm) return
    const analyst = showToggleAdminConfirm
    try {
      await api.put(`/analysts/${analyst.id}`, { is_admin: !analyst.is_admin })
      toast.success(analyst.is_admin ? 'Admin privileges revoked' : 'Admin privileges granted')
      queryClient.invalidateQueries({ queryKey: ['analysts'] })
    } catch (err) {
      toast.error(err.response?.data?.detail || 'Failed to update admin status')
    } finally {
      setShowToggleAdminConfirm(null)
    }
  }

  const handleResetPassword = (analystId) => {
    setSelectedAnalystId(analystId)
    setResetPassword('')
    setConfirmResetPassword('')
    setShowPasswordModal(true)
  }

  const submitPasswordReset = async () => {
    // Check passwords match
    if (resetPassword !== confirmResetPassword) {
      toast.error('Passwords do not match')
      return
    }

    const strength = {
      hasMinLength: resetPassword.length >= 8,
      hasUpperCase: /[A-Z]/.test(resetPassword),
      hasLowerCase: /[a-z]/.test(resetPassword),
      hasDigit: /\d/.test(resetPassword),
      hasSpecialChar: /[!@#$%^&*()_+\-=\[\]{}|;:'",.\//<>?]/.test(resetPassword)
    }

    if (!Object.values(strength).every(v => v)) {
      toast.error('Password does not meet all requirements')
      return
    }

    try {
      await api.post(`/analysts/${selectedAnalystId}/reset-password`, {
        new_password: resetPassword
      })
      
      toast.success('Password reset successfully')
      setShowPasswordModal(false)
      setResetPassword('')
      setConfirmResetPassword('')
      setSelectedAnalystId(null)
    } catch (err) {
      const errorMsg = err.response?.data?.detail || 'Failed to reset password'
      toast.error(errorMsg)
    }
  }

  const PasswordRequirement = ({ met, text }) => (
    <div className="flex items-center gap-2 text-xs">
      {met ? (
        <CheckCircleIcon className="h-4 w-4 text-green-500" />
      ) : (
        <XCircleIcon className="h-4 w-4 text-gray-500" />
      )}
      <span className={met ? 'text-green-400' : 'text-gray-400'}>{text}</span>
    </div>
  )

  const subTabs = [
    { id: 'analysts', label: 'All Users', count: analysts.length },
    { id: 'approvals', label: 'Pending Approvals', count: pendingUsers.length }
  ]

  return (
    <div>
      {/* Sub-tab Navigation */}
      <div className={`flex gap-2 mb-6 p-1 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-100'}`}>
        {subTabs.map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveSubTab(tab.id)}
            className={`flex-1 px-4 py-2.5 rounded-md font-medium text-sm transition-all ${
              activeSubTab === tab.id
                ? 'bg-teal-500 text-white shadow-lg'
                : isDarkMode
                  ? 'text-gray-400 hover:text-white hover:bg-[#2a2a2a]'
                  : 'text-gray-600 hover:text-gray-900 hover:bg-white'
            }`}
          >
            {tab.label}
            {tab.count > 0 && (
              <span className={`ml-2 px-2 py-0.5 text-xs rounded-full ${
                activeSubTab === tab.id
                  ? 'bg-white/20 text-white'
                  : isDarkMode
                    ? 'bg-blue-500/20 text-blue-400'
                    : 'bg-blue-100 text-blue-700'
              }`}>
                {tab.count}
              </span>
            )}
          </button>
        ))}
      </div>

      {/* Analysts Tab Content */}
      {activeSubTab === 'analysts' && (
        <div>
          {/* Toolbar: Add Button + Search + Filter */}
          {!showForm && (
            <div className="mb-6 space-y-4">
              <div className="flex flex-wrap items-center gap-3">
                <button
                  onClick={() => setShowForm(true)}
                  className="px-6 py-3 bg-teal-500 text-white rounded-lg hover:bg-teal-600 transition-colors font-medium flex items-center gap-2"
                >
                  <FiPlus size={20} />
                  Add New User
                </button>
                <button
                  onClick={() => csvInputRef.current?.click()}
                  className={`px-4 py-3 rounded-lg font-medium flex items-center gap-2 transition-colors ${
                    isDarkMode ? 'bg-[#2a2a2a] text-gray-200 hover:bg-[#333]' : 'bg-gray-200 text-gray-800 hover:bg-gray-300'
                  }`}
                  title="Import users from CSV (columns: first_name, last_name, email, password, team_name, location, is_admin, can_manage_ipam_discovery)"
                >
                  <FiUpload size={18} />
                  Import CSV
                </button>
                <input
                  ref={csvInputRef}
                  type="file"
                  accept=".csv"
                  className="hidden"
                  onChange={handleCsvImport}
                />

                {/* Search */}
                <div className="flex-1 min-w-[240px] relative">
                  <FiSearch className={`absolute left-3 top-1/2 -translate-y-1/2 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`} size={18} />
                  <input
                    type="text"
                    placeholder="Search by name, email, team, location..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className={`w-full pl-10 pr-4 py-3 rounded-lg border ${
                      isDarkMode
                        ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white placeholder-gray-500'
                        : 'bg-white border-gray-200 text-gray-900 placeholder-gray-400'
                    } focus:outline-none focus:ring-2 focus:ring-teal-500`}
                  />
                  {searchQuery && (
                    <button onClick={() => setSearchQuery('')} className="absolute right-3 top-1/2 -translate-y-1/2">
                      <FiX size={16} className={isDarkMode ? 'text-gray-500' : 'text-gray-400'} />
                    </button>
                  )}
                </div>

                {/* Filter Dropdown */}
                <div className="flex items-center gap-2">
                  <FiFilter size={16} className={isDarkMode ? 'text-gray-400' : 'text-gray-500'} />
                  <select
                    value={filterStatus}
                    onChange={(e) => setFilterStatus(e.target.value)}
                    className={`px-3 py-3 rounded-lg border text-sm ${
                      isDarkMode
                        ? 'bg-[#1a1a1a] border-[#2a2a2a] text-white'
                        : 'bg-white border-gray-200 text-gray-900'
                    } focus:outline-none focus:ring-2 focus:ring-teal-500`}
                  >
                    <option value="all">All Users ({analysts.length})</option>
                    <option value="active">Active ({analysts.filter(a => a.is_active).length})</option>
                    <option value="inactive">Inactive ({analysts.filter(a => !a.is_active).length})</option>
                    <option value="admin">Admins ({analysts.filter(a => a.is_admin).length})</option>
                  </select>
                </div>
              </div>

              {/* Results count */}
              {(searchQuery || filterStatus !== 'all') && (
                <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                  Showing {filteredAnalysts.length} of {analysts.length} users
                  {searchQuery && <> matching "<strong>{searchQuery}</strong>"</>}
                </p>
              )}
            </div>
          )}

          {/* Analysts List */}
          {loading ? (
            <div className="text-center py-12">
              <div className="spinner mx-auto mb-4"></div>
              <p className={isDarkMode ? 'text-gray-300' : 'text-gray-600'}>Loading users...</p>
            </div>
          ) : filteredAnalysts.length === 0 ? (
            <div className={`text-center py-12 rounded-lg border-2 border-dashed ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
              <FiUsers className={`mx-auto h-12 w-12 mb-4 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`} />
              <p className={`text-lg font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
                {analysts.length === 0 ? 'No users yet' : 'No matching users'}
              </p>
              <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                {analysts.length === 0 ? 'Create your first user to get started' : 'Try adjusting your search or filter'}
              </p>
            </div>
          ) : (
            <div className="grid gap-4">
              {filteredAnalysts.map((analyst) => (
                <div
                  key={analyst.id}
                  className={`p-6 rounded-lg border-2 transition-all ${
                    analyst.is_active
                      ? isDarkMode
                        ? 'bg-[#1a1a1a] border-[#2a2a2a] hover:border-teal-500/30'
                        : 'bg-white border-gray-200 hover:border-teal-500/30'
                      : isDarkMode
                        ? 'bg-[#1a1a1a]/50 border-[#2a2a2a] opacity-60'
                        : 'bg-gray-50 border-gray-200 opacity-60'
                  }`}
                >
                  <div className="flex items-start justify-between">
                    <div className="flex-1">
                      <div className="flex items-center gap-3 mb-3">
                        <div className="relative flex-shrink-0">
                          <div className={`w-10 h-10 rounded-full flex items-center justify-center ${
                            analyst.is_admin
                              ? 'bg-teal-500/20 text-teal-500'
                              : isDarkMode ? 'bg-gray-700 text-gray-300' : 'bg-gray-200 text-gray-600'
                          }`}>
                            {analyst.is_admin ? <FiShield size={18} /> : <FiUser size={18} />}
                          </div>
                          {analyst.is_active && (
                            <span className={`absolute -bottom-0.5 -right-0.5 w-3.5 h-3.5 rounded-full border-2 ${
                              isDarkMode ? 'border-[#1a1a1a]' : 'border-white'
                            } ${getStatusInfo(analyst.id).bg} ${
                              getStatusInfo(analyst.id).label === 'Online' ? 'animate-pulse' : ''
                            }`} title={getStatusInfo(analyst.id).label} />
                          )}
                        </div>
                        <div>
                          <div className="flex items-center gap-2">
                            <h3 className={`text-lg font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                              {getAnalystName(analyst)}
                            </h3>
                            {!analyst.is_active && (
                              <span className="px-2 py-0.5 text-xs font-medium bg-gray-500/20 text-gray-500 rounded">
                                Inactive
                              </span>
                            )}
                            {analyst.is_admin && (
                              <span className="px-2 py-0.5 text-xs font-medium bg-teal-500/20 text-teal-500 rounded flex items-center gap-1">
                                <FiShield size={10} />
                                Admin
                              </span>
                            )}
                            {analyst.can_manage_ipam_discovery && !analyst.is_admin && (
                              <span className="px-2 py-0.5 text-xs font-medium bg-blue-500/20 text-blue-400 rounded flex items-center gap-1">
                                <FiKey size={10} />
                                Discovery
                              </span>
                            )}
                          </div>
                          {analyst.email && (
                            <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                              {analyst.email}
                            </p>  
                          )}
                        </div>
                      </div>
                      
                      <div className={`flex flex-wrap gap-x-5 gap-y-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
                        <div className="flex items-center gap-2">
                          <FiUsers size={14} className="opacity-60" />
                          <span className="text-sm">{analyst.team_name}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <FiMapPin size={14} className="opacity-60" />
                          <span className="text-sm">{analyst.location}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <FiClock size={14} className="opacity-60" />
                          <span className="text-sm">
                            Joined {analyst.created_at ? formatDistanceToNow(new Date(analyst.created_at), { addSuffix: true }) : 'N/A'}
                          </span>
                        </div>
                        <div className="flex items-center gap-2">
                          {(() => {
                            const status = getStatusInfo(analyst.id)
                            return (
                              <>
                                <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-xs font-medium ring-1 ${status.ring} ${
                                  status.label === 'Online' ? 'bg-green-500/10 text-green-500' :
                                  status.label === 'Active' ? 'bg-yellow-500/10 text-yellow-500' :
                                  isDarkMode ? 'bg-gray-500/10 text-gray-500' : 'bg-gray-100 text-gray-500'
                                }`}>
                                  <span className={`w-1.5 h-1.5 rounded-full ${status.bg} ${
                                    status.label === 'Online' ? 'animate-pulse' : ''
                                  }`} />
                                  {status.label}
                                </span>
                              </>
                            )
                          })()}
                        </div>
                        <div className="flex items-center gap-2">
                          <FiClock size={14} className="opacity-60" />
                          <span className="text-sm">
                            {analyst.last_login_at
                              ? `Last login ${formatDistanceToNow(new Date(analyst.last_login_at), { addSuffix: true })}`
                              : 'Never logged in'}
                          </span>
                        </div>
                        {analyst.registration_status && analyst.registration_status !== 'approved' && (
                          <div className="flex items-center gap-2">
                            <span className={`text-xs px-2 py-0.5 rounded ${
                              analyst.registration_status === 'pending'
                                ? 'bg-yellow-500/20 text-yellow-500'
                                : 'bg-red-500/20 text-red-500'
                            }`}>
                              {analyst.registration_status}
                            </span>
                          </div>
                        )}
                      </div>
                    </div>
                    
                    <div className="flex gap-1 ml-4">
                      <button
                        onClick={() => handleEdit(analyst)}
                        className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-gray-700 text-gray-300' : 'hover:bg-gray-100 text-gray-600'}`}
                        title="Edit"
                      >
                        <FiEdit2 size={18} />
                      </button>

                      {/* Toggle Admin - not for system admin */}
                      {analyst.email && analyst.id !== user?.analyst_id && analyst.email?.toLowerCase() !== 'admin@metis.local' && (
                        <button
                          onClick={() => handleToggleAdmin(analyst)}
                          className={`p-2 rounded-lg transition-colors ${
                            analyst.is_admin
                              ? isDarkMode ? 'hover:bg-teal-500/20 text-teal-400' : 'hover:bg-teal-50 text-teal-600'
                              : isDarkMode ? 'hover:bg-gray-700 text-gray-500' : 'hover:bg-gray-100 text-gray-400'
                          }`}
                          title={analyst.is_admin ? 'Revoke Admin' : 'Grant Admin'}
                        >
                          <FiShield size={18} />
                        </button>
                      )}

                      {analyst.email && (
                        <button
                          onClick={() => handleResetPassword(analyst.id)}
                          className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-blue-500/20 text-blue-400' : 'hover:bg-blue-50 text-blue-600'}`}
                          title="Reset Password"
                        >
                          <FiKey size={18} />
                        </button>
                      )}
                      
                      {/* Deactivate/Activate - not for system admin */}
                      {analyst.email?.toLowerCase() !== 'admin@metis.local' && (
                        analyst.is_active ? (
                          <button
                            onClick={() => handleDeactivate(analyst)}
                            className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-red-500/20 text-red-400' : 'hover:bg-red-50 text-red-600'}`}
                            title="Deactivate"
                          >
                            <FiUserX size={18} />
                          </button>
                        ) : (
                          <button
                            onClick={() => handleActivate(analyst.id)}
                            className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-green-500/20 text-green-400' : 'hover:bg-green-50 text-green-600'}`}
                            title="Activate"
                          >
                            <FiUserCheck size={18} />
                          </button>
                        )
                      )}
                      {/* Hard Delete - only for inactive or non-admin users */}
                      {analyst.id !== user?.analyst_id && analyst.email?.toLowerCase() !== 'admin@metis.local' && (
                        <button
                          onClick={() => handleHardDelete(analyst)}
                          className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-red-700/30 text-red-500' : 'hover:bg-red-100 text-red-700'}`}
                          title="Permanently Delete"
                        >
                          <FiTrash2 size={18} />
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Pending Approvals Tab Content */}
      {activeSubTab === 'approvals' && (
        <div>
          {pendingLoading ? (
            <div className="text-center py-12">
              <div className="spinner mx-auto mb-4"></div>
              <p className={isDarkMode ? 'text-gray-300' : 'text-gray-600'}>Loading pending approvals...</p>
            </div>
          ) : pendingUsers.length === 0 ? (
            <div className={`text-center py-12 rounded-lg border-2 border-dashed ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
              <FiUserCheck className={`mx-auto h-12 w-12 mb-4 ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`} />
              <p className={`text-lg font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
                No pending approvals
              </p>
              <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                All registration requests have been processed
              </p>
            </div>
          ) : (
            <div className="grid gap-4">
              <div className="flex items-center justify-between">
                <label className={`flex items-center gap-2 text-sm cursor-pointer ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                  <input
                    type="checkbox"
                    checked={selectedPendingIds.size === pendingUsers.length && pendingUsers.length > 0}
                    onChange={toggleSelectAllPending}
                    className="rounded"
                  />
                  {selectedPendingIds.size > 0 ? `${selectedPendingIds.size} selected` : 'Select all'}
                </label>
                {selectedPendingIds.size > 0 && (
                  <div className="flex gap-2">
                    <button
                      onClick={handleBulkApprove}
                      disabled={bulkApproveMutation.isPending || bulkRejectMutation.isPending}
                      className="flex items-center gap-2 px-3 py-1.5 bg-green-600 hover:bg-green-700 disabled:bg-gray-600 text-white rounded-lg text-sm font-medium transition-colors"
                    >
                      <FiCheckCircle size={16} />
                      Approve Selected ({selectedPendingIds.size})
                    </button>
                    <button
                      onClick={() => setShowRejectConfirm({ bulk: true, ids: Array.from(selectedPendingIds) })}
                      disabled={bulkApproveMutation.isPending || bulkRejectMutation.isPending}
                      className="flex items-center gap-2 px-3 py-1.5 bg-red-600 hover:bg-red-700 disabled:bg-gray-600 text-white rounded-lg text-sm font-medium transition-colors"
                    >
                      <FiXCircle size={16} />
                      Reject Selected ({selectedPendingIds.size})
                    </button>
                  </div>
                )}
              </div>
              {pendingUsers.map((registration) => (
                <div
                  key={registration.id}
                  className={`p-6 rounded-lg border-2 hover:shadow-lg transition-all ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}
                >
                  <div className="flex items-start justify-between">
                    <div className="flex-1">
                      <div className="flex items-center gap-4 mb-4">
                        <input
                          type="checkbox"
                          checked={selectedPendingIds.has(registration.id)}
                          onChange={() => toggleSelectPending(registration.id)}
                          className="rounded flex-shrink-0"
                        />
                        <div className="w-12 h-12 bg-blue-500 rounded-full flex items-center justify-center flex-shrink-0">
                          <FiUser className="text-white h-6 w-6" />
                        </div>
                        <div>
                          <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                            {getAnalystName(registration)}
                          </h3>
                          <div className={`flex items-center gap-2 text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>
                            <FiMail size={14} />
                            {registration.email}
                          </div>
                        </div>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                        {registration.team && (
                          <div className="flex items-center gap-2">
                            <FiUsers className={`h-4 w-4 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`} />
                            <div>
                              <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Team</p>
                              <p className={`text-sm font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                                {registration.team}
                              </p>
                            </div>
                          </div>
                        )}
                        {registration.location && (
                          <div className="flex items-center gap-2">
                            <FiMapPin className={`h-4 w-4 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`} />
                            <div>
                              <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Location</p>
                              <p className={`text-sm font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                                {registration.location}
                              </p>
                            </div>
                          </div>
                        )}
                        <div className="flex items-center gap-2">
                          <FiClock className={`h-4 w-4 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`} />
                          <div>
                            <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>Requested</p>
                            <p className={`text-sm font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                              {format(new Date(registration.requested_at), 'MMM d, yyyy')}
                            </p>
                          </div>
                        </div>
                      </div>
                    </div>

                    <div className="flex gap-2 ml-4">
                      <button
                        onClick={() => approveMutation.mutate(registration.id)}
                        disabled={approveMutation.isPending || rejectMutation.isPending}
                        className="flex items-center gap-2 px-4 py-2 bg-green-600 hover:bg-green-700 disabled:bg-gray-600 text-white rounded-lg font-medium transition-colors"
                      >
                        <FiCheckCircle size={18} />
                        Approve
                      </button>
                      <button
                        onClick={() => setShowRejectConfirm(registration)}
                        disabled={approveMutation.isPending || rejectMutation.isPending}
                        className="flex items-center gap-2 px-4 py-2 bg-red-600 hover:bg-red-700 disabled:bg-gray-600 text-white rounded-lg font-medium transition-colors"
                      >
                        <FiXCircle size={18} />
                        Reject
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Reset Password Modal */}
      {showPasswordModal && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className={`max-w-md w-full rounded-lg shadow-xl ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white'}`}>
            <div className={`p-6 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <h2 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Reset Password
              </h2>
              <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                User will be required to change password on next login
              </p>
            </div>

            <div className="p-6">
              <div className="mb-4">
                <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                  New Password <span className="text-red-500">*</span>
                </label>
                <div className="relative">
                  <input
                    type={showResetPassword ? 'text' : 'password'}
                    value={resetPassword}
                    onChange={(e) => setResetPassword(e.target.value)}
                    className="input-field w-full pr-10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowResetPassword(!showResetPassword)}
                    className="absolute right-2 top-1/2 -translate-y-1/2 p-1"
                  >
                    {showResetPassword ? <FiEyeOff size={18} /> : <FiEye size={18} />}
                  </button>
                </div>
              </div>

              {resetPassword && (
                <div className={`p-3 rounded-lg mb-4 ${isDarkMode ? 'bg-[#0a0a0a]' : 'bg-gray-50'}`}>
                  <p className={`text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
                    Password Requirements:
                  </p>
                  <div className="space-y-1">
                    <PasswordRequirement met={resetPassword.length >= 8} text="At least 8 characters" />
                    <PasswordRequirement met={/[A-Z]/.test(resetPassword)} text="Contains uppercase letter" />
                    <PasswordRequirement met={/[a-z]/.test(resetPassword)} text="Contains lowercase letter" />
                    <PasswordRequirement met={/\d/.test(resetPassword)} text="Contains number" />
                    <PasswordRequirement met={/[!@#$%^&*()_+\-=\[\]{}|;:'",.\//<>?]/.test(resetPassword)} text="Contains special character" />
                  </div>
                </div>
              )}

              <div className="mb-4">
                <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                  Confirm Password <span className="text-red-500">*</span>
                </label>
                <input
                  type={showResetPassword ? 'text' : 'password'}
                  value={confirmResetPassword}
                  onChange={(e) => setConfirmResetPassword(e.target.value)}
                  className="input-field w-full"
                  placeholder="Re-enter password"
                />
                {confirmResetPassword && resetPassword !== confirmResetPassword && (
                  <p className="mt-1 text-xs text-red-400">Passwords do not match</p>
                )}
              </div>

              <div className="flex gap-3">
                <button
                  onClick={submitPasswordReset}
                  disabled={!resetPassword || !confirmResetPassword || resetPassword !== confirmResetPassword}
                  className="flex-1 px-4 py-2 bg-teal-500 hover:bg-teal-600 disabled:bg-gray-400 text-white rounded-lg font-medium"
                >
                  Reset Password
                </button>
                <button
                  onClick={() => {
                    setShowPasswordModal(false)
                    setResetPassword('')
                    setConfirmResetPassword('')
                    setSelectedAnalystId(null)
                  }}
                  className={`px-4 py-2 rounded-lg font-medium ${isDarkMode ? 'bg-gray-700 hover:bg-gray-600 text-gray-200' : 'bg-gray-200 hover:bg-gray-300 text-gray-700'}`}
                >
                  Cancel
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Reject Confirmation Modal */}
      {showRejectConfirm && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className={`max-w-md w-full rounded-lg shadow-xl ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white'}`}>
            <div className={`p-6 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <div className="flex items-center gap-3">
                <div className="p-3 bg-red-500/10 rounded-lg">
                  <FiAlertTriangle className="text-red-500" size={24} />
                </div>
                <div>
                  <h2 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    {showRejectConfirm.bulk ? `Reject ${showRejectConfirm.ids.length} Registrations` : 'Reject Registration'}
                  </h2>
                  <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                    This action cannot be undone
                  </p>
                </div>
              </div>
            </div>
            <div className="p-6">
              <p className={`text-sm mb-4 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                {showRejectConfirm.bulk
                  ? <>Are you sure you want to reject <strong>{showRejectConfirm.ids.length}</strong> selected registration requests?</>
                  : <>Are you sure you want to reject the registration request from{' '}
                      <strong>{getAnalystName(showRejectConfirm)}</strong>{' '}
                      ({showRejectConfirm.email})?</>}
              </p>
              
              <div className="mb-4">
                <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                  Reason for rejection (shown to user)
                </label>
                <textarea
                  value={rejectReason}
                  onChange={(e) => setRejectReason(e.target.value)}
                  placeholder="e.g., Please contact your team lead for access..."
                  rows={3}
                  className={`w-full px-3 py-2 border rounded-lg resize-none ${
                    isDarkMode 
                      ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white placeholder-gray-500' 
                      : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                  }`}
                />
              </div>
              
              <div className="flex gap-3">
                <button
                  onClick={() => {
                    if (showRejectConfirm.bulk) {
                      bulkRejectMutation.mutate({ ids: showRejectConfirm.ids, reason: rejectReason || null })
                    } else {
                      rejectMutation.mutate({ id: showRejectConfirm.id, reason: rejectReason || null })
                    }
                    setShowRejectConfirm(null)
                  }}
                  className="flex-1 px-4 py-2 bg-red-500 hover:bg-red-600 text-white rounded-lg font-medium flex items-center justify-center gap-2"
                >
                  <FiXCircle size={16} />
                  Yes, Reject
                </button>
                <button
                  onClick={() => setShowRejectConfirm(null)}
                  className={`flex-1 px-4 py-2 rounded-lg font-medium ${isDarkMode ? 'bg-gray-700 hover:bg-gray-600 text-gray-200' : 'bg-gray-200 hover:bg-gray-300 text-gray-700'}`}
                >
                  Cancel
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
      {/* Deactivate Confirmation Modal */}
      {showDeactivateConfirm && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className={`max-w-md w-full rounded-lg shadow-xl ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white'}`}>
            <div className={`p-6 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <div className="flex items-center gap-3">
                <div className="p-3 bg-red-500/10 rounded-lg">
                  <FiUserX className="text-red-500" size={24} />
                </div>
                <div>
                  <h2 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    Deactivate User
                  </h2>
                  <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                    This user will no longer be able to access the system
                  </p>
                </div>
              </div>
            </div>
            <div className="p-6">
              <p className={`text-sm mb-4 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Are you sure you want to deactivate{' '}
                <strong>{getAnalystName(showDeactivateConfirm)}</strong>?
                They can be reactivated later.
              </p>
              
              <div className="mb-4">
                <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                  Reason (shown to user on login)
                </label>
                <textarea
                  value={deactivateReason}
                  onChange={(e) => setDeactivateReason(e.target.value)}
                  placeholder="e.g., Account suspended pending review..."
                  rows={3}
                  className={`w-full px-3 py-2 border rounded-lg resize-none ${
                    isDarkMode 
                      ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white placeholder-gray-500' 
                      : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                  }`}
                />
              </div>
              
              <div className="flex gap-3">
                <button
                  onClick={confirmDeactivate}
                  className="flex-1 px-4 py-2 bg-red-500 hover:bg-red-600 text-white rounded-lg font-medium flex items-center justify-center gap-2"
                >
                  <FiUserX size={16} />
                  Yes, Deactivate
                </button>
                <button
                  onClick={() => {
                    setShowDeactivateConfirm(null)
                    setDeactivateReason('')
                  }}
                  className={`flex-1 px-4 py-2 rounded-lg font-medium ${isDarkMode ? 'bg-gray-700 hover:bg-gray-600 text-gray-200' : 'bg-gray-200 hover:bg-gray-300 text-gray-700'}`}
                >
                  Cancel
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Hard Delete Confirmation Modal */}
      {showHardDeleteConfirm && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className={`max-w-lg w-full rounded-lg shadow-xl ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white'}`}>
            <div className={`p-6 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <div className="flex items-center gap-3">
                <div className="p-3 bg-red-600/20 rounded-lg">
                  <FiTrash2 className="text-red-600" size={24} />
                </div>
                <div>
                  <h2 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    Permanently Delete User
                  </h2>
                  <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                    This action cannot be undone
                  </p>
                </div>
              </div>
            </div>
            <div className="p-6">
              <div className={`p-4 rounded-lg mb-4 ${isDarkMode ? 'bg-red-500/10 border border-red-500/30' : 'bg-red-50 border border-red-200'}`}>
                <p className={`text-sm font-medium ${isDarkMode ? 'text-red-400' : 'text-red-700'}`}>
                  You are about to permanently delete{' '}
                  <strong>{getAnalystName(showHardDeleteConfirm)}</strong>{' '}
                  ({showHardDeleteConfirm.email}).
                </p>
                {investigationCount > 0 && (
                  <p className={`text-sm mt-2 ${isDarkMode ? 'text-red-400' : 'text-red-700'}`}>
                    This user has <strong>{investigationCount}</strong> investigation{investigationCount > 1 ? 's' : ''} assigned.
                  </p>
                )}
              </div>
              
              {investigationCount > 0 && (
                <div className="mb-4">
                  <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                    Transfer investigations to:
                  </label>
                  <select
                    value={transferToAnalystId}
                    onChange={(e) => setTransferToAnalystId(e.target.value)}
                    className={`w-full px-3 py-2 border rounded-lg ${
                      isDarkMode 
                        ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white' 
                        : 'bg-white border-gray-300 text-gray-900'
                    }`}
                  >
                    <option value="">-- Don't transfer (remove assignments) --</option>
                    {analysts
                      .filter(a => a.id !== showHardDeleteConfirm.id && a.is_active)
                      .map(a => (
                        <option key={a.id} value={a.id}>
                          {getAnalystName(a)} ({a.email})
                        </option>
                      ))
                    }
                  </select>
                </div>
              )}
              
              <div className="mb-4">
                <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                  Reason for deletion (for audit log)
                </label>
                <textarea
                  value={deleteReason}
                  onChange={(e) => setDeleteReason(e.target.value)}
                  placeholder="e.g., Employee resignation, duplicate account..."
                  rows={2}
                  className={`w-full px-3 py-2 border rounded-lg resize-none ${
                    isDarkMode 
                      ? 'bg-[#0a0a0a] border-[#2a2a2a] text-white placeholder-gray-500' 
                      : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400'
                  }`}
                />
              </div>
              
              <div className="flex gap-3">
                <button
                  onClick={confirmHardDelete}
                  className="flex-1 px-4 py-2 bg-red-600 hover:bg-red-700 text-white rounded-lg font-medium flex items-center justify-center gap-2"
                >
                  <FiTrash2 size={16} />
                  Permanently Delete
                </button>
                <button
                  onClick={() => {
                    setShowHardDeleteConfirm(null)
                    setDeleteReason('')
                    setTransferToAnalystId('')
                    setInvestigationCount(0)
                  }}
                  className={`flex-1 px-4 py-2 rounded-lg font-medium ${isDarkMode ? 'bg-gray-700 hover:bg-gray-600 text-gray-200' : 'bg-gray-200 hover:bg-gray-300 text-gray-700'}`}
                >
                  Cancel
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Toggle Admin Confirmation Modal */}
      {showToggleAdminConfirm && (
        <div className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div className={`max-w-md w-full rounded-lg shadow-xl ${isDarkMode ? 'bg-[#1a1a1a] border border-[#2a2a2a]' : 'bg-white'}`}>
            <div className={`p-6 border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
              <div className="flex items-center gap-3">
                <div className={`p-3 rounded-lg ${showToggleAdminConfirm.is_admin ? 'bg-teal-500/10' : 'bg-green-500/10'}`}>
                  <FiShield className={showToggleAdminConfirm.is_admin ? 'text-teal-500' : 'text-green-500'} size={24} />
                </div>
                <div>
                  <h2 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    {showToggleAdminConfirm.is_admin ? 'Revoke Admin' : 'Grant Admin'}
                  </h2>
                  <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                    {showToggleAdminConfirm.is_admin
                      ? 'This user will lose administrator privileges'
                      : 'This user will gain full administrator access'}
                  </p>
                </div>
              </div>
            </div>
            <div className="p-6">
              <p className={`text-sm mb-4 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                Are you sure you want to {showToggleAdminConfirm.is_admin ? 'revoke admin privileges from' : 'grant admin privileges to'}{' '}
                <strong>{getAnalystName(showToggleAdminConfirm)}</strong>?
              </p>
              <div className="flex gap-3">
                <button
                  onClick={confirmToggleAdmin}
                  className={`flex-1 px-4 py-2 text-white rounded-lg font-medium flex items-center justify-center gap-2 ${
                    showToggleAdminConfirm.is_admin
                      ? 'bg-teal-500 hover:bg-teal-600'
                      : 'bg-green-600 hover:bg-green-700'
                  }`}
                >
                  <FiShield size={16} />
                  {showToggleAdminConfirm.is_admin ? 'Yes, Revoke' : 'Yes, Grant'}
                </button>
                <button
                  onClick={() => setShowToggleAdminConfirm(null)}
                  className={`flex-1 px-4 py-2 rounded-lg font-medium ${isDarkMode ? 'bg-gray-700 hover:bg-gray-600 text-gray-200' : 'bg-gray-200 hover:bg-gray-300 text-gray-700'}`}
                >
                  Cancel
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Create/Edit User Modal */}
      {showForm && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm flex items-center justify-center z-50 p-4">
          <div 
            className={`max-w-2xl w-full rounded-xl overflow-hidden animate-scaleIn ${
              isDarkMode 
                ? 'bg-[#1a1a1a] border border-teal-500/30' 
                : 'bg-white border border-teal-400/40'
            }`}
            style={{
              boxShadow: isDarkMode 
                ? '0 0 40px rgba(20, 184, 166, 0.25), 0 0 80px rgba(20, 184, 166, 0.15), 0 0 120px rgba(20, 184, 166, 0.1)' 
                : '0 0 40px rgba(20, 184, 166, 0.2), 0 0 80px rgba(20, 184, 166, 0.1), 0 25px 50px rgba(0, 0, 0, 0.15)'
            }}
          >
            {/* Modal Header */}
            <div className={`px-6 py-4 border-b flex items-center justify-between ${isDarkMode ? 'border-[#2a2a2a] bg-[#0f0f0f]' : 'border-gray-200 bg-gray-50'}`}>
              <div className="flex items-center gap-3">
                <div className={`p-2 rounded-lg ${isDarkMode ? 'bg-teal-500/20' : 'bg-teal-100'}`}>
                  {editingId ? <FiEdit2 className="text-teal-500" size={20} /> : <FiPlus className="text-teal-500" size={20} />}
                </div>
                <div>
                  <h2 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    {editingId ? 'Edit User' : 'Add New User'}
                  </h2>
                  <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                    {editingId ? 'Update user information' : 'Create a new analyst profile'}
                  </p>
                </div>
              </div>
              <button
                onClick={resetForm}
                className={`p-2 rounded-lg transition-colors ${isDarkMode ? 'hover:bg-gray-700 text-gray-400' : 'hover:bg-gray-200 text-gray-500'}`}
              >
                <FiX size={20} />
              </button>
            </div>
            
            {/* Modal Body */}
            <div className="p-6 max-h-[calc(100vh-200px)] overflow-y-auto">
              <form onSubmit={handleSubmit} className="space-y-5">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                      First Name <span className="text-red-500">*</span>
                    </label>
                    <input
                      type="text"
                      name="first_name"
                      value={formData.first_name}
                      onChange={handleInputChange}
                      className="input-field w-full"
                      placeholder="Enter first name"
                      required
                    />
                  </div>
                  
                  <div>
                    <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                      Last Name <span className="text-red-500">*</span>
                    </label>
                    <input
                      type="text"
                      name="last_name"
                      value={formData.last_name}
                      onChange={handleInputChange}
                      className="input-field w-full"
                      placeholder="Enter last name"
                      required
                    />
                  </div>
                  
                  <div>
                    <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                      Team Name <span className="text-red-500">*</span>
                    </label>
                    <input
                      type="text"
                      name="team_name"
                      value={formData.team_name}
                      onChange={handleInputChange}
                      className="input-field w-full"
                      placeholder="e.g., Threat Intel, SOC"
                      required
                    />
                  </div>
                  
                  <div>
                    <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                      Location <span className="text-red-500">*</span>
                    </label>
                    <input
                      type="text"
                      name="location"
                      value={formData.location}
                      onChange={handleInputChange}
                      className="input-field w-full"
                      placeholder="e.g., Remote, HQ"
                      required
                    />
                  </div>
                  
                  <div className="md:col-span-2">
                    <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                      Email {formData.create_with_password && <span className="text-red-500">*</span>}
                    </label>
                    <input
                      type="email"
                      name="email"
                      value={formData.email}
                      onChange={handleInputChange}
                      className="input-field w-full"
                      placeholder="analyst@example.com"
                      required={formData.create_with_password}
                    />
                  </div>
                </div>

                {/* Create with credentials option */}
                {!editingId && (
                  <div className={`border-t pt-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                    <label className="flex items-center gap-3 cursor-pointer">
                      <input
                        type="checkbox"
                        name="create_with_password"
                        checked={formData.create_with_password}
                        onChange={handleInputChange}
                        className="w-4 h-4 rounded accent-teal-500"
                      />
                      <span className={`text-sm font-medium ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                        Create account with login credentials
                      </span>
                    </label>

                    {formData.create_with_password && (
                      <div className="mt-4 pl-7 space-y-4">
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                          <div>
                            <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                              Password <span className="text-red-500">*</span>
                            </label>
                            <div className="relative">
                              <input
                                type={showPassword ? 'text' : 'password'}
                                name="password"
                                value={formData.password}
                                onChange={handleInputChange}
                                className="input-field w-full pr-10"
                                placeholder="••••••••"
                                required
                              />
                              <button
                                type="button"
                                onClick={() => setShowPassword(!showPassword)}
                                className={`absolute right-2 top-1/2 -translate-y-1/2 p-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}
                              >
                                {showPassword ? <FiEyeOff size={18} /> : <FiEye size={18} />}
                              </button>
                            </div>
                          </div>

                          <div>
                            <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                              Confirm Password <span className="text-red-500">*</span>
                            </label>
                            <div className="relative">
                              <input
                                type={showConfirmPassword ? 'text' : 'password'}
                                name="confirm_password"
                                value={formData.confirm_password}
                                onChange={handleInputChange}
                                className="input-field w-full pr-10"
                                placeholder="••••••••"
                                required
                              />
                              <button
                                type="button"
                                onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                                className={`absolute right-2 top-1/2 -translate-y-1/2 p-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}
                              >
                                {showConfirmPassword ? <FiEyeOff size={18} /> : <FiEye size={18} />}
                              </button>
                            </div>
                          </div>
                        </div>

                        {formData.password && (
                          <div className={`p-3 rounded-lg ${isDarkMode ? 'bg-[#0a0a0a] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'}`}>
                            <p className={`text-xs font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
                              Password Requirements:
                            </p>
                            <div className="grid grid-cols-2 gap-1">
                              <PasswordRequirement met={passwordStrength.hasMinLength} text="At least 8 characters" />
                              <PasswordRequirement met={passwordStrength.hasUpperCase} text="Uppercase letter" />
                              <PasswordRequirement met={passwordStrength.hasLowerCase} text="Lowercase letter" />
                              <PasswordRequirement met={passwordStrength.hasDigit} text="Contains number" />
                              <PasswordRequirement met={passwordStrength.hasSpecialChar} text="Special character" />
                            </div>
                          </div>
                        )}

                        <label className="flex items-center gap-3 cursor-pointer">
                          <input
                            type="checkbox"
                            name="is_admin"
                            checked={formData.is_admin}
                            onChange={handleInputChange}
                            className="w-4 h-4 rounded accent-teal-500"
                          />
                          <span className={`text-sm font-medium ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                            Grant administrator privileges
                          </span>
                        </label>

                        <label className="flex items-center gap-3 cursor-pointer">
                          <input
                            type="checkbox"
                            name="can_manage_ipam_discovery"
                            checked={formData.can_manage_ipam_discovery}
                            onChange={handleInputChange}
                            className="w-4 h-4 rounded accent-teal-500"
                          />
                          <span className={`text-sm font-medium ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                            Allow IPAM discovery management
                          </span>
                        </label>
                      </div>
                    )}
                  </div>
                )}

                {/* Admin privilege toggle - shown during edit */}
                {editingId && (
                  <div className={`border-t pt-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                    <div className="space-y-3">
                      <label className="flex items-center gap-3 cursor-pointer">
                        <input
                          type="checkbox"
                          name="is_admin"
                          checked={formData.is_admin}
                          onChange={handleInputChange}
                          className="w-4 h-4 rounded accent-teal-500"
                        />
                        <span className={`text-sm font-medium ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                          Grant administrator privileges
                        </span>
                      </label>

                      <label className="flex items-center gap-3 cursor-pointer">
                        <input
                          type="checkbox"
                          name="can_manage_ipam_discovery"
                          checked={formData.can_manage_ipam_discovery}
                          onChange={handleInputChange}
                          className="w-4 h-4 rounded accent-teal-500"
                        />
                        <span className={`text-sm font-medium ${isDarkMode ? 'text-gray-200' : 'text-gray-700'}`}>
                          Allow IPAM discovery management
                        </span>
                      </label>
                    </div>
                  </div>
                )}
                
                {/* Modal Footer */}
                <div className={`flex gap-3 pt-4 border-t ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                  <button
                    type="submit"
                    className="flex-1 px-6 py-3 bg-teal-500 text-white rounded-lg hover:bg-teal-600 transition-colors font-medium flex items-center justify-center gap-2"
                  >
                    {editingId ? <FiCheckCircle size={18} /> : <FiPlus size={18} />}
                    {editingId ? 'Update User' : (formData.create_with_password ? 'Create Account' : 'Create Profile')}
                  </button>
                  <button
                    type="button"
                    onClick={resetForm}
                    className={`px-6 py-3 rounded-lg font-medium ${isDarkMode ? 'bg-gray-700 hover:bg-gray-600 text-gray-200' : 'bg-gray-200 hover:bg-gray-300 text-gray-700'}`}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
