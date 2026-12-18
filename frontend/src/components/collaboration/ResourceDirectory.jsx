import { useState, useMemo } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { 
  FiPlus, FiEdit2, FiTrash2, FiExternalLink, FiSearch, FiFilter, FiCopy, 
  FiEye, FiEyeOff, FiServer, FiShield, FiActivity, FiDatabase, FiGlobe,
  FiMonitor, FiAlertTriangle, FiBook, FiTool, FiGrid, FiList, FiX,
  FiCheck, FiLock, FiUser, FiPhone, FiMail, FiBriefcase
} from 'react-icons/fi'
import api from '../../api/client'
import toast from 'react-hot-toast'
import { useAuth } from '../../contexts/AuthContext'
import { useConfirm } from '../../hooks/useConfirm'
import { useMissionId, useMissions } from '../missions/missionScope'
import { resourceCreatePayload, resourceScopeParams } from './resourceScope'

// Category icons mapping
const CATEGORY_ICONS = {
  'SIEM': FiActivity,
  'EDR/XDR': FiShield,
  'Network Security': FiGlobe,
  'Threat Intelligence': FiAlertTriangle,
  'Vulnerability Management': FiSearch,
  'Log Management': FiDatabase,
  'Forensics': FiMonitor,
  'Ticketing': FiBook,
  'Documentation': FiBook,
  'Other': FiTool
}

// Protocol display info
const PROTOCOLS = [
  { value: 'https', label: 'HTTPS', port: 443 },
  { value: 'http', label: 'HTTP', port: 80 },
  { value: 'ssh', label: 'SSH', port: 22 },
  { value: 'rdp', label: 'RDP', port: 3389 },
  { value: 'telnet', label: 'Telnet', port: 23 },
  { value: 'vnc', label: 'VNC', port: 5900 },
  { value: 'custom', label: 'Custom', port: null }
]

// Environment badges
const ENVIRONMENTS = {
  production: { label: 'Production', color: 'bg-green-500/20 text-green-300' },
  development: { label: 'Development', color: 'bg-blue-500/20 text-blue-300' },
  lab: { label: 'Lab', color: 'bg-purple-500/20 text-purple-300' },
  staging: { label: 'Staging', color: 'bg-yellow-500/20 text-yellow-300' }
}

const DEFAULT_CATEGORIES = [
  'SIEM', 'EDR/XDR', 'Network Security', 'Threat Intelligence', 
  'Vulnerability Management', 'Log Management', 'Forensics',
  'Ticketing', 'Documentation', 'Other'
]

function ResourceDirectory() {
  const missionId = useMissionId()
  return <ScopedResourceDirectory key={missionId || 'global'} missionId={missionId} />
}

function ScopedResourceDirectory({ missionId }) {
  const queryClient = useQueryClient()
  const { user } = useAuth()
  const { data: missions = [] } = useMissions()
  const confirm = useConfirm()
  const isAdmin = user?.is_admin || user?.role === 'admin'
  const currentMission = missions.find((mission) => String(mission.id) === missionId)
  const originLabel = (resource) => {
    if (!resource.origin_mission_id) return 'Global Operations'
    return missions.find((mission) => mission.id === resource.origin_mission_id)?.name || `Mission #${resource.origin_mission_id}`
  }
  
  // State
  const [searchTerm, setSearchTerm] = useState('')
  const [filterCategory, setFilterCategory] = useState('all')
  const [filterEnvironment, setFilterEnvironment] = useState('all')
  const [viewMode, setViewMode] = useState('grid') // 'grid' or 'list'
  const [showInactive, setShowInactive] = useState(false)
  const [showModal, setShowModal] = useState(false)
  const [editingResource, setEditingResource] = useState(null)
  const [showPassword, setShowPassword] = useState({})
  const [decryptedPasswords, setDecryptedPasswords] = useState({})
  const [copiedId, setCopiedId] = useState(null)
  
  // Form state
  const [formData, setFormData] = useState({
    name: '',
    category: 'Other',
    description: '',
    ip_address: '',
    port: '',
    protocol: 'https',
    username: '',
    password: '',
    notes: '',
    url: '',
    tags: [],
    environment: 'production',
    is_active: true,
    // Contact information
    contact_name: '',
    contact_role: '',
    contact_title: '',
    contact_email: '',
    contact_phone: '',
    contact_responsibility: ''
  })
  const [tagInput, setTagInput] = useState('')
  
  // Fetch resources
  const { data: resourcesData, isLoading, isError } = useQuery({
    queryKey: ['securityResources', missionId, showInactive],
    queryFn: async () => {
      const response = await api.get('/resources', {
        params: { active_only: !showInactive, ...resourceScopeParams(missionId) }
      })
      return response.data
    }
  })
  
  // Fetch categories
  const { data: categoriesData } = useQuery({
    queryKey: ['resourceCategories', missionId],
    queryFn: async () => {
      const response = await api.get('/resources/categories', {
        params: resourceScopeParams(missionId)
      })
      return response.data
    }
  })
  
  const resources = resourcesData?.resources || []
  const categories = categoriesData?.categories || DEFAULT_CATEGORIES
  
  // Filter resources
  const filteredResources = useMemo(() => {
    return resources.filter(r => {
      const matchesSearch = searchTerm === '' || 
        r.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
        (r.description || '').toLowerCase().includes(searchTerm.toLowerCase()) ||
        (r.ip_address || '').toLowerCase().includes(searchTerm.toLowerCase())
      
      const matchesCategory = filterCategory === 'all' || r.category === filterCategory
      const matchesEnv = filterEnvironment === 'all' || r.environment === filterEnvironment
      
      return matchesSearch && matchesCategory && matchesEnv
    })
  }, [resources, searchTerm, filterCategory, filterEnvironment])
  
  // Group resources by category
  const groupedResources = useMemo(() => {
    const groups = {}
    filteredResources.forEach(r => {
      if (!groups[r.category]) {
        groups[r.category] = []
      }
      groups[r.category].push(r)
    })
    return groups
  }, [filteredResources])
  
  // Mutations
  const createMutation = useMutation({
    mutationFn: (data) => api.post('/resources', resourceCreatePayload(data, missionId)),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['securityResources'] })
      queryClient.invalidateQueries({ queryKey: ['resourceCategories'] })
      toast.success('Resource created successfully')
      closeModal()
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to create resource')
    }
  })
  
  const updateMutation = useMutation({
    mutationFn: ({ id, data }) => api.put(`/resources/${id}`, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['securityResources'] })
      toast.success('Resource updated successfully')
      closeModal()
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to update resource')
    }
  })
  
  const deleteMutation = useMutation({
    mutationFn: (id) => api.delete(`/resources/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['securityResources'] })
      toast.success('Resource deleted successfully')
    },
    onError: (error) => {
      toast.error(error.response?.data?.detail || 'Failed to delete resource')
    }
  })
  
  // Handlers
  const openAddModal = () => {
    setEditingResource(null)
    setFormData({
      name: '',
      category: 'Other',
      description: '',
      ip_address: '',
      port: '',
      protocol: 'https',
      username: '',
      password: '',
      notes: '',
      url: '',
      tags: [],
      environment: 'production',
      is_active: true,
      contact_name: '',
      contact_role: '',
      contact_title: '',
      contact_email: '',
      contact_phone: '',
      contact_responsibility: ''
    })
    setShowModal(true)
  }
  
  const openEditModal = (resource) => {
    setEditingResource(resource)
    setFormData({
      name: resource.name || '',
      category: resource.category || 'Other',
      description: resource.description || '',
      ip_address: resource.ip_address || '',
      port: resource.port || '',
      protocol: resource.protocol || 'https',
      username: resource.username || '',
      password: '',
      notes: resource.notes || '',
      url: resource.url || '',
      tags: resource.tags || [],
      environment: resource.environment || 'production',
      is_active: resource.is_active !== false,
      contact_name: resource.contact_name || '',
      contact_role: resource.contact_role || '',
      contact_title: resource.contact_title || '',
      contact_email: resource.contact_email || '',
      contact_phone: resource.contact_phone || '',
      contact_responsibility: resource.contact_responsibility || ''
    })
    setShowModal(true)
  }
  
  const closeModal = () => {
    setShowModal(false)
    setEditingResource(null)
    setFormData({
      name: '',
      category: 'Other',
      description: '',
      ip_address: '',
      port: '',
      protocol: 'https',
      username: '',
      password: '',
      notes: '',
      url: '',
      tags: [],
      environment: 'production',
      is_active: true,
      contact_name: '',
      contact_role: '',
      contact_title: '',
      contact_email: '',
      contact_phone: '',
      contact_responsibility: ''
    })
  }
  
  const handleSubmit = (e) => {
    e.preventDefault()
    
    const data = {
      ...formData,
      port: formData.port ? parseInt(formData.port) : null
    }
    
    // Don't send password if blank during edit (keeps existing password)
    if (editingResource && !data.password) {
      delete data.password
    }
    
    if (editingResource) {
      updateMutation.mutate({ id: editingResource.id, data })
    } else {
      createMutation.mutate(data)
    }
  }
  
  const handleDelete = async (resource) => {
    if (await confirm({ title: 'Delete Resource', message: `Are you sure you want to delete "${resource.name}"?`, severity: 'danger', confirmLabel: 'Delete' })) {
      deleteMutation.mutate(resource.id)
    }
  }
  
  const copyToClipboard = (text, id, label) => {
    navigator.clipboard.writeText(text)
    setCopiedId(id)
    toast.success(`${label} copied to clipboard`)
    setTimeout(() => setCopiedId(null), 2000)
  }
  
  const togglePasswordVisibility = async (id) => {
    if (!showPassword[id] && !decryptedPasswords[id]) {
      try {
        const response = await api.get(`/resources/${id}/password`)
        setDecryptedPasswords(prev => ({ ...prev, [id]: response.data.password }))
      } catch {
        toast.error('Failed to decrypt password')
        return
      }
    }
    setShowPassword(prev => ({ ...prev, [id]: !prev[id] }))
  }

  const copyResourcePassword = async (id) => {
    let pw = decryptedPasswords[id]
    if (!pw) {
      try {
        const response = await api.get(`/resources/${id}/password`)
        pw = response.data.password
        setDecryptedPasswords(prev => ({ ...prev, [id]: pw }))
      } catch {
        toast.error('Failed to decrypt password')
        return
      }
    }
    copyToClipboard(pw, `pass-${id}`, 'Password')
  }
  
  const addTag = (tag) => {
    if (tag && !formData.tags.includes(tag.toLowerCase())) {
      setFormData(prev => ({
        ...prev,
        tags: [...prev.tags, tag.toLowerCase()]
      }))
    }
    setTagInput('')
  }
  
  const removeTag = (tag) => {
    setFormData(prev => ({
      ...prev,
      tags: prev.tags.filter(t => t !== tag)
    }))
  }
  
  const openResource = (resource) => {
    const protocol = (resource.protocol || 'https').toLowerCase()

    // RDP: generate and download a .rdp file to launch mstsc.exe
    if (protocol === 'rdp' && resource.ip_address) {
      const address = resource.port && resource.port !== 3389
        ? `${resource.ip_address}:${resource.port}`
        : resource.ip_address
      const rdpContent = [
        'full address:s:' + address,
        'prompt for credentials:i:1',
        'administrative session:i:0',
        'screen mode id:i:2',
        'desktopwidth:i:1920',
        'desktopheight:i:1080',
        'smart sizing:i:1',
        resource.username ? 'username:s:' + resource.username : null,
      ].filter(Boolean).join('\r\n')

      const blob = new Blob([rdpContent], { type: 'application/x-rdp' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `${(resource.name || resource.ip_address).replace(/[^a-zA-Z0-9._-]/g, '_')}.rdp`
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      URL.revokeObjectURL(url)
      return
    }

    if (resource.url) {
      window.open(resource.url, '_blank', 'noopener,noreferrer')
    } else if (resource.ip_address) {
      const port = resource.port
      let url = `${protocol}://${resource.ip_address}`
      if (port) url += `:${port}`
      window.open(url, '_blank', 'noopener,noreferrer')
    }
  }
  
  const getCategoryIcon = (category) => {
    const Icon = CATEGORY_ICONS[category] || FiTool
    return <Icon className="w-5 h-5" />
  }
  
  // Resource Card Component
  const ResourceCard = ({ resource }) => {
    const envStyle = ENVIRONMENTS[resource.environment] || ENVIRONMENTS.production
    
    return (
      <div className={`bg-slate-800 rounded-lg border border-slate-700 hover:border-blue-500/50 transition-all ${!resource.is_active ? 'opacity-60' : ''}`}>
        <div className="p-4">
          {/* Header */}
          <div className="flex items-start justify-between mb-3">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-blue-500/20 rounded-lg text-blue-400">
                {getCategoryIcon(resource.category)}
              </div>
              <div>
                <h3 className="font-semibold text-white">{resource.name}</h3>
                {!missionId && <p className="text-xs text-slate-400">Origin: {originLabel(resource)}</p>}
                <p className="text-sm text-slate-400">{resource.category}</p>
              </div>
            </div>
            <span className={`px-2 py-0.5 text-xs rounded-full ${envStyle.color}`}>
              {envStyle.label}
            </span>
          </div>
          
          {/* Description */}
          {resource.description && (
            <p className="text-sm text-slate-300 mb-3 line-clamp-2">{resource.description}</p>
          )}
          
          {/* Connection Info */}
          <div className="space-y-2 mb-3">
            {resource.ip_address && (
              <div className="flex items-center justify-between text-sm">
                <span className="text-slate-400">Address:</span>
                <div className="flex items-center gap-2">
                  <code className="text-slate-200 font-mono">
                    {resource.ip_address}{resource.port ? `:${resource.port}` : ''}
                  </code>
                  <button
                    onClick={() => copyToClipboard(resource.ip_address, `ip-${resource.id}`, 'IP address')}
                    className="p-1 text-slate-400 hover:text-white"
                    title="Copy IP"
                  >
                    {copiedId === `ip-${resource.id}` ? <FiCheck className="w-3 h-3 text-green-400" /> : <FiCopy className="w-3 h-3" />}
                  </button>
                </div>
              </div>
            )}
            
            {resource.protocol && (
              <div className="flex items-center justify-between text-sm">
                <span className="text-slate-400">Protocol:</span>
                <span className="text-slate-200 uppercase">{resource.protocol}</span>
              </div>
            )}
            
            {resource.username && (
              <div className="flex items-center justify-between text-sm">
                <span className="text-slate-400">Username:</span>
                <div className="flex items-center gap-2">
                  <span className="text-slate-200">{resource.username}</span>
                  <button
                    onClick={() => copyToClipboard(resource.username, `user-${resource.id}`, 'Username')}
                    className="p-1 text-slate-400 hover:text-white"
                    title="Copy username"
                  >
                    {copiedId === `user-${resource.id}` ? <FiCheck className="w-3 h-3 text-green-400" /> : <FiCopy className="w-3 h-3" />}
                  </button>
                </div>
              </div>
            )}
            
            {resource.password && (
              <div className="flex items-center justify-between text-sm">
                <span className="text-slate-400">Password:</span>
                <div className="flex items-center gap-2">
                  <span className="text-slate-200 font-mono">
                    {showPassword[resource.id] ? (decryptedPasswords[resource.id] || '••••••••') : '••••••••'}
                  </span>
                  <button
                    onClick={() => togglePasswordVisibility(resource.id)}
                    className="p-1 text-slate-400 hover:text-white"
                    title={showPassword[resource.id] ? 'Hide' : 'Show'}
                  >
                    {showPassword[resource.id] ? <FiEyeOff className="w-3 h-3" /> : <FiEye className="w-3 h-3" />}
                  </button>
                  <button
                    onClick={() => copyResourcePassword(resource.id)}
                    className="p-1 text-slate-400 hover:text-white"
                    title="Copy password"
                  >
                    {copiedId === `pass-${resource.id}` ? <FiCheck className="w-3 h-3 text-green-400" /> : <FiCopy className="w-3 h-3" />}
                  </button>
                </div>
              </div>
            )}
          </div>
          
          {/* Tags */}
          {resource.tags?.length > 0 && (
            <div className="flex flex-wrap gap-1 mb-3">
              {resource.tags.map((tag, idx) => (
                <span key={idx} className="px-2 py-0.5 text-xs bg-slate-700 text-slate-300 rounded-full">
                  {tag}
                </span>
              ))}
            </div>
          )}
          
          {/* Notes preview */}
          {resource.notes && (
            <p className="text-xs text-slate-500 italic mb-3 line-clamp-2">{resource.notes}</p>
          )}
          
          {/* Contact Info */}
          {(resource.contact_name || resource.contact_email || resource.contact_phone) && (
            <div className="mb-3 p-2 bg-slate-800/50 rounded-lg border border-slate-700">
              <div className="flex items-center gap-1 text-xs text-slate-400 mb-1">
                <FiUser className="w-3 h-3" />
                <span className="font-medium">Contact</span>
              </div>
              <div className="space-y-0.5">
                {resource.contact_name && (
                  <p className="text-xs text-slate-300">
                    {resource.contact_name}
                    {resource.contact_title && <span className="text-slate-500"> - {resource.contact_title}</span>}
                  </p>
                )}
                {resource.contact_email && (
                  <a href={`mailto:${resource.contact_email}`} className="text-xs text-blue-400 hover:text-blue-300 flex items-center gap-1">
                    <FiMail className="w-3 h-3" />
                    {resource.contact_email}
                  </a>
                )}
                {resource.contact_phone && (
                  <a href={`tel:${resource.contact_phone}`} className="text-xs text-blue-400 hover:text-blue-300 flex items-center gap-1">
                    <FiPhone className="w-3 h-3" />
                    {resource.contact_phone}
                  </a>
                )}
              </div>
            </div>
          )}
          
          {/* Actions */}
          <div className="flex items-center gap-2 pt-3 border-t border-slate-700">
            <button
              onClick={() => openResource(resource)}
              disabled={!resource.url && !resource.ip_address}
              className="flex-1 flex items-center justify-center gap-2 px-3 py-2 bg-blue-600 hover:bg-blue-500 disabled:bg-slate-700 disabled:text-slate-500 text-white rounded-lg transition-colors text-sm"
            >
              {(resource.protocol || '').toLowerCase() === 'rdp' ? (
                <><FiMonitor className="w-4 h-4" /> Connect RDP</>
              ) : (
                <><FiExternalLink className="w-4 h-4" /> Open</>
              )}
            </button>
            
            {isAdmin && (
              <>
                <button
                  onClick={() => openEditModal(resource)}
                  className="p-2 text-slate-400 hover:text-white hover:bg-slate-700 rounded-lg transition-colors"
                  title="Edit"
                >
                  <FiEdit2 className="w-4 h-4" />
                </button>
                <button
                  onClick={() => handleDelete(resource)}
                  className="p-2 text-slate-400 hover:text-red-400 hover:bg-slate-700 rounded-lg transition-colors"
                  title="Delete"
                >
                  <FiTrash2 className="w-4 h-4" />
                </button>
              </>
            )}
          </div>
        </div>
      </div>
    )
  }
  
  // Resource Row Component for list view
  const ResourceRow = ({ resource }) => {
    const envStyle = ENVIRONMENTS[resource.environment] || ENVIRONMENTS.production
    
    return (
      <tr className={`border-b border-slate-700 hover:bg-slate-800/50 ${!resource.is_active ? 'opacity-60' : ''}`}>
        <td className="px-4 py-3">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-blue-500/20 rounded-lg text-blue-400">
              {getCategoryIcon(resource.category)}
            </div>
            <div>
              <div className="font-medium text-white">{resource.name}</div>
              {!missionId && <div className="text-xs text-slate-400">Origin: {originLabel(resource)}</div>}
              <div className="text-sm text-slate-400">{resource.description || resource.category}</div>
            </div>
          </div>
        </td>
        <td className="px-4 py-3">
          {resource.ip_address && (
            <code className="text-sm text-slate-300 font-mono">
              {resource.ip_address}{resource.port ? `:${resource.port}` : ''}
            </code>
          )}
        </td>
        <td className="px-4 py-3">
          <span className="text-sm text-slate-300 uppercase">{resource.protocol}</span>
        </td>
        <td className="px-4 py-3">
          {resource.contact_name ? (
            <div className="text-sm">
              <div className="text-slate-300">{resource.contact_name}</div>
              {resource.contact_email && (
                <a href={`mailto:${resource.contact_email}`} className="text-xs text-blue-400 hover:text-blue-300">
                  {resource.contact_email}
                </a>
              )}
            </div>
          ) : (
            <span className="text-slate-500 text-sm">-</span>
          )}
        </td>
        <td className="px-4 py-3">
          <span className={`px-2 py-0.5 text-xs rounded-full ${envStyle.color}`}>
            {envStyle.label}
          </span>
        </td>
        <td className="px-4 py-3">
          <div className="flex items-center gap-2">
            <button
              onClick={() => openResource(resource)}
              disabled={!resource.url && !resource.ip_address}
              className="p-2 text-blue-400 hover:text-blue-300 hover:bg-blue-500/20 disabled:text-slate-600 rounded-lg transition-colors"
              title={(resource.protocol || '').toLowerCase() === 'rdp' ? 'Connect RDP' : 'Open'}
            >
              {(resource.protocol || '').toLowerCase() === 'rdp' ? (
                <FiMonitor className="w-4 h-4" />
              ) : (
                <FiExternalLink className="w-4 h-4" />
              )}
            </button>
            {resource.username && (
              <button
                onClick={() => copyToClipboard(resource.username, `user-${resource.id}`, 'Username')}
                className="p-2 text-slate-400 hover:text-white hover:bg-slate-700 rounded-lg transition-colors"
                title="Copy username"
              >
                <FiCopy className="w-4 h-4" />
              </button>
            )}
            {resource.password && (
              <button
                onClick={() => copyResourcePassword(resource.id)}
                className="p-2 text-slate-400 hover:text-white hover:bg-slate-700 rounded-lg transition-colors"
                title="Copy password"
              >
                <FiLock className="w-4 h-4" />
              </button>
            )}
            {isAdmin && (
              <>
                <button
                  onClick={() => openEditModal(resource)}
                  className="p-2 text-slate-400 hover:text-white hover:bg-slate-700 rounded-lg transition-colors"
                  title="Edit"
                >
                  <FiEdit2 className="w-4 h-4" />
                </button>
                <button
                  onClick={() => handleDelete(resource)}
                  className="p-2 text-slate-400 hover:text-red-400 hover:bg-slate-700 rounded-lg transition-colors"
                  title="Delete"
                >
                  <FiTrash2 className="w-4 h-4" />
                </button>
              </>
            )}
          </div>
        </td>
      </tr>
    )
  }
  
  return (
    <div className="p-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 mb-6">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Resources · {currentMission?.name || (missionId ? `Workspace #${missionId}` : 'Global view')}</h1>
          <p className="text-slate-400">Quick access to security tools and platforms</p>
        </div>
        
        <div className="flex items-center gap-3">
          {/* View toggle */}
          <div className="flex items-center bg-slate-800 rounded-lg p-1">
            <button
              onClick={() => setViewMode('grid')}
              className={`p-2 rounded ${viewMode === 'grid' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'}`}
              title="Grid view"
            >
              <FiGrid className="w-4 h-4" />
            </button>
            <button
              onClick={() => setViewMode('list')}
              className={`p-2 rounded ${viewMode === 'list' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'}`}
              title="List view"
            >
              <FiList className="w-4 h-4" />
            </button>
          </div>
          
          {isAdmin && (
            <button
              onClick={openAddModal}
              className="flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors"
            >
              <FiPlus className="w-4 h-4" />
              Add Resource
            </button>
          )}
        </div>
      </div>
      
      {/* Filters */}
      <div className="flex flex-wrap gap-4 mb-6">
        {/* Search */}
        <div className="relative flex-1 min-w-[200px]">
          <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Search resources..."
            className="w-full pl-10 pr-4 py-2 bg-slate-800 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
          />
        </div>
        
        {/* Category filter */}
        <select
          value={filterCategory}
          onChange={(e) => setFilterCategory(e.target.value)}
          className="px-4 py-2 bg-slate-800 border border-slate-700 rounded-lg text-white focus:outline-none focus:border-blue-500"
        >
          <option value="all">All Categories</option>
          {categories.map(cat => (
            <option key={cat} value={cat}>{cat}</option>
          ))}
        </select>
        
        {/* Environment filter */}
        <select
          value={filterEnvironment}
          onChange={(e) => setFilterEnvironment(e.target.value)}
          className="px-4 py-2 bg-slate-800 border border-slate-700 rounded-lg text-white focus:outline-none focus:border-blue-500"
        >
          <option value="all">All Environments</option>
          {Object.entries(ENVIRONMENTS).map(([key, env]) => (
            <option key={key} value={key}>{env.label}</option>
          ))}
        </select>
        
        {/* Show inactive toggle */}
        <label className="flex items-center gap-2 text-slate-400 cursor-pointer">
          <input
            type="checkbox"
            checked={showInactive}
            onChange={(e) => setShowInactive(e.target.checked)}
            className="w-4 h-4 rounded border-slate-600 bg-slate-800 text-blue-500 focus:ring-blue-500"
          />
          Show inactive
        </label>
      </div>
      
      {/* Loading */}
      {isLoading && (
        <div className="text-center py-12">
          <div className="animate-spin w-8 h-8 border-4 border-blue-500 border-t-transparent rounded-full mx-auto"></div>
          <p className="mt-4 text-slate-400">Loading resources...</p>
        </div>
      )}
      
      {/* Empty state */}
      {isError && <p role="alert" className="text-red-400 text-center py-8">Failed to load resources.</p>}
      {!isLoading && !isError && filteredResources.length === 0 && (
        <div className="text-center py-12">
          <FiServer className="w-16 h-16 text-slate-600 mx-auto mb-4" />
          <h3 className="text-xl font-medium text-white mb-2">No resources found</h3>
          <p className="text-slate-400 mb-4">
            {resources.length === 0 
              ? 'Get started by adding your first security resource'
              : 'Try adjusting your filters or search term'}
          </p>
          {isAdmin && resources.length === 0 && (
            <button
              onClick={openAddModal}
              className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors"
            >
              Add First Resource
            </button>
          )}
        </div>
      )}
      
      {/* Grid View */}
      {!isLoading && viewMode === 'grid' && filteredResources.length > 0 && (
        <div className="space-y-8">
          {Object.entries(groupedResources).sort(([a], [b]) => a.localeCompare(b)).map(([category, items]) => (
            <div key={category}>
              <div className="flex items-center gap-2 mb-4">
                <div className="p-2 bg-slate-800 rounded-lg text-slate-400">
                  {getCategoryIcon(category)}
                </div>
                <h2 className="text-lg font-semibold text-white">{category}</h2>
                <span className="text-sm text-slate-500">({items.length})</span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
                {items.map(resource => (
                  <ResourceCard key={resource.id} resource={resource} />
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
      
      {/* List View */}
      {!isLoading && viewMode === 'list' && filteredResources.length > 0 && (
        <div className="bg-slate-800 rounded-lg border border-slate-700 overflow-hidden">
          <table className="w-full">
            <thead className="bg-slate-900">
              <tr className="text-left text-sm text-slate-400">
                <th className="px-4 py-3 font-medium">Resource</th>
                <th className="px-4 py-3 font-medium">Address</th>
                <th className="px-4 py-3 font-medium">Protocol</th>
                <th className="px-4 py-3 font-medium">Contact</th>
                <th className="px-4 py-3 font-medium">Environment</th>
                <th className="px-4 py-3 font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredResources.map(resource => (
                <ResourceRow key={resource.id} resource={resource} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      
      {/* Add/Edit Modal */}
      {showModal && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4">
          <div className="bg-slate-800 rounded-lg border border-slate-700 w-full max-w-2xl max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between p-4 border-b border-slate-700">
              <h2 className="text-xl font-semibold text-white">
                {editingResource ? 'Edit Resource' : 'Add New Resource'}
              </h2>
              <button
                onClick={closeModal}
                className="p-2 text-slate-400 hover:text-white hover:bg-slate-700 rounded-lg transition-colors"
              >
                <FiX className="w-5 h-5" />
              </button>
            </div>
            
            <form onSubmit={handleSubmit} className="p-4 space-y-4">
              {/* Name & Category */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium text-slate-300 mb-1">
                    Name <span className="text-red-400">*</span>
                  </label>
                  <input
                    type="text"
                    value={formData.name}
                    onChange={(e) => setFormData(p => ({ ...p, name: e.target.value }))}
                    placeholder="e.g., Kibana, Security Onion"
                    className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                    required
                  />
                </div>
                
                <div>
                  <label className="block text-sm font-medium text-slate-300 mb-1">Category</label>
                  <select
                    value={formData.category}
                    onChange={(e) => setFormData(p => ({ ...p, category: e.target.value }))}
                    className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white focus:outline-none focus:border-blue-500"
                  >
                    {DEFAULT_CATEGORIES.map(cat => (
                      <option key={cat} value={cat}>{cat}</option>
                    ))}
                  </select>
                </div>
              </div>
              
              {/* Description */}
              <div>
                <label className="block text-sm font-medium text-slate-300 mb-1">Description</label>
                <input
                  type="text"
                  value={formData.description}
                  onChange={(e) => setFormData(p => ({ ...p, description: e.target.value }))}
                  placeholder="Brief description of the resource"
                  className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                />
              </div>
              
              {/* Connection Details */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <label className="block text-sm font-medium text-slate-300 mb-1">IP Address / Hostname</label>
                  <input
                    type="text"
                    value={formData.ip_address}
                    onChange={(e) => setFormData(p => ({ ...p, ip_address: e.target.value }))}
                    placeholder="e.g., 192.168.1.100"
                    className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                  />
                </div>
                
                <div>
                  <label className="block text-sm font-medium text-slate-300 mb-1">Port</label>
                  <input
                    type="number"
                    value={formData.port}
                    onChange={(e) => setFormData(p => ({ ...p, port: e.target.value }))}
                    placeholder="e.g., 5601"
                    className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                  />
                </div>
                
                <div>
                  <label className="block text-sm font-medium text-slate-300 mb-1">Protocol</label>
                  <select
                    value={formData.protocol}
                    onChange={(e) => setFormData(p => ({ ...p, protocol: e.target.value }))}
                    className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white focus:outline-none focus:border-blue-500"
                  >
                    {PROTOCOLS.map(p => (
                      <option key={p.value} value={p.value}>{p.label}</option>
                    ))}
                  </select>
                </div>
              </div>
              
              {/* Custom URL */}
              <div>
                <label className="block text-sm font-medium text-slate-300 mb-1">
                  Custom URL <span className="text-slate-500">(Optional - auto-generated from IP/port if blank)</span>
                </label>
                <input
                  type="text"
                  value={formData.url}
                  onChange={(e) => setFormData(p => ({ ...p, url: e.target.value }))}
                  placeholder="e.g., https://kibana.example.com"
                  className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                />
              </div>
              
              {/* Credentials */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium text-slate-300 mb-1">Username</label>
                  <input
                    type="text"
                    value={formData.username}
                    onChange={(e) => setFormData(p => ({ ...p, username: e.target.value }))}
                    placeholder="Login username"
                    className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                  />
                </div>
                
                <div>
                  <label className="block text-sm font-medium text-slate-300 mb-1">Password</label>
                  <input
                    type="password"
                    value={formData.password}
                    onChange={(e) => setFormData(p => ({ ...p, password: e.target.value }))}
                    placeholder="Login password"
                    className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                  />
                </div>
              </div>
              
              {/* Environment & Status */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium text-slate-300 mb-1">Environment</label>
                  <select
                    value={formData.environment}
                    onChange={(e) => setFormData(p => ({ ...p, environment: e.target.value }))}
                    className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white focus:outline-none focus:border-blue-500"
                  >
                    {Object.entries(ENVIRONMENTS).map(([key, env]) => (
                      <option key={key} value={key}>{env.label}</option>
                    ))}
                  </select>
                </div>
                
                <div className="flex items-center gap-3 pt-6">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={formData.is_active}
                      onChange={(e) => setFormData(p => ({ ...p, is_active: e.target.checked }))}
                      className="w-4 h-4 rounded border-slate-600 bg-slate-900 text-blue-500 focus:ring-blue-500"
                    />
                    <span className="text-slate-300">Active</span>
                  </label>
                </div>
              </div>
              
              {/* Tags */}
              <div>
                <label className="block text-sm font-medium text-slate-300 mb-1">Tags</label>
                <div className="flex flex-wrap gap-2 mb-2">
                  {formData.tags.map((tag, idx) => (
                    <span key={idx} className="flex items-center gap-1 px-2 py-1 bg-slate-700 text-slate-300 rounded-full text-sm">
                      {tag}
                      <button
                        type="button"
                        onClick={() => removeTag(tag)}
                        className="text-slate-400 hover:text-white"
                      >
                        <FiX className="w-3 h-3" />
                      </button>
                    </span>
                  ))}
                </div>
                <input
                  type="text"
                  value={tagInput}
                  onChange={(e) => setTagInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ',') {
                      e.preventDefault()
                      addTag(tagInput.trim())
                    }
                  }}
                  placeholder="Add tags (press Enter)"
                  className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                />
              </div>
              
              {/* Contact Information Section */}
              <div className="border-t border-slate-700 pt-4 mt-2">
                <h4 className="text-sm font-semibold text-slate-200 mb-3 flex items-center gap-2">
                  <FiUser className="w-4 h-4 text-blue-400" />
                  Contact Information
                </h4>
                
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label className="block text-sm font-medium text-slate-300 mb-1">Contact Name</label>
                    <input
                      type="text"
                      value={formData.contact_name}
                      onChange={(e) => setFormData(p => ({ ...p, contact_name: e.target.value }))}
                      placeholder="e.g., John Doe"
                      className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                  
                  <div>
                    <label className="block text-sm font-medium text-slate-300 mb-1">Title</label>
                    <input
                      type="text"
                      value={formData.contact_title}
                      onChange={(e) => setFormData(p => ({ ...p, contact_title: e.target.value }))}
                      placeholder="e.g., Security Engineer"
                      className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                  
                  <div>
                    <label className="block text-sm font-medium text-slate-300 mb-1">Role</label>
                    <input
                      type="text"
                      value={formData.contact_role}
                      onChange={(e) => setFormData(p => ({ ...p, contact_role: e.target.value }))}
                      placeholder="e.g., Administrator, Analyst"
                      className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                  
                  <div>
                    <label className="block text-sm font-medium text-slate-300 mb-1">Responsibility</label>
                    <input
                      type="text"
                      value={formData.contact_responsibility}
                      onChange={(e) => setFormData(p => ({ ...p, contact_responsibility: e.target.value }))}
                      placeholder="e.g., Incident Response, Monitoring"
                      className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                  
                  <div>
                    <label className="block text-sm font-medium text-slate-300 mb-1">Email</label>
                    <input
                      type="email"
                      value={formData.contact_email}
                      onChange={(e) => setFormData(p => ({ ...p, contact_email: e.target.value }))}
                      placeholder="e.g., john.doe@example.com"
                      className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                  
                  <div>
                    <label className="block text-sm font-medium text-slate-300 mb-1">Phone</label>
                    <input
                      type="tel"
                      value={formData.contact_phone}
                      onChange={(e) => setFormData(p => ({ ...p, contact_phone: e.target.value }))}
                      placeholder="e.g., +1 555-123-4567"
                      className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
                    />
                  </div>
                </div>
              </div>
              
              {/* Notes */}
              <div>
                <label className="block text-sm font-medium text-slate-300 mb-1">Notes</label>
                <textarea
                  value={formData.notes}
                  onChange={(e) => setFormData(p => ({ ...p, notes: e.target.value }))}
                  placeholder="Additional notes about this resource..."
                  rows={3}
                  className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500 resize-none"
                />
              </div>
              
              {/* Actions */}
              <div className="flex items-center justify-end gap-3 pt-4 border-t border-slate-700">
                <button
                  type="button"
                  onClick={closeModal}
                  className="px-4 py-2 text-slate-300 hover:text-white hover:bg-slate-700 rounded-lg transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={createMutation.isPending || updateMutation.isPending}
                  className="flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:bg-slate-600 text-white rounded-lg transition-colors"
                >
                  {(createMutation.isPending || updateMutation.isPending) && (
                    <div className="animate-spin w-4 h-4 border-2 border-white border-t-transparent rounded-full" />
                  )}
                  {editingResource ? 'Update Resource' : 'Add Resource'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}

export default ResourceDirectory
