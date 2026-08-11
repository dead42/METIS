import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FiSave, FiRefreshCw, FiAlertTriangle } from 'react-icons/fi'
import toast from 'react-hot-toast'
import { useTheme } from '../../contexts/ThemeContext'
import {
  getIPAMDiscoveryPermissionConfig,
  setIPAMDiscoveryPermissionConfig,
} from '../../api/client'

function prettyJson(value) {
  return JSON.stringify(value || {}, null, 2)
}

function parseJsonObject(raw, label) {
  let parsed
  try {
    parsed = JSON.parse(raw || '{}')
  } catch {
    throw new Error(label + ' must be valid JSON')
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(label + ' must be a JSON object')
  }
  return parsed
}

export default function IPAMDiscoveryPermissions() {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()

  const [roleJson, setRoleJson] = useState('{}')
  const [teamJson, setTeamJson] = useState('{}')
  const [userJson, setUserJson] = useState('{}')

  const { data, isLoading } = useQuery({
    queryKey: ['admin-ipam-discovery-permissions'],
    queryFn: getIPAMDiscoveryPermissionConfig,
  })

  useEffect(() => {
    if (!data) return
    setRoleJson(prettyJson(data.role_permissions))
    setTeamJson(prettyJson(data.team_permissions))
    setUserJson(prettyJson(data.user_permissions))
  }, [data])

  const saveMutation = useMutation({
    mutationFn: setIPAMDiscoveryPermissionConfig,
    onSuccess: () => {
      toast.success('Discovery permissions updated')
      queryClient.invalidateQueries({ queryKey: ['admin-ipam-discovery-permissions'] })
      queryClient.invalidateQueries({ queryKey: ['current-user'] })
    },
    onError: (error) => {
      toast.error(error?.response?.data?.detail || 'Failed to save permission configuration')
    },
  })

  const examples = useMemo(() => ({
    role: {
      analyst: ['ipam_discovery_accept', 'ipam_discovery_dismiss'],
      contractor: ['ipam_discovery_dismiss'],
    },
    team: {
      'soc-tier2': ['ipam_discovery_scan', 'ipam_discovery_accept', 'ipam_discovery_dismiss'],
    },
    user: {
      '12': ['*'],
      'analyst@example.com': ['ipam_discovery_accept', 'ipam_discovery_dismiss', 'ipam_discovery_reenrich'],
    },
  }), [])

  const handleSave = () => {
    let rolePermissions
    let teamPermissions
    let userPermissions

    try {
      rolePermissions = parseJsonObject(roleJson, 'Role permissions')
      teamPermissions = parseJsonObject(teamJson, 'Team permissions')
      userPermissions = parseJsonObject(userJson, 'User permissions')
    } catch (err) {
      toast.error(err.message)
      return
    }

    saveMutation.mutate({
      role_permissions: rolePermissions,
      team_permissions: teamPermissions,
      user_permissions: userPermissions,
    })
  }

  if (isLoading) {
    return <div className={isDarkMode ? 'text-gray-300' : 'text-gray-700'}>Loading discovery permission settings...</div>
  }

  return (
    <div className={`rounded-xl border p-5 ${isDarkMode ? 'bg-[#111111] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
      <div className="flex items-start justify-between gap-4 mb-4">
        <div>
          <h3 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
            IPAM Discovery Permissions
          </h3>
          <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
            Configure operation permissions by role, team, and user. Precedence is user then team then role.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => {
              if (!data) return
              setRoleJson(prettyJson(data.role_permissions))
              setTeamJson(prettyJson(data.team_permissions))
              setUserJson(prettyJson(data.user_permissions))
            }}
            className={`px-3 py-2 rounded-lg text-sm flex items-center gap-2 ${
              isDarkMode ? 'bg-[#1f1f1f] hover:bg-[#2a2a2a] text-gray-300 border border-[#2a2a2a]' : 'bg-gray-100 hover:bg-gray-200 text-gray-700 border border-gray-200'
            }`}
          >
            <FiRefreshCw size={14} /> Reset
          </button>
          <button
            type="button"
            onClick={handleSave}
            disabled={saveMutation.isPending}
            className={`px-3 py-2 rounded-lg text-sm flex items-center gap-2 ${
              saveMutation.isPending
                ? 'opacity-60 cursor-not-allowed bg-teal-500 text-white'
                : 'bg-teal-500 hover:bg-teal-600 text-white'
            }`}
          >
            <FiSave size={14} /> {saveMutation.isPending ? 'Saving...' : 'Save'}
          </button>
        </div>
      </div>

      {data?.warnings?.length > 0 && (
        <div className={`mb-4 p-3 rounded-lg border ${isDarkMode ? 'bg-amber-900/20 border-amber-800/40 text-amber-300' : 'bg-amber-50 border-amber-200 text-amber-800'}`}>
          <div className="flex items-center gap-2 font-medium mb-1">
            <FiAlertTriangle size={15} /> Configuration warnings
          </div>
          <ul className="text-sm list-disc list-inside">
            {data.warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div>
          <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Role permissions JSON</label>
          <textarea
            value={roleJson}
            onChange={(e) => setRoleJson(e.target.value)}
            rows={14}
            className={`w-full rounded-lg border p-3 font-mono text-xs ${
              isDarkMode ? 'bg-[#0b0b0b] border-[#2a2a2a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'
            }`}
          />
        </div>
        <div>
          <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>Team permissions JSON</label>
          <textarea
            value={teamJson}
            onChange={(e) => setTeamJson(e.target.value)}
            rows={14}
            className={`w-full rounded-lg border p-3 font-mono text-xs ${
              isDarkMode ? 'bg-[#0b0b0b] border-[#2a2a2a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'
            }`}
          />
        </div>
        <div>
          <label className={`block text-sm font-medium mb-2 ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>User permissions JSON</label>
          <textarea
            value={userJson}
            onChange={(e) => setUserJson(e.target.value)}
            rows={14}
            className={`w-full rounded-lg border p-3 font-mono text-xs ${
              isDarkMode ? 'bg-[#0b0b0b] border-[#2a2a2a] text-gray-200' : 'bg-white border-gray-300 text-gray-900'
            }`}
          />
        </div>
      </div>

      <div className={`mt-4 p-3 rounded-lg border text-sm ${isDarkMode ? 'bg-[#0b1220] border-[#1d2d44] text-blue-300' : 'bg-blue-50 border-blue-200 text-blue-900'}`}>
        <div className="font-semibold mb-1">Notes</div>
        <div>Allowed operations: {data?.operations?.join(', ') || ''}, or * for all operations.</div>
        <div>Default role policy: admin receives all operations, analyst receives accept, dismiss, and re-enrich.</div>
        <div className="mt-2">Example role mapping:</div>
        <pre className="mt-1 overflow-x-auto text-xs">{JSON.stringify(examples.role, null, 2)}</pre>
      </div>
    </div>
  )
}
