import React, { useState, useMemo, useRef, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  FiServer, FiPlus, FiTrash2, FiEdit2, FiRefreshCw, FiKey, FiDownload,
  FiCheckCircle, FiXCircle, FiAlertTriangle, FiX, FiWifi, FiClock, FiLink,
  FiMoreVertical
} from 'react-icons/fi'
import toast from 'react-hot-toast'
import { useTheme } from '../../contexts/ThemeContext'
import { useAuth } from '../../contexts/AuthContext'
import { useConfirm } from '../../hooks/useConfirm'
import EmptyState from '../common/EmptyState'
import {
  listIPAMManagedDevices, listIPAMDevicePlatforms, createIPAMManagedDevice,
  updateIPAMManagedDevice, deleteIPAMManagedDevice, testIPAMManagedDevice,
  pullIPAMManagedDevice, listIPAMCredentials, createIPAMCredential,
  deleteIPAMCredential, getIPAMEntries, getIPAMManagedDeviceSnapshots,
  diffIPAMManagedDeviceSnapshots, listIPAMDeviceCandidates, dismissIPAMDeviceCandidate,
  listIPAMDeviceSubnetSuggestions, reviewIPAMDeviceSubnetSuggestion,
  createIPAMEntry, getNetworkLocations,
} from '../../api/client'

const CRED_TYPES = [
  { value: 'ssh_password', label: 'SSH password' },
  { value: 'ssh_key', label: 'SSH private key' },
  { value: 'api_token', label: 'API key / token' },
  { value: 'snmpv3', label: 'SNMPv3' },
  { value: 'winrm', label: 'WinRM' },
]

// Backend VALID_DEVICE_TYPES mapping for managed-device platforms
const PLATFORM_DEVICE_TYPES = {
  cisco_ios: 'Switch',
  cisco_nxos: 'Switch',
  glinet: 'Router',
  pfsense: 'Firewall',
  panos: 'Firewall',
  esxi: 'Server',
}

// FastAPI 422 errors put an array of objects in detail; rendering those in a toast crashes React
function apiErrorMessage(err, fallback) {
  const detail = err?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    const msgs = detail.map(d => d?.msg).filter(m => typeof m === 'string')
    if (msgs.length) return msgs.join('; ')
  }
  return fallback
}

function timeAgo(value) {
  if (!value) return 'Never'
  const secs = Math.floor((Date.now() - new Date(value).getTime()) / 1000)
  if (secs < 60) return 'Just now'
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`
  return `${Math.floor(secs / 86400)}d ago`
}

function StatusPill({ status }) {
  if (status === 'success') {
    return <span className="inline-flex items-center gap-1 rounded-full bg-green-500/10 px-2 py-0.5 text-xs text-green-400"><FiCheckCircle size={10} /> Success</span>
  }
  if (status === 'failed') {
    return <span className="inline-flex items-center gap-1 rounded-full bg-red-500/10 px-2 py-0.5 text-xs text-red-400"><FiXCircle size={10} /> Failed</span>
  }
  return <span className="rounded-full bg-gray-500/10 px-2 py-0.5 text-xs text-gray-400">Never pulled</span>
}

function ConnectionPill({ status }) {
  const labels = {
    healthy: ['Healthy', 'text-green-400'],
    unreachable: ['Unreachable', 'text-red-400'],
    authentication_failed: ['Auth failed', 'text-amber-400'],
    monitor_error: ['Check error', 'text-red-400'],
  }
  const [label, color] = labels[status] || ['Not checked', 'text-gray-500']
  return <span className={`text-xs ${color}`}>{label}</span>
}

function DeviceFormModal({ device, platforms, credentials, ipamEntries, isDarkMode, onClose, onSave, saving }) {
  const queryClient = useQueryClient()
  const [ipamSearch, setIPAMSearch] = useState('')
  const [newEntryLocation, setNewEntryLocation] = useState('')
  const [form, setForm] = useState(() => ({
    name: device?.name || '',
    host: device?.host || '',
    platform: device?.platform || 'cisco_ios',
    port: device?.port || '',
    pull_interval_minutes: device?.pull_interval_minutes || 60,
    credential_id: device?.credential_id || '',
    ipam_entry_id: device?.ipam_entry_id || '',
    verify_tls: device?.verify_tls ?? false,
    notes: device?.notes || '',
  }))
  const panel = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const input = `w-full rounded-lg border px-3 py-2 text-sm outline-none ${isDarkMode ? 'bg-[#0d0d0d] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`
  const label = `mb-1 block text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`
  const selectedPlatform = platforms.find(p => p.platform === form.platform)

  const { data: locations = [] } = useQuery({
    queryKey: ['ipam-network-locations'],
    queryFn: getNetworkLocations,
    staleTime: 300000,
  })

  const createEntryMutation = useMutation({
    mutationFn: (payload) => createIPAMEntry(payload),
    onSuccess: (created) => {
      toast.success(created.already_existed
        ? `Linked existing IPAM entry for ${created.network}`
        : `IPAM entry created for ${created.network}`)
      queryClient.invalidateQueries({ queryKey: ['ipam-entries-for-devices'] })
      setForm(f => ({ ...f, ipam_entry_id: created.id }))
    },
    onError: (err) => {
      // A 409 means an entry already exists (possibly at this location but not
      // yet in the loaded list). Refetch so the user can select and link it.
      if (err?.response?.status === 409) {
        queryClient.invalidateQueries({ queryKey: ['ipam-entries-for-devices'] })
      }
      toast.error(apiErrorMessage(err, 'Failed to create IPAM entry'))
    },
  })

  const filteredIPAMEntries = useMemo(() => {
    if (!ipamSearch.trim()) return ipamEntries
    const term = ipamSearch.toLowerCase()
    return ipamEntries.filter(e =>
      (e.network || '').toLowerCase().includes(term) ||
      (e.system_name || '').toLowerCase().includes(term) ||
      (e.device_type || '').toLowerCase().includes(term) ||
      (e.vlan || '').toString().includes(term)
    )
  }, [ipamEntries, ipamSearch])
  const hostHasEntry = ipamEntries.some(e => e.network === form.host.trim())
  const submit = () => {
    if (!form.name.trim() || !form.host.trim()) {
      toast.error('Name and host are required')
      return
    }
    onSave({
      ...form,
      port: form.port ? parseInt(form.port, 10) : null,
      credential_id: form.credential_id ? parseInt(form.credential_id, 10) : null,
      ipam_entry_id: form.ipam_entry_id ? parseInt(form.ipam_entry_id, 10) : null,
      transport: selectedPlatform?.transport || 'ssh',
    })
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true">
      <div className={`w-full max-w-2xl overflow-hidden rounded-xl border shadow-2xl ${panel}`}>
        <div className={`flex items-center justify-between border-b px-5 py-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div>
            <h3 className="font-semibold">{device ? 'Edit Device' : 'Add Managed Device'}</h3>
            <p className="mt-0.5 text-xs text-gray-500">The system connects to this device to pull and parse its configuration.</p>
          </div>
          <button onClick={onClose} className="rounded p-1 text-gray-400 hover:text-white"><FiX /></button>
        </div>
        <div className="max-h-[65vh] space-y-4 overflow-y-auto p-5">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className={label}>Display name *</label>
              <input className={input} value={form.name} placeholder="core-sw-01"
                onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            </div>
            <div>
              <label className={label}>Host / IP *</label>
              <input className={input} value={form.host} placeholder="10.30.100.2"
                onChange={e => setForm(f => ({ ...f, host: e.target.value }))} />
            </div>
            <div>
              <label className={label}>Platform</label>
              <select className={input} value={form.platform}
                onChange={e => setForm(f => ({ ...f, platform: e.target.value }))}>
                {platforms.map(p => <option key={p.platform} value={p.platform}>{p.label}</option>)}
              </select>
              {selectedPlatform && (
                <p className="mt-1 text-[11px] text-gray-500">
                  {selectedPlatform.transport === 'https_api' ? 'HTTPS API' : 'SSH'} · default port {selectedPlatform.default_port}
                </p>
              )}
            </div>
            <div>
              <label className={label}>Port <span className="text-gray-500">(blank = default)</span></label>
              <input type="number" className={input} value={form.port}
                onChange={e => setForm(f => ({ ...f, port: e.target.value }))} />
            </div>
            <div>
              <label className={label}>Automatic pull interval</label>
              <select className={input} value={form.pull_interval_minutes}
                onChange={e => setForm(f => ({ ...f, pull_interval_minutes: Number(e.target.value) }))}>
                <option value={5}>Every 5 minutes</option>
                <option value={15}>Every 15 minutes</option>
                <option value={30}>Every 30 minutes</option>
                <option value={60}>Every hour</option>
                <option value={360}>Every 6 hours</option>
                <option value={1440}>Daily</option>
              </select>
            </div>
            <div>
              <label className={label}>Credential</label>
              <select className={input} value={form.credential_id}
                onChange={e => setForm(f => ({ ...f, credential_id: e.target.value }))}>
                <option value="">— none —</option>
                {(() => {
                  const allowed = new Set(selectedPlatform?.allowed_cred_types || [])
                  const compatible = allowed.size ? credentials.filter(c => allowed.has(c.cred_type)) : credentials
                  const other = allowed.size ? credentials.filter(c => !allowed.has(c.cred_type)) : []
                  return (
                    <>
                      <optgroup label={allowed.size ? 'Compatible' : 'Credentials'}>
                        {compatible.map(c => <option key={c.id} value={c.id}>{c.name} ({c.cred_type})</option>)}
                      </optgroup>
                      {other.length > 0 && (
                        <optgroup label="Other (may not work with this platform)">
                          {other.map(c => <option key={c.id} value={c.id}>{c.name} ({c.cred_type})</option>)}
                        </optgroup>
                      )}
                    </>
                  )
                })()}
              </select>
              <p className="mt-1 text-[11px] text-gray-500">Credentials are reusable across devices.</p>
            </div>
            <div>
              <label className={label}>Link to IPAM entry</label>
              <input 
                type="text"
                className={input}
                placeholder="Search by IP, hostname, VLAN, or device type..."
                value={ipamSearch}
                onChange={e => setIPAMSearch(e.target.value)}
                style={{ marginTop: '4px' }}
              />
              <select className={`${input} mt-1`} value={form.ipam_entry_id}
                onChange={e => setForm(f => ({ ...f, ipam_entry_id: e.target.value }))}>
                <option value="">— not linked —</option>
                {filteredIPAMEntries.length > 0 ? (
                  filteredIPAMEntries.map(e => (
                    <option key={e.id} value={e.id}>
                      {e.network}{e.system_name ? ` — ${e.system_name}` : ''}{e.device_type ? ` (${e.device_type})` : ''}
                    </option>
                  ))
                ) : (
                  <option value="" disabled>No matches found</option>
                )}
              </select>
              <p className="mt-1 text-[11px]">
                {filteredIPAMEntries.length > 0 
                  ? `${filteredIPAMEntries.length} matching entr${filteredIPAMEntries.length === 1 ? 'y' : 'ies'}`
                  : ipamSearch ? 'No entries match your search' : `${ipamEntries.length} entries available`
                }
              </p>
              <p className="mt-1 text-[11px] text-amber-500/80">
                Required for interface, neighbor, and topology enrichment.
              </p>
              {!hostHasEntry && form.host.trim() && (
                <div className={`mt-2 rounded-lg border p-2.5 ${isDarkMode ? 'border-[#2a2a2a] bg-[#0d0d0d]' : 'border-gray-200 bg-gray-50'}`}>
                  <p className="mb-1.5 text-[11px] text-gray-500">
                    No IPAM entry exists for <span className="font-mono text-gray-400">{form.host.trim()}</span> yet — that's why it can't be linked.
                  </p>
                  <div className="flex items-center gap-2">
                    <select value={newEntryLocation} onChange={e => setNewEntryLocation(e.target.value)}
                      className={`${input} py-1.5 text-xs`}>
                      <option value="">Select a location...</option>
                      {locations.map(loc => <option key={loc} value={loc}>{loc}</option>)}
                    </select>
                    <button type="button" disabled={!newEntryLocation || createEntryMutation.isPending}
                      onClick={() => createEntryMutation.mutate({ network: form.host.trim(), network_location: newEntryLocation, device_type: PLATFORM_DEVICE_TYPES[form.platform] || null })}
                      className="whitespace-nowrap rounded-lg bg-teal-500/20 px-2.5 py-1.5 text-xs text-teal-400 hover:bg-teal-500/30 disabled:opacity-40">
                      {createEntryMutation.isPending ? 'Creating...' : 'Create & link'}
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
          {selectedPlatform?.transport === 'https_api' && (
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={form.verify_tls}
                onChange={e => setForm(f => ({ ...f, verify_tls: e.target.checked }))} />
              Verify TLS certificate
            </label>
          )}
          <div>
            <label className={label}>Notes</label>
            <textarea className={`${input} resize-none`} rows={2} value={form.notes}
              onChange={e => setForm(f => ({ ...f, notes: e.target.value }))} />
          </div>
        </div>
        <div className={`flex justify-end gap-2 border-t px-5 py-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <button onClick={onClose} className="rounded-lg bg-gray-700 px-3 py-2 text-sm text-white">Cancel</button>
          <button onClick={submit} disabled={saving}
            className="rounded-lg bg-teal-500 px-3 py-2 text-sm text-white disabled:opacity-50">
            {saving ? 'Saving...' : device ? 'Save Changes' : 'Add Device'}
          </button>
        </div>
      </div>
    </div>
  )
}

function CredentialFormModal({ isDarkMode, onClose, onSave, saving }) {
  const [form, setForm] = useState({
    name: '', cred_type: 'ssh_password', username: '', secret: '', extra_secret: '', description: '',
  })
  const panel = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const input = `w-full rounded-lg border px-3 py-2 text-sm outline-none ${isDarkMode ? 'bg-[#0d0d0d] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`
  const label = `mb-1 block text-xs font-medium ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`
  const isKey = form.cred_type === 'ssh_key'
  const isToken = form.cred_type === 'api_token'

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true">
      <div className={`w-full max-w-xl overflow-hidden rounded-xl border shadow-2xl ${panel}`}>
        <div className={`flex items-center justify-between border-b px-5 py-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div>
            <h3 className="font-semibold">Add Credential</h3>
            <p className="mt-0.5 text-xs text-gray-500">Encrypted at rest. Secrets are never displayed again after saving.</p>
          </div>
          <button onClick={onClose} className="rounded p-1 text-gray-400 hover:text-white"><FiX /></button>
        </div>
        <div className="max-h-[65vh] space-y-4 overflow-y-auto p-5">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className={label}>Name *</label>
              <input className={input} value={form.name} placeholder="lab-switch-admin"
                onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            </div>
            <div>
              <label className={label}>Type</label>
              <select className={input} value={form.cred_type}
                onChange={e => setForm(f => ({ ...f, cred_type: e.target.value }))}>
                {CRED_TYPES.map(t => <option key={t.value} value={t.value}>{t.label}</option>)}
              </select>
            </div>
          </div>
          {!isToken && (
            <div>
              <label className={label}>Username</label>
              <input className={input} value={form.username} autoComplete="off"
                onChange={e => setForm(f => ({ ...f, username: e.target.value }))} />
            </div>
          )}
          <div>
            <label className={label}>{isKey ? 'Private key *' : isToken ? 'API key *' : 'Password *'}</label>
            {isKey ? (
              <textarea className={`${input} resize-none font-mono text-xs`} rows={6} value={form.secret}
                placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                onChange={e => setForm(f => ({ ...f, secret: e.target.value }))} />
            ) : (
              <input type="password" className={input} value={form.secret} autoComplete="new-password"
                onChange={e => setForm(f => ({ ...f, secret: e.target.value }))} />
            )}
          </div>
          {isKey && (
            <div>
              <label className={label}>Key passphrase <span className="text-gray-500">(optional)</span></label>
              <input type="password" className={input} value={form.extra_secret} autoComplete="new-password"
                onChange={e => setForm(f => ({ ...f, extra_secret: e.target.value }))} />
            </div>
          )}
          <div>
            <label className={label}>Description</label>
            <input className={input} value={form.description}
              onChange={e => setForm(f => ({ ...f, description: e.target.value }))} />
          </div>
        </div>
        <div className={`flex justify-end gap-2 border-t px-5 py-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <button onClick={onClose} className="rounded-lg bg-gray-700 px-3 py-2 text-sm text-white">Cancel</button>
          <button
            onClick={() => {
              if (!form.name.trim() || !form.secret) {
                toast.error('Name and secret are required')
                return
              }
              onSave(form)
            }}
            disabled={saving}
            className="rounded-lg bg-teal-500 px-3 py-2 text-sm text-white disabled:opacity-50">
            {saving ? 'Saving...' : 'Save Credential'}
          </button>
        </div>
      </div>
    </div>
  )
}

function SnapshotHistoryModal({ device, isDarkMode, onClose }) {
  const [selectedSnapshot, setSelectedSnapshot] = useState(null)
  const [diff, setDiff] = useState(null)
  const [diffLoading, setDiffLoading] = useState(false)
  const { data: snapshots = [], isLoading } = useQuery({
    queryKey: ['ipam-managed-device-snapshots', device.id],
    queryFn: () => getIPAMManagedDeviceSnapshots(device.id),
  })
  const panel = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const compare = async (snapshot, previous) => {
    setSelectedSnapshot(snapshot.id)
    setDiffLoading(true)
    try {
      setDiff(await diffIPAMManagedDeviceSnapshots({ snapshotId: snapshot.id, compareTo: previous.id }))
    } catch (err) {
      toast.error(apiErrorMessage(err, 'Failed to calculate diff'))
    } finally { setDiffLoading(false) }
  }
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true">
      <div className={`w-full max-w-4xl max-h-[85vh] overflow-hidden rounded-xl border shadow-2xl ${panel}`}>
        <div className={`flex items-center justify-between border-b px-5 py-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div><h3 className="font-semibold">Config History — {device.name}</h3><p className="mt-1 text-xs text-gray-500">Compare pulled snapshots without exposing raw credentials.</p></div>
          <button onClick={onClose} className="rounded p-1 text-gray-400 hover:text-white"><FiX /></button>
        </div>
        <div className="grid max-h-[70vh] grid-cols-1 gap-4 overflow-y-auto p-5 lg:grid-cols-[280px_1fr]">
          <div className="space-y-2">
            {isLoading && <p className="text-sm text-gray-500">Loading history...</p>}
            {!isLoading && snapshots.length < 1 && <p className="text-sm text-gray-500">No pulled snapshots yet.</p>}
            {snapshots.map((snapshot, index) => (
              <div key={snapshot.id} className={`rounded-lg border p-3 ${selectedSnapshot === snapshot.id ? 'border-teal-500' : isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
                <div className="text-sm font-medium">{new Date(snapshot.captured_at).toLocaleString()}</div>
                <div className="mt-1 text-xs text-gray-500">{snapshot.source_type} · {snapshot.model || 'model unknown'}</div>
                <div className="mt-1 truncate font-mono text-[10px] text-gray-600">{snapshot.config_hash}</div>
                {index < snapshots.length - 1 && (
                  <button onClick={() => compare(snapshot, snapshots[index + 1])} className="mt-2 rounded bg-teal-500/15 px-2 py-1 text-xs text-teal-400 hover:bg-teal-500/25">
                    Compare to previous
                  </button>
                )}
              </div>
            ))}
          </div>
          <div className={`min-h-[240px] rounded-lg border p-3 ${isDarkMode ? 'border-[#2a2a2a] bg-[#0d0d0d]' : 'border-gray-200 bg-gray-50'}`}>
            {diffLoading && <p className="text-sm text-gray-500">Calculating diff...</p>}
            {!diffLoading && !diff && <p className="text-sm text-gray-500">Select a snapshot comparison to review changes.</p>}
            {!diffLoading && diff && (
              <>
                <div className="mb-3 flex gap-3 text-xs"><span className="text-green-400">+{diff.added} added</span><span className="text-red-400">-{diff.removed} removed</span></div>
                <pre className="max-h-[55vh] overflow-auto whitespace-pre-wrap font-mono text-[11px] leading-relaxed">{diff.diff.join('\n')}</pre>
              </>
            )}
          </div>
        </div>
        <div className={`flex justify-end border-t px-5 py-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}><button onClick={onClose} className="rounded-lg bg-teal-500 px-3 py-2 text-sm text-white">Close</button></div>
      </div>
    </div>
  )
}

function PullResultModal({ result, isDarkMode, onClose }) {
  const panel = isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'
  const s = result.summary || {}
  const parsed = result.parsed || {}
  const metrics = [
    { label: 'Interfaces', value: s.interfaces, applied: s.interfaces_written },
    { label: 'Neighbors', value: s.neighbors, applied: s.links_written },
    { label: 'ARP entries', value: s.arp },
    { label: 'MAC table', value: s.mac_table },
    { label: 'DHCP leases', value: s.dhcp_leases },
    { label: 'VLANs', value: s.vlans },
    { label: 'Routes', value: s.routes },
  ]
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true">
      <div className={`w-full max-w-2xl overflow-hidden rounded-xl border shadow-2xl ${panel}`}>
        <div className={`flex items-center justify-between border-b px-5 py-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <div>
            <h3 className="font-semibold">Config Pull Complete</h3>
            <p className="mt-0.5 text-xs text-gray-500">Parsed data has been applied to IPAM and topology.</p>
          </div>
          <button onClick={onClose} className="rounded p-1 text-gray-400 hover:text-white"><FiX /></button>
        </div>
        <div className="max-h-[65vh] space-y-4 overflow-y-auto p-5">
          <div className={`rounded-lg border p-3 ${isDarkMode ? 'border-[#2a2a2a] bg-[#111]' : 'border-gray-200 bg-gray-50'}`}>
            <div className="grid grid-cols-2 gap-2 text-sm sm:grid-cols-3">
              {parsed.hostname && <div><span className="text-gray-500">Hostname:</span> {parsed.hostname}</div>}
              {parsed.model && <div><span className="text-gray-500">Model:</span> {parsed.model}</div>}
              {parsed.os_version && <div><span className="text-gray-500">Version:</span> {parsed.os_version}</div>}
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
            {metrics.map(m => (
              <div key={m.label} className={`rounded-lg border p-3 ${isDarkMode ? 'border-[#2a2a2a] bg-[#111]' : 'border-gray-200 bg-gray-50'}`}>
                <div className="text-xs uppercase tracking-wide text-gray-500">{m.label}</div>
                <div className="mt-1 text-xl font-bold">{m.value ?? 0}</div>
                {m.applied !== undefined && (
                  <div className="text-[11px] text-teal-400">{m.applied} written to IPAM</div>
                )}
              </div>
            ))}
          </div>
          {s.macs_updated > 0 && (
            <p className="text-xs text-teal-400">{s.macs_updated} IPAM entries updated with MAC addresses from ARP/DHCP.</p>
          )}
          {!s.entry_updated && (
            <p className="text-xs text-amber-400">
              This device is not linked to an IPAM entry, so interface and topology enrichment was skipped.
              Edit the device and set “Link to IPAM entry” to enable it.
            </p>
          )}
        </div>
        <div className={`flex justify-end border-t px-5 py-4 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
          <button onClick={onClose} className="rounded-lg bg-teal-500 px-3 py-2 text-sm text-white">Done</button>
        </div>
      </div>
    </div>
  )
}

function StatCard({ label, value, icon: Icon, tone = 'default', isDarkMode }) {
  const valueColor = {
    default: isDarkMode ? 'text-white' : 'text-gray-900',
    green: 'text-green-400',
    red: value > 0 ? 'text-red-400' : (isDarkMode ? 'text-white' : 'text-gray-900'),
    amber: value > 0 ? 'text-amber-400' : (isDarkMode ? 'text-white' : 'text-gray-900'),
  }[tone]
  return (
    <div className={`rounded-xl border p-3 ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200 shadow-sm'}`}>
      <div className="flex items-center gap-1.5 text-xs text-gray-500"><Icon size={12} /> {label}</div>
      <div className={`mt-1 text-xl font-bold ${valueColor}`}>{value}</div>
    </div>
  )
}

function DeviceRowMenu({ device, isAdmin, isDarkMode, onHistory, onLink, onEdit, onDelete }) {
  const [open, setOpen] = useState(false)
  const ref = useRef(null)
  useEffect(() => {
    if (!open) return
    const handleOutside = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false) }
    document.addEventListener('mousedown', handleOutside)
    return () => document.removeEventListener('mousedown', handleOutside)
  }, [open])
  const item = `flex w-full items-center gap-2 px-3 py-2 text-left ${isDarkMode ? 'hover:bg-[#2a2a2a]' : 'hover:bg-gray-100'}`
  return (
    <div className="relative" ref={ref}>
      <button onClick={() => setOpen(v => !v)}
        className="rounded-lg p-1.5 text-gray-400 hover:bg-gray-500/10" title="More actions">
        <FiMoreVertical size={13} />
      </button>
      {open && (
        <div className={`absolute right-0 z-10 mt-1 w-48 overflow-hidden rounded-lg border py-1 text-xs shadow-xl ${isDarkMode ? 'border-[#2a2a2a] bg-[#1a1a1a] text-gray-300' : 'border-gray-200 bg-white text-gray-700'}`}>
          <button onClick={() => { setOpen(false); onHistory() }} className={item}>
            <FiClock size={12} /> Config history
          </button>
          {!device.ipam_entry_id && isAdmin && (
            <button onClick={() => { setOpen(false); onLink() }} className={`${item} text-amber-400`}>
              <FiLink size={12} /> Link to IPAM entry
            </button>
          )}
          {isAdmin && (
            <>
              <button onClick={() => { setOpen(false); onEdit() }} className={item}>
                <FiEdit2 size={12} /> Edit device
              </button>
              <button onClick={() => { setOpen(false); onDelete() }} className={`${item} text-red-400`}>
                <FiTrash2 size={12} /> Delete device
              </button>
            </>
          )}
        </div>
      )}
    </div>
  )
}

export default function IPAMDevices({ locationFilter, onClearLocationFilter, viewState, setViewState }) {
  const { isDarkMode } = useTheme()
  const { user } = useAuth()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [showDeviceForm, setShowDeviceForm] = useState(false)
  const [editingDevice, setEditingDevice] = useState(null)
  const [deviceFormDefaults, setDeviceFormDefaults] = useState(null)
  const [showCredForm, setShowCredForm] = useState(false)
  const [activeTab, setActiveTab] = useState('devices')
  const [pullResult, setPullResult] = useState(null)
  const [busyDeviceId, setBusyDeviceId] = useState(null)
  const [historyDevice, setHistoryDevice] = useState(null)
  const { search, status: statusFilter, platform: platformFilter } = viewState
  const setViewField = (field, value) => setViewState(previous => ({ ...previous, [field]: value }))
  const setSearch = value => setViewField('search', value)
  const setStatusFilter = value => setViewField('status', value)
  const setPlatformFilter = value => setViewField('platform', value)
  const [page, setPage] = useState(0)
  const [selectedSuggestionTargets, setSelectedSuggestionTargets] = useState({})
  const PAGE_SIZE = 25
  useEffect(() => { setPage(0) }, [locationFilter])

  const isAdmin = !!user?.is_admin

  const { data: devices = [], isLoading } = useQuery({
    queryKey: ['ipam-managed-devices'],
    queryFn: listIPAMManagedDevices,
    refetchInterval: 30000,
  })
  const { data: deviceCandidates = [] } = useQuery({
    queryKey: ['ipam-device-candidates'],
    queryFn: () => listIPAMDeviceCandidates('new'),
    refetchInterval: 30000,
  })
  const { data: subnetSuggestions = [] } = useQuery({
    queryKey: ['ipam-device-subnet-suggestions'],
    queryFn: () => listIPAMDeviceSubnetSuggestions('pending'),
    refetchInterval: 30000,
  })
  const { data: platforms = [] } = useQuery({
    queryKey: ['ipam-device-platforms'],
    queryFn: listIPAMDevicePlatforms,
    staleTime: 300000,
  })
  const { data: credentials = [] } = useQuery({
    queryKey: ['ipam-credentials'],
    queryFn: listIPAMCredentials,
  })
  const { data: ipamData } = useQuery({
    queryKey: ['ipam-entries-for-devices'],
    queryFn: () => getIPAMEntries({ limit: 1000 }),
  })

  const ipamEntries = useMemo(() => {
    const entries = ipamData?.entries || ipamData || []
    return (Array.isArray(entries) ? entries : []).filter(e => e.network && !e.network.includes('/'))
  }, [ipamData])

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['ipam-managed-devices'] })
    queryClient.invalidateQueries({ queryKey: ['ipam-credentials'] })
    queryClient.invalidateQueries({ queryKey: ['ipam-device-candidates'] })
    queryClient.invalidateQueries({ queryKey: ['ipam-device-subnet-suggestions'] })
  }

  const candidatePlatform = (candidate) => {
    const hint = `${candidate.platform_hint || ''} ${candidate.evidence?.suggested_fields?.os || ''}`.toLowerCase()
    if (hint.includes('cisco')) return 'cisco_ios'
    if (hint.includes('junos') || hint.includes('juniper')) return 'generic_ssh'
    if (hint.includes('pfsense') || hint.includes('freebsd')) return 'pfsense'
    return 'generic_ssh'
  }

  const handleDismissCandidate = async (candidate) => {
    try {
      await dismissIPAMDeviceCandidate(candidate.id)
      toast.success('Device candidate dismissed')
      invalidate()
    } catch (err) {
      toast.error(apiErrorMessage(err, 'Failed to dismiss candidate'))
    }
  }

  const reviewSubnetSuggestion = async (suggestionId, action, targetSubnetId) => {
    try {
      await reviewIPAMDeviceSubnetSuggestion({ suggestionId, action, target_subnet_id: targetSubnetId })
      toast.success(action === 'accepted' ? 'Subnet suggestion accepted for follow-up' : 'Subnet suggestion dismissed')
      invalidate()
    } catch (err) {
      toast.error(apiErrorMessage(err, 'Failed to review subnet suggestion'))
    }
  }

  const saveDeviceMutation = useMutation({
    mutationFn: (payload) => editingDevice?.id
      ? updateIPAMManagedDevice({ deviceId: editingDevice.id, ...payload })
      : createIPAMManagedDevice(payload),
    onSuccess: () => {
      toast.success(editingDevice ? 'Device updated' : 'Device added')
      setShowDeviceForm(false)
      setEditingDevice(null)
      setDeviceFormDefaults(null)
      invalidate()
    },
    onError: (err) => toast.error(apiErrorMessage(err, 'Failed to save device')),
  })

  const saveCredMutation = useMutation({
    mutationFn: createIPAMCredential,
    onSuccess: () => {
      toast.success('Credential saved')
      setShowCredForm(false)
      invalidate()
    },
    onError: (err) => toast.error(apiErrorMessage(err, 'Failed to save credential')),
  })

  const handleTest = async (device) => {
    setBusyDeviceId(device.id)
    try {
      const res = await testIPAMManagedDevice(device.id)
      if (res.reachable) {
        if (res.authenticated) {
          toast.success(`${device.host}:${res.port} reachable and authenticated`)
        } else {
          toast(`${device.host}:${res.port} reachable, authentication failed: ${res.authentication_error || 'no credential'}`, { icon: '!' })
        }
      } else {
        toast.error(`Unreachable: ${res.error || 'no response'}`)
      }
    } catch (err) {
      toast.error(apiErrorMessage(err, 'Test failed'))
    } finally {
      setBusyDeviceId(null)
    }
  }

  const handlePull = async (device) => {
    if (!device.credential_id) {
      toast.error('Assign a credential before pulling config')
      return
    }
    setBusyDeviceId(device.id)
    try {
      const res = await pullIPAMManagedDevice(device.id)
      setPullResult(res)
      invalidate()
      queryClient.invalidateQueries({ queryKey: ['ipam'] })
    } catch (err) {
      toast.error(apiErrorMessage(err, 'Config pull failed'))
      invalidate()
    } finally {
      setBusyDeviceId(null)
    }
  }

  const handleDelete = async (device) => {
    const ok = await confirm({
      title: 'Delete device',
      message: `Remove "${device.name}" from managed devices? Stored config snapshots are kept.`,
      confirmText: 'Delete',
      severity: 'danger',
    })
    if (!ok) return
    try {
      await deleteIPAMManagedDevice(device.id)
      toast.success('Device removed')
      invalidate()
    } catch (err) {
      toast.error(apiErrorMessage(err, 'Delete failed'))
    }
  }

  const handleDeleteCredential = async (cred) => {
    const ok = await confirm({
      title: 'Delete credential',
      message: cred.assigned_device_count > 0
        ? `"${cred.name}" is used by ${cred.assigned_device_count} device(s). Deleting it will leave them without credentials.`
        : `Delete credential "${cred.name}"?`,
      confirmText: 'Delete',
      severity: 'danger',
    })
    if (!ok) return
    try {
      await deleteIPAMCredential(cred.id)
      toast.success('Credential deleted')
      invalidate()
    } catch (err) {
      toast.error(apiErrorMessage(err, 'Delete failed'))
    }
  }

  const card = `rounded-xl border ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-white border-gray-200 shadow-sm'}`
  const th = `px-4 py-2.5 text-left text-xs font-medium ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`

  const platformLabel = (key) => platforms.find(p => p.platform === key)?.label || key
  const filteredDevices = useMemo(() => {
    const term = search.trim().toLowerCase()
    return devices.filter(device => {
      const matchesTerm = !term || [device.name, device.host, device.platform, device.credential_name, device.ipam_network]
        .filter(Boolean).some(value => String(value).toLowerCase().includes(term))
      const matchesStatus = statusFilter === 'all' || (device.last_pull_status || 'never') === statusFilter
      const matchesPlatform = platformFilter === 'all' || device.platform === platformFilter
      const matchesLocation = !locationFilter || device.ipam_network_location === locationFilter
      return matchesTerm && matchesStatus && matchesPlatform && matchesLocation
    })
  }, [devices, search, statusFilter, platformFilter, locationFilter])
  const pageCount = Math.max(1, Math.ceil(filteredDevices.length / PAGE_SIZE))
  const pageDevices = filteredDevices.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE)

  const deviceStats = useMemo(() => ({
    total: devices.length,
    healthy: devices.filter(d => d.last_connection_status === 'healthy').length,
    attention: devices.filter(d => ['unreachable', 'authentication_failed', 'monitor_error'].includes(d.last_connection_status) || d.last_pull_status === 'failed').length,
    neverPulled: devices.filter(d => !d.last_pull_status || d.last_pull_status === 'never').length,
    unlinked: devices.filter(d => !d.ipam_entry_id).length,
  }), [devices])
  const reviewCount = deviceCandidates.length + subnetSuggestions.length
  const tabButtonClass = (active) => `flex items-center gap-1.5 px-3 py-2 text-xs font-medium transition-colors ${
    active
      ? 'bg-teal-500 text-white'
      : isDarkMode ? 'bg-[#1a1a1a] text-gray-400 hover:bg-[#2a2a2a]' : 'bg-gray-100 text-gray-600 hover:bg-gray-200'
  }`

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-3">
        <div>
          <h2 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Managed Devices</h2>
          <p className="text-xs text-gray-500">
            Connect to switches, firewalls, and hypervisors to pull configuration and enrich IPAM and topology.
          </p>
        </div>
        <div className="flex-1" />
        {isAdmin && (
          <button onClick={() => setShowDeviceForm(true)}
            className="flex items-center gap-1.5 rounded-lg bg-teal-500 px-3 py-2 text-xs text-white hover:bg-teal-400">
            <FiPlus size={13} /> Add device
          </button>
        )}
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatCard label="Devices" value={deviceStats.total} icon={FiServer} isDarkMode={isDarkMode} />
        <StatCard label="Healthy" value={deviceStats.healthy} icon={FiCheckCircle} tone="green" isDarkMode={isDarkMode} />
        <StatCard label="Needs attention" value={deviceStats.attention} icon={FiAlertTriangle} tone="red" isDarkMode={isDarkMode} />
        <StatCard label="Not linked to IPAM" value={deviceStats.unlinked} icon={FiLink} tone="amber" isDarkMode={isDarkMode} />
      </div>

      <div className={`flex w-fit rounded-lg overflow-hidden border ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-300'}`}>
        <button onClick={() => setActiveTab('devices')} className={tabButtonClass(activeTab === 'devices')}>
          <FiServer size={13} /> Devices
        </button>
        <button onClick={() => setActiveTab('review')} className={tabButtonClass(activeTab === 'review')}>
          <FiAlertTriangle size={13} /> Review queue
          {reviewCount > 0 && (
            <span className="rounded-full bg-amber-500 px-1.5 py-px text-[10px] font-semibold text-black">{reviewCount}</span>
          )}
        </button>
        <button onClick={() => setActiveTab('credentials')} className={tabButtonClass(activeTab === 'credentials')}>
          <FiKey size={13} /> Credentials
        </button>
      </div>
      {activeTab === 'devices' && locationFilter && (
        <div className={`rounded-lg border p-3 text-sm ${isDarkMode ? 'border-teal-800 text-gray-200' : 'border-teal-200 text-gray-700'}`}>
          Showing devices linked to inventory location: <strong>{locationFilter}</strong>. Unlinked devices are excluded.{' '}
          <button type="button" className="underline" onClick={onClearLocationFilter}>Clear location filter</button>
        </div>
      )}

      {activeTab === 'devices' && (
        <>
          {deviceStats.unlinked > 0 && (
            <div className={`flex items-start gap-2 rounded-lg border p-3 text-xs ${isDarkMode ? 'border-amber-600/30 bg-amber-500/5 text-amber-300' : 'border-amber-300 bg-amber-50 text-amber-700'}`}>
              <FiAlertTriangle className="mt-0.5 flex-shrink-0" size={13} />
              <span>
                {deviceStats.unlinked} device{deviceStats.unlinked === 1 ? ' is' : 's are'} not linked to an IPAM entry. Config pulls still run, but interface,
                neighbor, and topology enrichment only applies to linked devices.
              </span>
            </div>
          )}

          <div className={`${card} overflow-visible`}>
            <div className={`flex flex-wrap items-center gap-2 border-b p-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
              <input value={search} onChange={e => { setSearch(e.target.value); setPage(0) }} placeholder="Search name, host, platform..."
                className={`min-w-[220px] flex-1 rounded-lg border px-3 py-2 text-sm outline-none ${isDarkMode ? 'bg-[#0d0d0d] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`} />
              <select value={platformFilter} onChange={e => { setPlatformFilter(e.target.value); setPage(0) }}
                className={`rounded-lg border px-3 py-2 text-sm ${isDarkMode ? 'bg-[#0d0d0d] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}>
                <option value="all">All platforms</option>
                {platforms.map(platform => <option key={platform.platform} value={platform.platform}>{platform.label}</option>)}
              </select>
              <select value={statusFilter} onChange={e => { setStatusFilter(e.target.value); setPage(0) }}
                className={`rounded-lg border px-3 py-2 text-sm ${isDarkMode ? 'bg-[#0d0d0d] border-[#2a2a2a] text-white' : 'bg-white border-gray-300 text-gray-900'}`}>
                <option value="all">All statuses</option><option value="success">Success</option><option value="failed">Failed</option><option value="never">Never pulled</option>
              </select>
              <span className="text-xs text-gray-500">{filteredDevices.length} device(s)</span>
            </div>
            {isLoading ? (
              <div className="py-16 text-center text-sm text-gray-500">Loading devices...</div>
            ) : filteredDevices.length === 0 ? (
              <EmptyState
                preset={devices.length === 0 ? 'empty-list' : 'filtered-empty'}
                icon={FiServer}
                title={devices.length === 0 ? 'No managed devices yet' : 'No devices match your filters'}
                description={devices.length === 0
                  ? 'Add a Cisco switch, pfSense/Palo Alto firewall, ESXi host, or GL.iNet router to pull its configuration.'
                  : 'Try adjusting your search or filters to find what you\'re looking for.'}
              />
            ) : (
              <table className="w-full">
                <thead>
                  <tr className={isDarkMode ? 'bg-[#0d0d0d]' : 'bg-gray-50'}>
                    <th className={th}>Device</th>
                    <th className={th}>Credential &amp; IPAM link</th>
                    <th className={th}>Health</th>
                    <th className={`${th} text-right`}>Actions</th>
                  </tr>
                </thead>
                <tbody className={`divide-y ${isDarkMode ? 'divide-[#1a1a1a]' : 'divide-gray-100'}`}>
                  {pageDevices.map(d => {
                    const busy = busyDeviceId === d.id
                    const pullError = d.last_pull_status === 'failed' && d.last_error
                    return (
                      <tr key={d.id} className={isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'}>
                        <td className="px-4 py-2.5">
                          <div className="text-sm font-medium">{d.name}</div>
                          <div className="mt-0.5 font-mono text-xs text-gray-500">
                            {d.host}{d.port ? `:${d.port}` : ''} · {platformLabel(d.platform)}
                          </div>
                          {d.notes && <div className="mt-0.5 text-[11px] text-gray-500">{d.notes}</div>}
                        </td>
                        <td className="px-4 py-2.5 text-xs">
                          <div>
                            {d.credential_name
                              ? <span className="text-gray-300">{d.credential_name}</span>
                              : <span className="text-amber-400">No credential</span>}
                          </div>
                          <div className="mt-0.5">
                            {d.ipam_entry_id
                              ? <span className="inline-flex items-center gap-1 text-teal-400"><FiLink size={10} />{d.ipam_network}</span>
                              : <span className="text-gray-500">Not linked to IPAM</span>}
                          </div>
                        </td>
                        <td className="px-4 py-2.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <ConnectionPill status={d.last_connection_status} />
                            <span className="text-gray-600">·</span>
                            <StatusPill status={d.last_pull_status} />
                          </div>
                          <div className="mt-0.5 flex items-center gap-1 text-[11px] text-gray-500">
                            <FiClock size={9} /> Pulled {timeAgo(d.last_pull_at)}
                          </div>
                          {(d.last_connection_error || pullError) && (
                            <div className="mt-0.5 max-w-[220px] truncate text-[11px] text-red-400" title={d.last_connection_error || d.last_error}>
                              {d.last_connection_error || d.last_error}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-2.5">
                          <div className="flex items-center justify-end gap-1">
                            <button onClick={() => handleTest(d)} disabled={busy}
                              className="rounded-lg p-1.5 text-blue-400 hover:bg-blue-500/10 disabled:opacity-40" title="Test reachability and credentials">
                              <FiWifi size={13} />
                            </button>
                            <button onClick={() => handlePull(d)} disabled={busy}
                              className="rounded-lg p-1.5 text-teal-400 hover:bg-teal-500/10 disabled:opacity-40" title="Pull configuration">
                              {busy ? <FiRefreshCw size={13} className="animate-spin" /> : <FiDownload size={13} />}
                            </button>
                            <DeviceRowMenu
                              device={d}
                              isAdmin={isAdmin}
                              isDarkMode={isDarkMode}
                              onHistory={() => setHistoryDevice(d)}
                              onLink={() => { setEditingDevice(d); setShowDeviceForm(true) }}
                              onEdit={() => { setEditingDevice(d); setShowDeviceForm(true) }}
                              onDelete={() => handleDelete(d)}
                            />
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            )}
            {filteredDevices.length > PAGE_SIZE && (
              <div className={`flex items-center justify-between border-t px-4 py-2 text-xs ${isDarkMode ? 'border-[#2a2a2a] text-gray-500' : 'border-gray-100 text-gray-500'}`}>
                <span>Showing {page * PAGE_SIZE + 1}-{Math.min((page + 1) * PAGE_SIZE, filteredDevices.length)} of {filteredDevices.length}</span>
                <div className="flex items-center gap-2">
                  <button onClick={() => setPage(current => Math.max(0, current - 1))} disabled={page === 0} className="rounded px-2 py-1 hover:bg-gray-700 disabled:opacity-40">Previous</button>
                  <span>Page {page + 1} of {pageCount}</span>
                  <button onClick={() => setPage(current => Math.min(pageCount - 1, current + 1))} disabled={page >= pageCount - 1} className="rounded px-2 py-1 hover:bg-gray-700 disabled:opacity-40">Next</button>
                </div>
              </div>
            )}
          </div>
        </>
      )}

      {activeTab === 'review' && (
        <div className="space-y-4">
          {reviewCount === 0 ? (
            <EmptyState icon={FiCheckCircle} iconColor="text-green-400" title="Nothing to review"
              description="Detected network devices and subnet placement suggestions will appear here as they're found." />
          ) : (
            <>
              {deviceCandidates.length > 0 && (
                <div className={card}>
                  <div className={`flex items-center justify-between border-b px-4 py-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
                    <div>
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-gray-400">Detected network devices</h3>
                      <p className="mt-1 text-xs text-gray-500">Review discovered routers, switches, and firewalls before adding credentials.</p>
                    </div>
                    <span className="rounded-full bg-amber-500/10 px-2 py-1 text-xs text-amber-400">{deviceCandidates.length} candidate(s)</span>
                  </div>
                  <div className="divide-y divide-[#2a2a2a]">
                    {deviceCandidates.map(candidate => (
                      <div key={candidate.id} className="flex flex-wrap items-center gap-3 px-4 py-3">
                        <FiServer className="text-teal-400" />
                        <div className="min-w-[180px] flex-1">
                          <div className="text-sm font-medium">{candidate.name || candidate.host}</div>
                          <div className="text-xs text-gray-500">{candidate.host} · {candidate.device_type || 'Network device'} · {candidate.source}</div>
                        </div>
                        <span className="text-xs text-gray-400">{Math.round((candidate.confidence || 0) * 100)}% confidence</span>
                        {isAdmin && (
                          <>
                            <button
                              onClick={() => {
                                setEditingDevice(null)
                                setDeviceFormDefaults({
                                  name: candidate.name || `${candidate.device_type || 'Network'} ${candidate.host}`,
                                  host: candidate.host,
                                  platform: candidatePlatform(candidate),
                                  ipam_entry_id: candidate.ipam_entry_id || '',
                                  notes: `Detected by ${candidate.source}`,
                                })
                                setShowDeviceForm(true)
                              }}
                              className="rounded-lg bg-teal-500/15 px-2 py-1 text-xs text-teal-400 hover:bg-teal-500/25">
                              Review & add
                            </button>
                            <button onClick={() => handleDismissCandidate(candidate)} className="rounded-lg px-2 py-1 text-xs text-gray-500 hover:bg-gray-500/10 hover:text-gray-300">
                              Dismiss
                            </button>
                          </>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {subnetSuggestions.length > 0 && (
                <div className={card}>
                  <div className={`border-b px-4 py-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-gray-400">Subnet placement suggestions</h3>
                    <p className="mt-1 text-xs text-gray-500">Observed ARP/config devices not yet represented by an exact IPAM host entry.</p>
                  </div>
                  <div className="divide-y divide-[#2a2a2a]">
                    {subnetSuggestions.map(suggestion => {
                      const alternatives = suggestion.alternative_subnets || []
                      const selectedTarget = selectedSuggestionTargets[suggestion.id] || suggestion.suggested_subnet_id
                      return (
                        <div key={suggestion.id} className="flex flex-wrap items-center gap-3 px-4 py-3">
                          <FiLink className="text-amber-400" />
                          <div className="min-w-[220px] flex-1">
                            <div className="font-mono text-sm">{suggestion.observed_ip}{suggestion.observed_mac ? ` · ${suggestion.observed_mac}` : ''}</div>
                            <div className="text-xs text-gray-500">{suggestion.source_type} observed by {suggestion.observing_device_name || suggestion.observing_device_host || 'managed device'}</div>
                          </div>
                          <div className="text-xs text-teal-400">
                            <select value={selectedTarget || ''} onChange={e => setSelectedSuggestionTargets(prev => ({ ...prev, [suggestion.id]: Number(e.target.value) }))} className="rounded bg-[#111] px-1 py-0.5 text-xs text-teal-400">
                              {suggestion.suggested_subnet_id && <option value={suggestion.suggested_subnet_id}>{suggestion.suggested_network}</option>}
                              {alternatives.map(alternative => <option key={alternative.id} value={alternative.id}>{alternative.network}</option>)}
                            </select>
                          </div>
                          {isAdmin && (
                            <>
                              <button onClick={() => reviewSubnetSuggestion(suggestion.id, 'accepted', selectedTarget)} className="rounded-lg bg-teal-500/15 px-2 py-1 text-xs text-teal-400 hover:bg-teal-500/25">Add to subnet</button>
                              <button onClick={() => reviewSubnetSuggestion(suggestion.id, 'dismissed')} className="rounded-lg px-2 py-1 text-xs text-gray-500 hover:bg-gray-500/10">Dismiss</button>
                            </>
                          )}
                        </div>
                      )
                    })}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      )}

      {activeTab === 'credentials' && (
        <div className={card}>
          <div className={`flex items-center justify-between border-b px-4 py-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}`}>
            <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-gray-400">
              <FiKey size={12} /> Credential Vault
            </h3>
            {isAdmin && (
              <button onClick={() => setShowCredForm(true)}
                className="rounded-lg bg-teal-500/20 px-2 py-1 text-xs text-teal-400 hover:bg-teal-500/30">
                <FiPlus size={11} className="inline" /> New Credential
              </button>
            )}
          </div>
          {credentials.length === 0 ? (
            <EmptyState icon={FiKey} title="No credentials stored" description="Add one to enable config pulls." />
          ) : (
            <table className="w-full">
              <thead>
                <tr className={isDarkMode ? 'bg-[#0d0d0d]' : 'bg-gray-50'}>
                  <th className={th}>Name</th>
                  <th className={th}>Type</th>
                  <th className={th}>Username</th>
                  <th className={th}>Reused by</th>
                  <th className={`${th} text-right`}></th>
                </tr>
              </thead>
              <tbody className={`divide-y ${isDarkMode ? 'divide-[#1a1a1a]' : 'divide-gray-100'}`}>
                {credentials.map(c => (
                  <tr key={c.id}>
                    <td className="px-4 py-2 text-sm">{c.name}</td>
                    <td className="px-4 py-2 text-xs text-gray-400">{c.cred_type}</td>
                    <td className="px-4 py-2 text-xs text-gray-400">{c.username || '—'}</td>
                    <td className="px-4 py-2 text-xs text-gray-400">{c.assigned_device_count || 0} device(s)</td>
                    <td className="px-4 py-2 text-right">
                      {isAdmin && (
                        <button onClick={() => handleDeleteCredential(c)}
                          className="rounded p-1.5 text-red-400 hover:bg-red-500/10" title="Delete credential">
                          <FiTrash2 size={13} />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {showDeviceForm && (
        <DeviceFormModal
          device={editingDevice || deviceFormDefaults}
          platforms={platforms}
          credentials={credentials}
          ipamEntries={ipamEntries}
          isDarkMode={isDarkMode}
          saving={saveDeviceMutation.isPending}
          onClose={() => { setShowDeviceForm(false); setEditingDevice(null); setDeviceFormDefaults(null) }}
          onSave={(payload) => saveDeviceMutation.mutate(payload)}
        />
      )}
      {showCredForm && (
        <CredentialFormModal
          isDarkMode={isDarkMode}
          saving={saveCredMutation.isPending}
          onClose={() => setShowCredForm(false)}
          onSave={(payload) => saveCredMutation.mutate(payload)}
        />
      )}
      {pullResult && (
        <PullResultModal result={pullResult} isDarkMode={isDarkMode} onClose={() => setPullResult(null)} />
      )}
      {historyDevice && (
        <SnapshotHistoryModal device={historyDevice} isDarkMode={isDarkMode} onClose={() => setHistoryDevice(null)} />
      )}
    </div>
  )
}
