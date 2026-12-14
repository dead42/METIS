import { FiAlertTriangle, FiChevronRight, FiDatabase, FiEdit2, FiGlobe, FiMapPin, FiPlus, FiRadio, FiTrash2, FiUpload } from 'react-icons/fi'

const ORIGIN_CONFIG = {
  manual: { label: 'Operator created', shortLabel: 'Manual', icon: FiEdit2, bar: 'bg-teal-500', text: 'text-teal-400' },
  passive_discovery: { label: 'Passive discovery', shortLabel: 'Passive', icon: FiRadio, bar: 'bg-blue-500', text: 'text-blue-400' },
  active_scan: { label: 'Active scan', shortLabel: 'Active', icon: FiAlertTriangle, bar: 'bg-amber-500', text: 'text-amber-400' },
  import: { label: 'Import', shortLabel: 'Import', icon: FiUpload, bar: 'bg-indigo-500', text: 'text-indigo-400' },
  legacy: { label: 'Legacy / unclassified', shortLabel: 'Legacy', icon: FiDatabase, bar: 'bg-gray-500', text: 'text-gray-400' },
}

export default function IPAMLocationDetail({
  selectedLocation,
  selectedData,
  selectedDbLocation,
  locationOverview,
  subnetDetails,
  isDarkMode,
  isDeleting,
  onAddSubnet,
  onEditLocation,
  onDeleteLocation,
  onNavigate,
  detailError, detailLoading, subnetPage, subnetTotal, pageSize, onSubnetPageChange,
}) {
  if (!selectedLocation || !selectedData) {
    return (
      <div className={`flex items-center justify-center h-full ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
        <p className="text-sm">Select a location to view subnets</p>
      </div>
    )
  }
  if (detailError) return <p role="alert" className="p-4 text-sm text-red-500">Could not load location details.</p>
  if (detailLoading) return <p className="p-4 text-sm text-gray-500">Loading location details...</p>

  const overview = locationOverview || {
    devCount: 0, subCount: 0, covPct: 0, critCount: 0,
    originCounts: {}, originTotal: 0, dominantOrigin: 'legacy', standaloneCount: 0,
  }
  const dominantOrigin = ORIGIN_CONFIG[overview.dominantOrigin] || ORIGIN_CONFIG.legacy

  return (
    <div className="flex-1 overflow-y-auto p-4 min-h-0">
      <div className={`mb-4 border-b pb-3 ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <FiMapPin size={16} className="shrink-0 text-teal-500" />
              <h4 className={`text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>{selectedLocation}</h4>
              {selectedDbLocation?.site_type && <span className={`rounded px-1.5 py-0.5 text-[10px] capitalize ${isDarkMode ? 'bg-[#1a1a1a] text-gray-400' : 'bg-gray-100 text-gray-500'}`}>{selectedDbLocation.site_type}</span>}
            </div>
            {selectedDbLocation?.description && <p className={`mt-0.5 truncate text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>{selectedDbLocation.description}</p>}
          </div>
          <div className="flex items-center gap-2">
            <button onClick={onAddSubnet} className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-teal-600 text-white hover:bg-teal-700 transition-colors">
              <FiPlus size={12} /> Add Subnet
            </button>
            {selectedData.entries > 0 && (
              <button onClick={() => onNavigate({ level: 'location', location: selectedLocation })} className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${isDarkMode ? 'bg-teal-500/15 text-teal-400 hover:bg-teal-500/25' : 'bg-teal-50 text-teal-700 hover:bg-teal-100'}`}>
                View All <FiChevronRight size={12} />
              </button>
            )}
            {selectedDbLocation && (
              <button onClick={onEditLocation} className={`flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs transition-colors ${isDarkMode ? 'text-gray-300 hover:bg-[#1a1a1a]' : 'text-gray-600 hover:bg-gray-100'}`} title="Edit location">
                <FiEdit2 size={12} />
              </button>
            )}
            {selectedDbLocation && (
              <button onClick={onDeleteLocation} disabled={isDeleting} className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs text-red-400 hover:bg-red-500/10 transition-colors disabled:opacity-50" title={selectedData.entries > 0 ? `Cannot delete - ${selectedData.entries} entr${selectedData.entries === 1 ? 'y' : 'ies'} still assigned` : 'Delete location'}>
                <FiTrash2 size={12} />
              </button>
            )}
          </div>
        </div>
        <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
          {[
            ['Devices', overview.devCount, 'text-cyan-400'],
            ['Subnets', overview.subCount, 'text-blue-400'],
            ['Coverage', `${overview.covPct}%`, overview.covPct >= 80 ? 'text-green-400' : 'text-amber-400'],
            ['Critical', overview.critCount, 'text-red-400'],
          ].map(([label, value, color]) => (
            <div key={label} className={`border-l-2 px-2 ${isDarkMode ? 'border-[#333] bg-[#121212]' : 'border-gray-200 bg-gray-50'}`}>
              <div className={`text-sm font-semibold ${color}`}>{value}</div>
              <div className={`text-[10px] ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>{label}</div>
            </div>
          ))}
        </div>
        <div className="mt-3">
          <div className="mb-1 flex items-center justify-between">
            <span className={`text-[10px] font-medium uppercase ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>Created via</span>
            <span className={`text-[10px] ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>Dominant: {dominantOrigin.label}</span>
          </div>
          <div className={`flex h-2 overflow-hidden rounded-sm ${isDarkMode ? 'bg-[#242424]' : 'bg-gray-200'}`} aria-label="Location entry creation sources">
            {Object.entries(overview.originCounts).map(([origin, count]) => {
              const source = ORIGIN_CONFIG[origin] || ORIGIN_CONFIG.legacy
              return <div key={origin} className={`${source.bar} min-w-[2px]`} style={{ width: `${(count / overview.originTotal) * 100}%` }} title={`${source.label}: ${count} of ${overview.originTotal}`} />
            })}
          </div>
          <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1">
            {Object.entries(overview.originCounts).map(([origin, count]) => {
              const source = ORIGIN_CONFIG[origin] || ORIGIN_CONFIG.legacy
              const Icon = source.icon
              return <span key={origin} className={`flex items-center gap-1 text-[10px] ${source.text}`} title={source.label}><Icon size={10} />{source.shortLabel} {count}</span>
            })}
          </div>
        </div>
      </div>

      {subnetDetails.length > 0 ? (
        <div className="flex flex-col gap-2">
          {subnetDetails.map(({ subnet, childCount, coveredCount, covPct }) => (
            <button key={subnet.id} onClick={() => onNavigate({ level: 'subnet', location: selectedLocation, subnet })} className={`w-full text-left px-4 py-3 rounded-lg border transition-all group flex items-center gap-4 ${isDarkMode ? 'bg-[#111] border-[#2a2a2a] hover:border-teal-500/50 hover:bg-[#151515]' : 'bg-white border-gray-200 hover:border-teal-300 hover:shadow-sm'}`}>
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-3 mb-1">
                  <span className={`text-sm font-mono font-semibold ${isDarkMode ? 'text-gray-100' : 'text-gray-800'}`}>{subnet.network}</span>
                  {subnet.system_name && <span className={`text-xs truncate ${isDarkMode ? 'text-gray-400' : 'text-gray-500'}`}>{subnet.system_name}</span>}
                </div>
                <div className="flex items-center gap-3">
                  <span className={`text-xs ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>{childCount} device{childCount !== 1 ? 's' : ''} | {coveredCount} covered</span>
                  <div className="flex items-center gap-2 flex-1 max-w-xs">
                    <div className={`flex-1 h-1.5 rounded-full ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-100'}`}>
                      <div className={`h-1.5 rounded-full transition-all ${covPct >= 80 ? 'bg-green-500' : covPct >= 50 ? 'bg-yellow-500' : covPct > 0 ? 'bg-red-500' : 'bg-gray-600'}`} style={{ width: `${Math.max(covPct, childCount > 0 ? 2 : 0)}%` }} />
                    </div>
                    <span className={`text-xs font-medium ${covPct >= 80 ? 'text-green-400' : covPct >= 50 ? 'text-yellow-400' : covPct > 0 ? 'text-red-400' : isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>{covPct}%</span>
                  </div>
                </div>
                {(subnet.gateway || subnet.dhcp_enabled || subnet.dns_primary) && (
                  <div className="flex items-center gap-2 mt-1 flex-wrap">
                    {subnet.gateway && <span className={`text-[10px] px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#1a1a1a] text-teal-400' : 'bg-teal-50 text-teal-600'}`}>GW {subnet.gateway}</span>}
                    {subnet.dhcp_enabled && <span className={`text-[10px] px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#1a1a1a] text-green-400' : 'bg-green-50 text-green-600'}`}>DHCP</span>}
                    {subnet.dns_primary && <span className={`text-[10px] px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-[#1a1a1a] text-purple-400' : 'bg-purple-50 text-purple-600'}`}>DNS</span>}
                  </div>
                )}
              </div>
              <FiChevronRight size={14} className={`shrink-0 transition-transform group-hover:translate-x-0.5 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`} />
            </button>
          ))}
        </div>
      ) : (
        <div className={`flex flex-col items-center justify-center py-12 ${isDarkMode ? 'text-gray-500' : 'text-gray-400'}`}>
          <FiGlobe size={32} className="mb-3 opacity-30" />
          <p className="text-sm">No subnets in this location</p>
          <p className="text-xs mt-1">Click "Add Subnet" to define a network range</p>
        </div>
      )}
      {(subnetTotal > pageSize || subnetPage > 0) && <div className="flex justify-between mt-3 text-xs">
        <button disabled={subnetPage === 0} onClick={() => onSubnetPageChange(subnetPage - 1)} className="disabled:opacity-40">Previous subnets</button>
        <span>{Math.min(subnetPage * pageSize + 1, subnetTotal)}–{Math.min(subnetTotal, (subnetPage + 1) * pageSize)} of {subnetTotal}</span>
        <button disabled={(subnetPage + 1) * pageSize >= subnetTotal} onClick={() => onSubnetPageChange(subnetPage + 1)} className="disabled:opacity-40">Next subnets</button>
      </div>}
      {overview.standaloneCount > 0 && (
        <button onClick={() => onNavigate({ level: 'location', location: selectedLocation, showOrphans: true })} className={`text-[10px] mt-3 flex items-center gap-1.5 group transition-colors ${isDarkMode ? 'text-amber-500/80 hover:text-amber-400' : 'text-amber-600 hover:text-amber-700'}`}>
          <span className={`inline-flex items-center justify-center w-4 h-4 rounded-full text-[9px] font-bold ${isDarkMode ? 'bg-amber-500/20 text-amber-400' : 'bg-amber-100 text-amber-700'}`}>{overview.standaloneCount}</span>
          <span className="group-hover:underline">standalone device{overview.standaloneCount !== 1 ? 's' : ''} not assigned to a subnet</span>
          <FiChevronRight size={10} className="opacity-0 group-hover:opacity-100 transition-opacity" />
        </button>
      )}
    </div>
  )
}