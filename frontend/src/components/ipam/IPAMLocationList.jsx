import { FiPlus } from 'react-icons/fi'

export default function IPAMLocationList({
  locations,
  locationSearch,
  selectedLocation,
  isDarkMode,
  onLocationSearchChange,
  onLocationSelect,
  onAddLocation,
  page, total, pageSize, onPageChange, isError,
}) {
  return (
    <div className={`w-72 shrink-0 border-r flex flex-col ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-200'}`}>
      <div className={`p-3 border-b ${isDarkMode ? 'border-[#2a2a2a] bg-[#121212]' : 'border-gray-200 bg-gray-50'}`}>
        <div className="flex items-center gap-2">
          <input
            type="text"
            value={locationSearch}
            onChange={event => onLocationSearchChange(event.target.value)}
            placeholder="Search location..."
            className={`min-w-0 flex-1 px-2.5 py-2 rounded-lg border text-xs outline-none ${
              isDarkMode
                ? 'bg-[#1a1a1a] border-[#3a3a3a] text-white placeholder-gray-500 focus:border-teal-500'
                : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400 focus:border-teal-500'
            }`}
          />
          <button
            type="button"
            onClick={onAddLocation}
            className="shrink-0 rounded-lg bg-teal-500 px-2 py-2 text-white hover:bg-teal-400"
            title="Add location"
            aria-label="Add location"
          >
            <FiPlus size={14} />
          </button>
        </div>
      </div>
      <div className="flex-1 overflow-y-auto min-h-0">
        {isError ? <p role="alert" className="p-3 text-xs text-red-500">Could not load locations.</p> : locations.length === 0 ? (
          <div className={`px-4 py-6 text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
            {locationSearch ? `No locations match "${locationSearch}"` : 'No locations yet. Add a location to get started.'}
          </div>
        ) : locations.map(location => {
          const overview = {
            devCount: location.devices,
            subCount: location.subnets,
            standaloneCount: location.standalone,
            covPct: location.devices ? Math.round(100 * location.covered_devices / location.devices) : 0,
          }
          const isSelected = location.name === selectedLocation
          const isEmpty = location.entries === 0

          return (
            <button
              key={location.name}
              onClick={() => onLocationSelect(location.name)}
              className={`w-full text-left px-4 py-3 border-b transition-colors ${
                isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'
              } ${isSelected
                ? isDarkMode ? 'bg-teal-500/10 border-l-2 border-l-teal-500' : 'bg-teal-50 border-l-2 border-l-teal-500'
                : isDarkMode ? 'hover:bg-[#1a1a1a]' : 'hover:bg-gray-50'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className={`text-sm font-medium truncate pr-2 ${
                  isSelected ? (isDarkMode ? 'text-teal-400' : 'text-teal-700') : (isDarkMode ? 'text-gray-200' : 'text-gray-800')
                }`}>{location.name}</span>
                {isEmpty
                  ? <span className={`text-[10px] px-1.5 py-0.5 rounded ${isDarkMode ? 'bg-yellow-500/15 text-yellow-500' : 'bg-yellow-100 text-yellow-700'}`}>Empty</span>
                  : <span className={`text-xs shrink-0 ${isDarkMode ? 'text-gray-400' : 'text-gray-400'}`}>{overview.devCount}</span>
                }
              </div>
              <div className="flex items-center justify-between p-2 text-xs">
                <button disabled={page === 0} onClick={() => onPageChange(page - 1)} className="disabled:opacity-40">Previous</button>
                <span>{total ? `${page * pageSize + 1}–${Math.min(total, (page + 1) * pageSize)} of ${total}` : '0 locations'}</span>
                <button disabled={(page + 1) * pageSize >= total} onClick={() => onPageChange(page + 1)} className="disabled:opacity-40">Next</button>
              </div>
              {!isEmpty && (
                <div className="flex items-center gap-2 mt-1">
                  <div className={`flex-1 h-1 rounded-full ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-100'}`}>
                    <div className={`h-1 rounded-full ${overview.covPct >= 80 ? 'bg-green-500' : overview.covPct >= 50 ? 'bg-yellow-500' : 'bg-red-500'}`} style={{ width: `${overview.covPct}%` }} />
                  </div>
                  <span className={`text-[10px] ${isDarkMode ? 'text-gray-400' : 'text-gray-400'}`}>{overview.subCount}s</span>
                  {overview.standaloneCount > 0 && (
                    <span className={`text-[10px] px-1 py-0 rounded ${isDarkMode ? 'bg-amber-500/15 text-amber-500' : 'bg-amber-100 text-amber-700'}`}>{overview.standaloneCount}?</span>
                  )}
                </div>
              )}
              {location.site_type && location.site_type !== 'office' && (
                <span className={`text-[10px] mt-0.5 inline-block ${isDarkMode ? 'text-gray-400' : 'text-gray-400'}`}>{location.site_type}</span>
              )}
            </button>
          )
        })}
      </div>
    </div>
  )
}