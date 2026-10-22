import { FiAlertTriangle } from 'react-icons/fi'
import Modal from '../common/Modal'

const SITE_TYPES = ['office', 'datacenter', 'remote', 'lab', 'field', 'other']

export default function IPAMLocationModals({
  isDarkMode,
  selectedLocation,
  selectedDbLocation,
  addLocation,
  editLocation,
  addSubnet,
}) {
  const inputClass = `w-full px-3 py-2 rounded-lg border text-sm outline-none transition-colors ${
    isDarkMode ? 'bg-[#1a1a1a] border-[#333] text-white placeholder-gray-600 focus:border-teal-500' : 'bg-white border-gray-300 text-gray-900 placeholder-gray-400 focus:border-teal-500'
  }`
  const labelClass = `block text-xs font-medium mb-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`

  return (
    <>
      <Modal isOpen={addLocation.isOpen} onClose={addLocation.onClose} title="New Location" size="md">
        <form onSubmit={addLocation.onSubmit} className="space-y-3">
          <div>
            <label className={labelClass}>Name *</label>
            <input className={inputClass} value={addLocation.values.name} onChange={event => addLocation.onChange('name', event.target.value)} placeholder="e.g. BLDG 1549" autoFocus required />
          </div>
          <div>
            <label className={labelClass}>Description</label>
            <input className={inputClass} value={addLocation.values.description} onChange={event => addLocation.onChange('description', event.target.value)} placeholder="Optional description" />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className={labelClass}>Site Type</label>
              <select className={inputClass} value={addLocation.values.siteType} onChange={event => addLocation.onChange('siteType', event.target.value)}>
                {SITE_TYPES.map(siteType => <option key={siteType} value={siteType}>{siteType.charAt(0).toUpperCase() + siteType.slice(1)}</option>)}
              </select>
            </div>
            <div>
              <label className={labelClass}>Contact</label>
              <input className={inputClass} value={addLocation.values.contact} onChange={event => addLocation.onChange('contact', event.target.value)} placeholder="POC name" />
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={addLocation.onClose} className={`px-4 py-2 rounded-lg text-sm ${isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-600 hover:bg-gray-100'}`}>Cancel</button>
            <button type="submit" disabled={addLocation.isPending} className="px-4 py-2 rounded-lg text-sm font-medium bg-teal-600 text-white hover:bg-teal-700 disabled:opacity-50">
              {addLocation.isPending ? 'Creating...' : 'Create Location'}
            </button>
          </div>
        </form>
      </Modal>

      <Modal isOpen={editLocation.isOpen && Boolean(selectedDbLocation)} onClose={editLocation.onClose} title="Edit Location" size="md">
        {selectedDbLocation && (
          <form onSubmit={editLocation.onSubmit} className="space-y-3">
            {editLocation.values.name.trim() !== (selectedDbLocation.name || '') && (
              <div className={`flex items-start gap-2 p-2.5 rounded-lg border text-xs ${isDarkMode ? 'bg-yellow-500/10 border-yellow-500/30 text-yellow-300' : 'bg-yellow-50 border-yellow-300 text-yellow-800'}`}>
                <FiAlertTriangle size={14} className="flex-shrink-0 mt-0.5" />
                <span>Renaming will rewrite the <strong>network_location</strong> on every entry currently assigned to "{selectedDbLocation.name}".</span>
              </div>
            )}
            <div>
              <label className={labelClass}>Name *</label>
              <input className={inputClass} value={editLocation.values.name} onChange={event => editLocation.onChange('name', event.target.value)} autoFocus required />
            </div>
            <div>
              <label className={labelClass}>Description</label>
              <input className={inputClass} value={editLocation.values.description} onChange={event => editLocation.onChange('description', event.target.value)} placeholder="Optional description" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className={labelClass}>Site Type</label>
                <select className={inputClass} value={editLocation.values.siteType} onChange={event => editLocation.onChange('siteType', event.target.value)}>
                  {SITE_TYPES.map(siteType => <option key={siteType} value={siteType}>{siteType.charAt(0).toUpperCase() + siteType.slice(1)}</option>)}
                </select>
              </div>
              <div>
                <label className={labelClass}>Contact</label>
                <input className={inputClass} value={editLocation.values.contact} onChange={event => editLocation.onChange('contact', event.target.value)} placeholder="POC name" />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={editLocation.onClose} className={`px-4 py-2 rounded-lg text-sm ${isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-600 hover:bg-gray-100'}`}>Cancel</button>
              <button type="submit" disabled={editLocation.isPending} className="px-4 py-2 rounded-lg text-sm font-medium bg-teal-600 text-white hover:bg-teal-700 disabled:opacity-50">
                {editLocation.isPending ? 'Saving...' : 'Save Changes'}
              </button>
            </div>
          </form>
        )}
      </Modal>

      <Modal isOpen={addSubnet.isOpen && Boolean(selectedLocation)} onClose={addSubnet.onClose} title="Add Subnet" subtitle={selectedLocation ? `to ${selectedLocation}` : null} size="md">
        <form onSubmit={addSubnet.onSubmit} className="space-y-3">
          <div>
            <label className={labelClass}>CIDR Network *</label>
            <input className={inputClass} value={addSubnet.values.cidr} onChange={event => addSubnet.onChange('cidr', event.target.value)} placeholder="e.g. 10.0.1.0/24" autoFocus required />
          </div>
          <div>
            <label className={labelClass}>Subnet Name</label>
            <input className={inputClass} value={addSubnet.values.name} onChange={event => addSubnet.onChange('name', event.target.value)} placeholder="e.g. Server Subnet" />
          </div>
          <div>
            <label className={labelClass}>VLAN</label>
            <input type="number" className={inputClass} value={addSubnet.values.vlan} onChange={event => addSubnet.onChange('vlan', event.target.value)} placeholder="e.g. 100" min="1" max="4094" />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={addSubnet.onClose} className={`px-4 py-2 rounded-lg text-sm ${isDarkMode ? 'text-gray-400 hover:bg-[#2a2a2a]' : 'text-gray-600 hover:bg-gray-100'}`}>Cancel</button>
            <button type="submit" disabled={addSubnet.isPending} className="px-4 py-2 rounded-lg text-sm font-medium bg-teal-600 text-white hover:bg-teal-700 disabled:opacity-50">
              {addSubnet.isPending ? 'Adding...' : 'Add Subnet'}
            </button>
          </div>
        </form>
      </Modal>
    </>
  )
}