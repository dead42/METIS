export const NETWORK_DEVICE_TYPES = new Set(['Router', 'Switch', 'Firewall'])

export const DEVICE_TYPES = ['Server', 'Client', 'Router', 'Switch', 'Firewall', 'Access Point', 'Printer', 'Mobile Device']
export const OS_TYPES = ['Windows', 'Linux', 'MacOS', 'Palo Alto', 'Cisco', 'Vsphere', 'Other']
// OS choices shown when the device is a network device (Router/Switch/Firewall).
// Backend VALID_OS_TYPES accepts all of these.
// E5: Added 'Cisco' so generic Cisco devices imported without specific IOS variant still display correctly.
export const NETWORK_OS_TYPES = ['Cisco', 'Cisco IOS', 'Cisco IOS-XE', 'Cisco NX-OS', 'Junos', 'Arista EOS', 'Palo Alto', 'FortiOS', 'Other']
export const CRITICALITY_OPTIONS = ['critical', 'high', 'medium', 'low']
export const SECURITY_ZONE_OPTIONS = ['internal', 'dmz', 'management', 'guest', 'external', 'restricted']
export const MAC_REGEX = /^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$/
export const validateVLAN = (v) => { const n = parseInt(v, 10); return !isNaN(n) && n >= 1 && n <= 4094 }
export const validateMAC = (v) => !v || MAC_REGEX.test(v)

export const CRITICALITY_COLORS = {
  critical: { bg: 'bg-red-500/20', text: 'text-red-400', border: 'border-red-500/30', bar: 'bg-red-500', dot: 'bg-red-500' },
  high:     { bg: 'bg-orange-500/20', text: 'text-orange-400', border: 'border-orange-500/30', bar: 'bg-orange-500', dot: 'bg-orange-500' },
  medium:   { bg: 'bg-yellow-500/20', text: 'text-yellow-400', border: 'border-yellow-500/30', bar: 'bg-yellow-500', dot: 'bg-yellow-500' },
  low:      { bg: 'bg-green-500/20', text: 'text-green-400', border: 'border-green-500/30', bar: 'bg-green-500', dot: 'bg-green-500' },
}

export const CoverageDots = ({ entry, isDarkMode, isSubnet = false, dotSize = 'text-sm' }) => {
  if (isSubnet || entry.isSubnet) return <span className={`text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-400'}`} title="Subnets aggregate child IPs and don't have agent coverage of their own">—</span>
  const isNetDev = NETWORK_DEVICE_TYPES.has(entry.device_type)
  const agents = isNetDev
    ? [
        { key: 'has_vuln_scan', label: 'Vuln Scan', color: 'text-purple-400' },
        { key: 'has_ktc', label: 'KTC', color: 'text-cyan-400' },
      ]
    : [
        { key: 'has_elastic', label: 'Elastic', color: 'text-teal-400' },
        { key: 'has_hx', label: 'HX', color: 'text-blue-400' },
        { key: 'has_sysmon', label: 'Sysmon', color: 'text-amber-400' },
        { key: 'has_vuln_scan', label: 'Vuln Scan', color: 'text-purple-400' },
        { key: 'has_ktc', label: 'KTC', color: 'text-cyan-400' },
      ]
  const tooltip = agents.map(a => `${a.label}: ${entry[a.key] ? '✓' : '✗'}`).join(' | ')
  return (
    <div className="flex items-center gap-1" title={tooltip}>
      {agents.map(a => (
        <span key={a.key} className={`${dotSize} leading-none ${entry[a.key] ? a.color : isDarkMode ? 'text-gray-700' : 'text-gray-300'}`}>●</span>
      ))}
    </div>
  )
}
