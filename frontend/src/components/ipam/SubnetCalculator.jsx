import { useState, useMemo } from 'react'
import { FiX, FiCopy, FiCheck, FiAlertTriangle } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { 
  calculateSubnet, 
  isValidCIDR, 
  isValidIP,
  generateIPRange,
  generateSubnetIPs,
  detectIPConflicts,
  parseIPInput
} from '../../utils/ipam'

export default function SubnetCalculator({ isOpen, onClose, existingEntries = [] }) {
  const { isDarkMode } = useTheme()
  const [input, setInput] = useState('')
  const [copied, setCopied] = useState(null)
  const [generatedIPs, setGeneratedIPs] = useState(null)
  const [rangeStart, setRangeStart] = useState('')
  const [rangeEnd, setRangeEnd] = useState('')
  const [activeTab, setActiveTab] = useState('calculator')

  const subnetInfo = useMemo(() => {
    if (!input) return null
    const parsed = parseIPInput(input)
    if (parsed.error) return { error: parsed.error }
    if (parsed.type === 'cidr') {
      return calculateSubnet(parsed.value)
    }
    return { error: 'Enter a valid CIDR notation (e.g., 192.168.1.0/24)' }
  }, [input])

  const conflicts = useMemo(() => {
    if (!input || !isValidCIDR(input)) return []
    return detectIPConflicts(existingEntries, input)
  }, [input, existingEntries])

  const handleCopy = (text, field) => {
    navigator.clipboard.writeText(text)
    setCopied(field)
    setTimeout(() => setCopied(null), 2000)
  }

  const handleGenerateFromCIDR = () => {
    if (!input || !isValidCIDR(input)) return
    const result = generateSubnetIPs(input, 1000)
    setGeneratedIPs(result)
  }

  const handleGenerateFromRange = () => {
    if (!rangeStart || !rangeEnd) return
    const result = generateIPRange(rangeStart, rangeEnd, 1000)
    setGeneratedIPs(result)
  }

  const copyAllIPs = () => {
    if (!generatedIPs?.ips) return
    navigator.clipboard.writeText(generatedIPs.ips.join('\n'))
    setCopied('all-ips')
    setTimeout(() => setCopied(null), 2000)
  }

  if (!isOpen) return null

  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50">
      <div className="bg-white dark:bg-gray-800 rounded-lg shadow-xl w-full max-w-2xl max-h-[90vh] overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-gray-200 dark:border-gray-700">
          <h2 className="text-xl font-semibold text-gray-900 dark:text-gray-100">
            Subnet Calculator
          </h2>
          <button
            onClick={onClose}
            className="p-2 text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200"
          >
            <FiX size={20} />
          </button>
        </div>

        {/* Tabs */}
        <div className="flex border-b border-gray-200 dark:border-gray-700">
          <button
            onClick={() => setActiveTab('calculator')}
            className={`px-6 py-3 text-sm font-medium ${
              activeTab === 'calculator'
                ? 'text-blue-600 border-b-2 border-blue-600'
                : 'text-gray-500 hover:text-gray-700 dark:text-gray-400'
            }`}
          >
            Calculator
          </button>
          <button
            onClick={() => setActiveTab('generator')}
            className={`px-6 py-3 text-sm font-medium ${
              activeTab === 'generator'
                ? 'text-blue-600 border-b-2 border-blue-600'
                : 'text-gray-500 hover:text-gray-700 dark:text-gray-400'
            }`}
          >
            IP Generator
          </button>
          <button
            onClick={() => setActiveTab('conflicts')}
            className={`px-6 py-3 text-sm font-medium ${
              activeTab === 'conflicts'
                ? 'text-blue-600 border-b-2 border-blue-600'
                : 'text-gray-500 hover:text-gray-700 dark:text-gray-400'
            }`}
          >
            Conflict Check
            {conflicts.length > 0 && (
              <span className="ml-2 px-2 py-0.5 text-xs rounded-full bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200">
                {conflicts.length}
              </span>
            )}
          </button>
        </div>

        {/* Content */}
        <div className="p-6 overflow-y-auto max-h-[calc(90vh-180px)]">
          {activeTab === 'calculator' && (
            <div className="space-y-6">
              {/* Input */}
              <div>
                <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">
                  Enter CIDR Notation
                </label>
                <input
                  type="text"
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder="e.g., 192.168.1.0/24"
                  className="w-full px-4 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100 focus:ring-2 focus:ring-blue-500"
                />
              </div>

              {/* Results */}
              {subnetInfo && !subnetInfo.error && (
                <div className="grid grid-cols-2 gap-4">
                  <InfoRow 
                    label="Network Address" 
                    value={subnetInfo.networkAddress} 
                    onCopy={() => handleCopy(subnetInfo.networkAddress, 'network')}
                    copied={copied === 'network'}
                  />
                  <InfoRow 
                    label="Broadcast Address" 
                    value={subnetInfo.broadcastAddress}
                    onCopy={() => handleCopy(subnetInfo.broadcastAddress, 'broadcast')}
                    copied={copied === 'broadcast'}
                  />
                  <InfoRow 
                    label="Subnet Mask" 
                    value={subnetInfo.subnetMask}
                    onCopy={() => handleCopy(subnetInfo.subnetMask, 'mask')}
                    copied={copied === 'mask'}
                  />
                  <InfoRow 
                    label="Wildcard Mask" 
                    value={subnetInfo.wildcardMask}
                    onCopy={() => handleCopy(subnetInfo.wildcardMask, 'wildcard')}
                    copied={copied === 'wildcard'}
                  />
                  <InfoRow 
                    label="First Usable Host" 
                    value={subnetInfo.firstUsableHost}
                    onCopy={() => handleCopy(subnetInfo.firstUsableHost, 'first')}
                    copied={copied === 'first'}
                  />
                  <InfoRow 
                    label="Last Usable Host" 
                    value={subnetInfo.lastUsableHost}
                    onCopy={() => handleCopy(subnetInfo.lastUsableHost, 'last')}
                    copied={copied === 'last'}
                  />
                  <InfoRow label="Total Hosts" value={subnetInfo.totalHosts.toLocaleString()} />
                  <InfoRow label="Usable Hosts" value={subnetInfo.usableHosts.toLocaleString()} />
                  <InfoRow label="IP Class" value={`Class ${subnetInfo.ipClass}`} />
                  <InfoRow 
                    label="Network Type" 
                    value={subnetInfo.isPrivate ? 'Private' : 'Public'}
                    valueClass={subnetInfo.isPrivate ? 'text-green-600' : 'text-blue-600'}
                  />
                </div>
              )}

              {subnetInfo?.error && (
                <div className="p-4 bg-red-50 dark:bg-red-900/20 text-red-700 dark:text-red-300 rounded-lg">
                  {subnetInfo.error}
                </div>
              )}
            </div>
          )}

          {activeTab === 'generator' && (
            <div className="space-y-6">
              {/* From CIDR */}
              <div className="space-y-3">
                <h3 className="text-sm font-medium text-gray-700 dark:text-gray-300">
                  Generate from Subnet
                </h3>
                <div className="flex gap-3">
                  <input
                    type="text"
                    value={input}
                    onChange={(e) => setInput(e.target.value)}
                    placeholder="e.g., 192.168.1.0/24"
                    className="flex-1 px-4 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100"
                  />
                  <button
                    onClick={handleGenerateFromCIDR}
                    disabled={!isValidCIDR(input)}
                    className="px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    Generate
                  </button>
                </div>
              </div>

              <div className="flex items-center gap-4">
                <div className="flex-1 h-px bg-gray-200 dark:bg-gray-700" />
                <span className="text-sm text-gray-500">OR</span>
                <div className="flex-1 h-px bg-gray-200 dark:bg-gray-700" />
              </div>

              {/* From Range */}
              <div className="space-y-3">
                <h3 className="text-sm font-medium text-gray-700 dark:text-gray-300">
                  Generate from Range
                </h3>
                <div className="flex gap-3">
                  <input
                    type="text"
                    value={rangeStart}
                    onChange={(e) => setRangeStart(e.target.value)}
                    placeholder="Start IP"
                    className="flex-1 px-4 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100"
                  />
                  <span className="self-center text-gray-500">to</span>
                  <input
                    type="text"
                    value={rangeEnd}
                    onChange={(e) => setRangeEnd(e.target.value)}
                    placeholder="End IP"
                    className="flex-1 px-4 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100"
                  />
                  <button
                    onClick={handleGenerateFromRange}
                    disabled={!isValidIP(rangeStart) || !isValidIP(rangeEnd)}
                    className="px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    Generate
                  </button>
                </div>
              </div>

              {/* Generated IPs */}
              {generatedIPs && (
                <div className="space-y-3">
                  {generatedIPs.error ? (
                    <div className="p-4 bg-red-50 dark:bg-red-900/20 text-red-700 dark:text-red-300 rounded-lg">
                      {generatedIPs.error}
                    </div>
                  ) : (
                    <>
                      <div className="flex items-center justify-between">
                        <span className="text-sm text-gray-600 dark:text-gray-400">
                          Generated {generatedIPs.count} IPs
                        </span>
                        <button
                          onClick={copyAllIPs}
                          className="flex items-center gap-2 px-3 py-1.5 text-sm bg-gray-100 dark:bg-gray-700 rounded-lg hover:bg-gray-200 dark:hover:bg-gray-600"
                        >
                          {copied === 'all-ips' ? <FiCheck className="text-green-500" /> : <FiCopy />}
                          Copy All
                        </button>
                      </div>
                      <div className="max-h-48 overflow-y-auto bg-gray-50 dark:bg-gray-900 rounded-lg p-3 font-mono text-sm">
                        {generatedIPs.ips.slice(0, 100).map((ip, i) => (
                          <div key={i} className="text-gray-700 dark:text-gray-300">{ip}</div>
                        ))}
                        {generatedIPs.count > 100 && (
                          <div className="text-gray-500 mt-2">
                            ... and {generatedIPs.count - 100} more
                          </div>
                        )}
                      </div>
                    </>
                  )}
                </div>
              )}
            </div>
          )}

          {activeTab === 'conflicts' && (
            <div className="space-y-6">
              <div>
                <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-2">
                  Check Network for Conflicts
                </label>
                <input
                  type="text"
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder="e.g., 192.168.1.0/24 or 192.168.1.100"
                  className="w-full px-4 py-2 border border-gray-300 dark:border-gray-600 rounded-lg bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100"
                />
              </div>

              {conflicts.length > 0 ? (
                <div className="space-y-3">
                  <div className="flex items-center gap-2 text-amber-600 dark:text-amber-400">
                    <FiAlertTriangle />
                    <span className="font-medium">Found {conflicts.length} potential conflict(s)</span>
                  </div>
                  {conflicts.map((conflict, i) => (
                    <div 
                      key={i}
                      className="p-4 bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800 rounded-lg"
                    >
                      <div className="font-medium text-amber-800 dark:text-amber-200 mb-2">
                        {conflict.message}
                      </div>
                      <div className="text-sm text-amber-700 dark:text-amber-300 space-y-1">
                        <div>Entry 1: {conflict.entry1.network} {conflict.entry1.system_name && `(${conflict.entry1.system_name})`}</div>
                        <div>Entry 2: {conflict.entry2.network} {conflict.entry2.system_name && `(${conflict.entry2.system_name})`}</div>
                      </div>
                    </div>
                  ))}
                </div>
              ) : input ? (
                <div className="flex items-center gap-2 text-green-600 dark:text-green-400">
                  <FiCheck />
                  <span>No conflicts detected with existing entries</span>
                </div>
              ) : (
                <div className="text-gray-500 dark:text-gray-400">
                  Enter a network or IP to check for conflicts against {existingEntries.length} existing entries
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

function InfoRow({ label, value, onCopy, copied, valueClass = '' }) {
  return (
    <div className="bg-gray-50 dark:bg-gray-700/50 rounded-lg p-3">
      <div className="text-xs text-gray-500 dark:text-gray-400 mb-1">{label}</div>
      <div className="flex items-center justify-between">
        <span className={`font-mono text-sm ${valueClass || 'text-gray-900 dark:text-gray-100'}`}>
          {value}
        </span>
        {onCopy && (
          <button
            onClick={onCopy}
            className="p-1 text-gray-400 hover:text-gray-600 dark:hover:text-gray-200"
          >
            {copied ? <FiCheck className="text-green-500" size={14} /> : <FiCopy size={14} />}
          </button>
        )}
      </div>
    </div>
  )
}
