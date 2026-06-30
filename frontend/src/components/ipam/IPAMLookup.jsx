import { useState, useEffect, useRef } from 'react'
import { FiServer, FiInfo, FiGlobe } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { getIPAMEntries, lookupIPsInIPAM, lookupIPInIPAM } from '../../api/client'
import { useQuery } from '@tanstack/react-query'

/**
 * IPAMLookup - Real-time IP address lookup component
 * Detects IP addresses in text and shows IPAM data inline
 */
function IPAMLookup({ text, onSelect, position = 'bottom' }) {
  const { isDarkMode } = useTheme()
  const [matches, setMatches] = useState([])
  const [showPopup, setShowPopup] = useState(false)
  
  // Format IPAM entry data for insertion
  const formatEntryData = (entry) => {
    const parts = []
    if (entry.network) parts.push(`IP: ${entry.network}`)
    if (entry.system_name) parts.push(`System: ${entry.system_name}`)
    if (entry.vlan) parts.push(`VLAN: ${entry.vlan}`)
    if (entry.device_type) parts.push(`Type: ${entry.device_type}`)
    if (entry.os) parts.push(`OS: ${entry.os}`)
    if (entry.description) parts.push(`Description: ${entry.description}`)
    return parts.join(' | ')
  }
  
  const handleSelectEntry = (entry) => {
    if (onSelect) {
      onSelect(formatEntryData(entry))
    }
  }
  
  // Fetch IPAM entries
  const { data: ipamEntries = [] } = useQuery({
    queryKey: ['ipam'],
    queryFn: getIPAMEntries,
    staleTime: 60000, // Cache for 1 minute
  })

  // D4: Debounce ref for lookup
  const lookupTimeoutRef = useRef(null)

  useEffect(() => {
    if (!text || !ipamEntries.length) {
      setMatches([])
      setShowPopup(false)
      return
    }

    // D4: Debounce lookup to avoid firing on every text change
    if (lookupTimeoutRef.current) {
      clearTimeout(lookupTimeoutRef.current)
    }

    let cancelled = false

    lookupTimeoutRef.current = setTimeout(async () => {
    const doLookup = async () => {
      // IP address regex patterns
      const ipv4Pattern = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g
      const cidrPattern = /\b(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2}\b/g
      
      const cidrMatches = text.match(cidrPattern) || []
      const ipMatches = text.match(ipv4Pattern) || []
      
      // Combine and deduplicate
      const allIPs = [...new Set([...cidrMatches, ...ipMatches])]
      
      // Client-side matching (substring)
      const foundIPs = []
      const matchedEntryIds = new Set()
      
      allIPs.forEach(ip => {
        const matchingEntries = ipamEntries.filter(entry => {
          const network = entry.network?.toLowerCase() || ''
          return network.includes(ip.toLowerCase()) || ip.toLowerCase().includes(network)
        })
        
        if (matchingEntries.length > 0) {
          matchingEntries.forEach(e => matchedEntryIds.add(`${ip}-${e.id}`))
          foundIPs.push({
            ip,
            entries: matchingEntries
          })
        }
      })

      // Server-side subnet/CIDR matching for plain IPs
      const plainIPs = allIPs.filter(ip => !ip.includes('/'))
      if (plainIPs.length > 0) {
        try {
          const subnetResults = await lookupIPsInIPAM(plainIPs)
          if (!cancelled && subnetResults?.results) {
            Object.entries(subnetResults.results).forEach(([ip, entries]) => {
              const newEntries = entries.filter(e => !matchedEntryIds.has(`${ip}-${e.id}`))
              if (newEntries.length > 0) {
                // Mark subnet matches
                const markedEntries = newEntries.map(e => ({
                  ...e,
                  _subnetMatch: true,
                  _matchedNetwork: e.matched_network || e.network
                }))
                // Find existing ip group or create new one
                const existing = foundIPs.find(f => f.ip === ip)
                if (existing) {
                  existing.entries.push(...markedEntries)
                } else {
                  foundIPs.push({ ip, entries: markedEntries })
                }
              }
            })
          }
        } catch (err) {
        }
      }

      if (!cancelled) {
        setMatches(foundIPs)
        setShowPopup(foundIPs.length > 0)
      }
    }

    doLookup()
    }, 300) // D4: 300ms debounce

    return () => {
      cancelled = true
      if (lookupTimeoutRef.current) {
        clearTimeout(lookupTimeoutRef.current)
      }
    }
  }, [text, ipamEntries])

  if (!showPopup || matches.length === 0) {
    return null
  }

  return (
    <div className={`mt-2 p-3 rounded-lg border ${
      isDarkMode 
        ? 'bg-[#1a1a1a] border-cyan-900/50 shadow-lg' 
        : 'bg-cyan-50 border-cyan-200 shadow-md'
    }`}>
      <div className="flex items-center gap-2 mb-2">
        <FiServer className={`${isDarkMode ? 'text-cyan-400' : 'text-cyan-600'}`} size={16} />
        <span className={`text-xs font-semibold ${
          isDarkMode ? 'text-cyan-400' : 'text-cyan-700'
        }`}>
          IPAM Matches Found
        </span>
      </div>
      
      <div className="space-y-2">
        {matches.map((match, idx) => (
          <div key={idx} className="space-y-1">
            <div className={`text-xs font-medium ${
              isDarkMode ? 'text-cyan-300' : 'text-cyan-800'
            }`}>
              {match.ip}
            </div>
            {match.entries.slice(0, 3).map((entry, entryIdx) => (
              <div 
                key={entry.id}
                onClick={() => handleSelectEntry(entry)}
                className={`pl-3 py-1.5 rounded text-xs border-l-2 cursor-pointer transition-all ${
                  isDarkMode 
                    ? 'bg-[#0a0a0a] border-cyan-600/50 hover:bg-[#1a1a1a] hover:border-cyan-500' 
                    : 'bg-white border-cyan-300 hover:bg-cyan-50 hover:border-cyan-400'
                }`}
              >
                <div className="flex items-center gap-2 flex-wrap">
                  <span className={`font-medium ${
                    isDarkMode ? 'text-white' : 'text-gray-900'
                  }`}>
                    {entry.network}
                  </span>
                  {entry._subnetMatch && (
                    <span className={`flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-medium ${
                      isDarkMode ? 'bg-emerald-900/30 text-emerald-400' : 'bg-emerald-100 text-emerald-700'
                    }`}>
                      <FiGlobe size={10} />
                      Subnet Match
                    </span>
                  )}
                  {entry.system_name && (
                    <span className={`px-1.5 py-0.5 rounded ${
                      isDarkMode ? 'bg-[#2a2a2a] text-gray-300' : 'bg-gray-100 text-gray-700'
                    }`}>
                      {entry.system_name}
                    </span>
                  )}
                  {entry.vlan && (
                    <span className={`px-1.5 py-0.5 rounded ${
                      isDarkMode ? 'bg-blue-900/30 text-blue-400' : 'bg-blue-100 text-blue-800'
                    }`}>
                      VLAN {entry.vlan}
                    </span>
                  )}
                </div>
                <div className={`mt-1 flex items-center gap-2 ${
                  isDarkMode ? 'text-gray-400' : 'text-gray-600'
                }`}>
                  {entry.device_type && <span>{entry.device_type}</span>}
                  {entry.os && <span>• {entry.os}</span>}
                </div>
                {entry.description && (
                  <div className={`mt-1 ${
                    isDarkMode ? 'text-gray-500' : 'text-gray-500'
                  }`}>
                    {entry.description}
                  </div>
                )}
                <div className={`mt-1 text-[10px] italic ${
                  isDarkMode ? 'text-cyan-600' : 'text-cyan-600'
                }`}>
                  Click to insert
                </div>
              </div>
            ))}
            {match.entries.length > 3 && (
              <div className={`text-xs pl-3 ${
                isDarkMode ? 'text-gray-500' : 'text-gray-600'
              }`}>
                +{match.entries.length - 3} more...
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}

/**
 * Inline IP lookup for text inputs
 */
export function InlineIPLookup({ value, className = '' }) {
  const { isDarkMode } = useTheme()
  const [showTooltip, setShowTooltip] = useState(false)
  const [ipamMatch, setIpamMatch] = useState(null)
  const timeoutRef = useRef(null)
  
  const { data: ipamEntries = [] } = useQuery({
    queryKey: ['ipam'],
    queryFn: getIPAMEntries,
    staleTime: 60000,
  })

  useEffect(() => {
    if (timeoutRef.current) {
      clearTimeout(timeoutRef.current)
    }

    if (!value) {
      setIpamMatch(null)
      setShowTooltip(false)
      return
    }

    // Debounce lookup
    timeoutRef.current = setTimeout(async () => {
      const ipv4Pattern = /\b(?:\d{1,3}\.){3}\d{1,3}\b/
      const match = value.match(ipv4Pattern)
      
      if (match && ipamEntries.length > 0) {
        const ip = match[0]
        // Client-side check first
        const entry = ipamEntries.find(e => 
          e.network?.toLowerCase().includes(ip.toLowerCase())
        )
        
        if (entry) {
          setIpamMatch(entry)
          setShowTooltip(true)
        } else {
          // Try server-side subnet matching
          try {
            const result = await lookupIPInIPAM(ip)
            if (result?.matches?.length > 0) {
              const subnetEntry = { ...result.matches[0], _subnetMatch: true }
              setIpamMatch(subnetEntry)
              setShowTooltip(true)
            } else {
              setIpamMatch(null)
              setShowTooltip(false)
            }
          } catch {
            setIpamMatch(null)
            setShowTooltip(false)
          }
        }
      } else {
        setIpamMatch(null)
        setShowTooltip(false)
      }
    }, 300)

    return () => {
      if (timeoutRef.current) {
        clearTimeout(timeoutRef.current)
      }
    }
  }, [value, ipamEntries])

  if (!showTooltip || !ipamMatch) {
    return null
  }

  return (
    <div className={`absolute z-10 mt-1 p-2 rounded-md shadow-lg border text-xs ${
      isDarkMode 
        ? 'bg-[#1a1a1a] border-cyan-900/50' 
        : 'bg-white border-cyan-300'
    } ${className}`}>
      <div className="flex items-center gap-2 mb-1">
        {ipamMatch._subnetMatch ? (
          <FiGlobe className="text-emerald-500" size={12} />
        ) : (
          <FiInfo className="text-cyan-500" size={12} />
        )}
        <span className={`font-semibold ${
          isDarkMode 
            ? (ipamMatch._subnetMatch ? 'text-emerald-400' : 'text-cyan-400') 
            : (ipamMatch._subnetMatch ? 'text-emerald-700' : 'text-cyan-700')
        }`}>
          {ipamMatch._subnetMatch ? 'IPAM Subnet Match' : 'IPAM Info'}
        </span>
      </div>
      <div className={`${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
        <div className="font-medium">{ipamMatch.network}</div>
        {ipamMatch.system_name && (
          <div className={isDarkMode ? 'text-gray-400' : 'text-gray-600'}>
            {ipamMatch.system_name}
          </div>
        )}
        <div className="flex gap-2 mt-1">
          {ipamMatch.device_type && (
            <span className={`px-1.5 py-0.5 rounded ${
              isDarkMode ? 'bg-[#2a2a2a] text-gray-400' : 'bg-gray-100 text-gray-600'
            }`}>
              {ipamMatch.device_type}
            </span>
          )}
          {ipamMatch.vlan && (
            <span className="px-1.5 py-0.5 rounded bg-blue-900/30 text-blue-400">
              VLAN {ipamMatch.vlan}
            </span>
          )}
        </div>
      </div>
    </div>
  )
}

export default IPAMLookup
