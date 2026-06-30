/**
 * IPAM Utility Functions
 * Subnet calculator, IP conflict detection, and bulk IP range generator
 */

/**
 * Convert IP address string to 32-bit number
 * @param {string} ip - IP address (e.g., "192.168.1.1")
 * @returns {number} 32-bit integer representation
 */
export const ipToNumber = (ip) => {
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some(p => isNaN(p) || p < 0 || p > 255)) {
    return null
  }
  return ((parts[0] << 24) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0
}

/**
 * Detect if a string looks like an IPv6 address (contains a colon).
 */
export const isIPv6 = (ip) => typeof ip === 'string' && ip.includes(':')

/**
 * Convert an IPv6 address to a 128-bit BigInt. Returns null if invalid.
 * Supports `::` shorthand and embedded IPv4 (e.g. ::ffff:1.2.3.4).
 */
export const ipv6ToBigInt = (ip) => {
  if (!isIPv6(ip)) return null
  let s = ip
  // Handle embedded IPv4 (e.g. ::ffff:192.0.2.1)
  const lastColon = s.lastIndexOf(':')
  const tail = s.slice(lastColon + 1)
  if (tail.includes('.')) {
    const v4 = ipToNumber(tail)
    if (v4 == null) return null
    const hi = ((v4 >>> 16) & 0xffff).toString(16)
    const lo = (v4 & 0xffff).toString(16)
    s = s.slice(0, lastColon + 1) + hi + ':' + lo
  }
  // Expand ::
  let head = '', tailPart = ''
  if (s.includes('::')) {
    const [h, t] = s.split('::')
    head = h
    tailPart = t
  } else {
    head = s
  }
  const headParts = head ? head.split(':') : []
  const tailParts = tailPart ? tailPart.split(':') : []
  const missing = 8 - headParts.length - tailParts.length
  if (missing < 0) return null
  const groups = [...headParts, ...Array(missing).fill('0'), ...tailParts]
  if (groups.length !== 8) return null
  let result = 0n
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null
    result = (result << 16n) | BigInt(parseInt(g, 16))
  }
  return result
}

/**
 * Convert 32-bit number to IP address string
 * @param {number} num - 32-bit integer
 * @returns {string} IP address string
 */
export const numberToIP = (num) => {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255
  ].join('.')
}

/**
 * Validate IP address format
 * @param {string} ip - IP address to validate
 * @returns {boolean} True if valid
 */
export const isValidIP = (ip) => {
  if (!ip || typeof ip !== 'string') return false
  if (isIPv6(ip)) return ipv6ToBigInt(ip) !== null
  const pattern = /^(\d{1,3}\.){3}\d{1,3}$/
  if (!pattern.test(ip)) return false
  const parts = ip.split('.').map(Number)
  return parts.every(p => p >= 0 && p <= 255)
}

/**
 * Validate CIDR notation
 * @param {string} cidr - CIDR notation (e.g., "192.168.1.0/24")
 * @returns {boolean} True if valid
 */
export const isValidCIDR = (cidr) => {
  if (!cidr || typeof cidr !== 'string') return false
  const parts = cidr.split('/')
  if (parts.length !== 2) return false
  const [ip, mask] = parts
  const maskNum = parseInt(mask)
  if (isNaN(maskNum) || maskNum < 0) return false
  if (isIPv6(ip)) return maskNum <= 128 && isValidIP(ip)
  return isValidIP(ip) && maskNum <= 32
}

/**
 * Calculate subnet details from CIDR notation
 * @param {string} cidr - CIDR notation (e.g., "192.168.1.0/24")
 * @returns {object} Subnet details
 */
export const calculateSubnet = (cidr) => {
  if (!isValidCIDR(cidr)) {
    return { error: 'Invalid CIDR notation' }
  }

  const [ip, maskStr] = cidr.split('/')
  const maskBits = parseInt(maskStr)
  
  // Calculate subnet mask
  const subnetMask = maskBits === 0 ? 0 : (0xFFFFFFFF << (32 - maskBits)) >>> 0
  const subnetMaskStr = numberToIP(subnetMask)
  
  // Calculate wildcard mask
  const wildcardMask = ~subnetMask >>> 0
  const wildcardMaskStr = numberToIP(wildcardMask)
  
  // Calculate network address
  const ipNum = ipToNumber(ip)
  const networkAddress = (ipNum & subnetMask) >>> 0
  const networkAddressStr = numberToIP(networkAddress)
  
  // Calculate broadcast address
  const broadcastAddress = (networkAddress | wildcardMask) >>> 0
  const broadcastAddressStr = numberToIP(broadcastAddress)
  
  // Calculate usable host range
  const totalHosts = Math.pow(2, 32 - maskBits)
  const usableHosts = maskBits >= 31 ? totalHosts : totalHosts - 2
  
  const firstUsableHost = maskBits >= 31 ? networkAddress : networkAddress + 1
  const lastUsableHost = maskBits >= 31 ? broadcastAddress : broadcastAddress - 1
  
  return {
    cidr,
    networkAddress: networkAddressStr,
    broadcastAddress: broadcastAddressStr,
    subnetMask: subnetMaskStr,
    wildcardMask: wildcardMaskStr,
    maskBits,
    totalHosts,
    usableHosts,
    firstUsableHost: numberToIP(firstUsableHost),
    lastUsableHost: numberToIP(lastUsableHost),
    ipClass: getIPClass(networkAddressStr),
    isPrivate: isPrivateIP(networkAddressStr)
  }
}

/**
 * Get IP address class
 * @param {string} ip - IP address
 * @returns {string} Class A, B, C, D, or E
 */
export const getIPClass = (ip) => {
  const firstOctet = parseInt(ip.split('.')[0])
  if (firstOctet < 128) return 'A'
  if (firstOctet < 192) return 'B'
  if (firstOctet < 224) return 'C'
  if (firstOctet < 240) return 'D'
  return 'E'
}

/**
 * Check if IP is in private range
 * @param {string} ip - IP address
 * @returns {boolean} True if private
 */
export const isPrivateIP = (ip) => {
  const num = ipToNumber(ip)
  // 10.0.0.0/8
  if ((num >= 0x0A000000) && (num <= 0x0AFFFFFF)) return true
  // 172.16.0.0/12
  if ((num >= 0xAC100000) && (num <= 0xAC1FFFFF)) return true
  // 192.168.0.0/16
  if ((num >= 0xC0A80000) && (num <= 0xC0A8FFFF)) return true
  return false
}

/**
 * Check if an IP is within a subnet
 * @param {string} ip - IP address to check
 * @param {string} cidr - CIDR notation of subnet
 * @returns {boolean} True if IP is in subnet
 */
export const isIPInSubnet = (ip, cidr) => {
  if (!isValidIP(ip) || !isValidCIDR(cidr)) return false

  const [subnetIP, maskStr] = cidr.split('/')
  const maskBits = parseInt(maskStr)

  // IPv6 path: both must be IPv6
  if (isIPv6(ip) || isIPv6(subnetIP)) {
    if (!isIPv6(ip) || !isIPv6(subnetIP)) return false
    const ipBig = ipv6ToBigInt(ip)
    const subnetBig = ipv6ToBigInt(subnetIP)
    if (ipBig == null || subnetBig == null) return false
    if (maskBits === 0) return true
    const mask = ((1n << 128n) - 1n) ^ ((1n << BigInt(128 - maskBits)) - 1n)
    return (ipBig & mask) === (subnetBig & mask)
  }

  const ipNum = ipToNumber(ip)
  const subnetNum = ipToNumber(subnetIP)
  const mask = maskBits === 0 ? 0 : (0xFFFFFFFF << (32 - maskBits)) >>> 0

  return (ipNum & mask) === (subnetNum & mask)
}

/**
 * Check if two subnets overlap
 * @param {string} cidr1 - First CIDR
 * @param {string} cidr2 - Second CIDR
 * @returns {boolean} True if subnets overlap
 */
export const doSubnetsOverlap = (cidr1, cidr2) => {
  if (!isValidCIDR(cidr1) || !isValidCIDR(cidr2)) return false
  
  const [ip1, mask1] = cidr1.split('/')
  const [ip2, mask2] = cidr2.split('/')
  const maskBits1 = parseInt(mask1)
  const maskBits2 = parseInt(mask2)
  
  // Use the smaller (more restrictive) mask for comparison
  const smallerMask = Math.min(maskBits1, maskBits2)
  const mask = smallerMask === 0 ? 0 : (0xFFFFFFFF << (32 - smallerMask)) >>> 0
  
  const net1 = (ipToNumber(ip1) & mask) >>> 0
  const net2 = (ipToNumber(ip2) & mask) >>> 0
  
  return net1 === net2
}

/**
 * Detect IP conflicts within a list of IPAM entries
 * @param {Array} entries - Array of IPAM entries with 'network' field
 * @param {string} newNetwork - Optional new network to check against existing
 * @returns {Array} Array of conflict objects
 */
export const detectIPConflicts = (entries, newNetwork = null) => {
  const conflicts = []
  const allEntries = newNetwork 
    ? [...entries, { network: newNetwork, id: 'new', isNew: true }]
    : entries
  
  for (let i = 0; i < allEntries.length; i++) {
    for (let j = i + 1; j < allEntries.length; j++) {
      const entry1 = allEntries[i]
      const entry2 = allEntries[j]
      
      const network1 = entry1.network
      const network2 = entry2.network
      
      // Skip invalid entries
      if (!network1 || !network2) continue
      
      const isCIDR1 = network1.includes('/')
      const isCIDR2 = network2.includes('/')
      
      let hasConflict = false
      let conflictType = ''
      
      if (isCIDR1 && isCIDR2) {
        // Both are subnets - check for overlap
        if (doSubnetsOverlap(network1, network2)) {
          hasConflict = true
          conflictType = 'subnet_overlap'
        }
      } else if (isCIDR1 && !isCIDR2) {
        // First is subnet, second is IP
        if (isIPInSubnet(network2, network1)) {
          // This is expected - IP in subnet is normal
          // Only flag as conflict if they have same system_name
          if (entry1.system_name && entry1.system_name === entry2.system_name) {
            hasConflict = true
            conflictType = 'duplicate_system'
          }
        }
      } else if (!isCIDR1 && isCIDR2) {
        // First is IP, second is subnet
        if (isIPInSubnet(network1, network2)) {
          if (entry1.system_name && entry1.system_name === entry2.system_name) {
            hasConflict = true
            conflictType = 'duplicate_system'
          }
        }
      } else {
        // Both are IPs - exact match is a conflict
        if (network1 === network2) {
          hasConflict = true
          conflictType = 'duplicate_ip'
        }
      }
      
      if (hasConflict) {
        conflicts.push({
          type: conflictType,
          entry1: {
            id: entry1.id,
            network: network1,
            system_name: entry1.system_name,
            isNew: entry1.isNew
          },
          entry2: {
            id: entry2.id,
            network: network2,
            system_name: entry2.system_name,
            isNew: entry2.isNew
          },
          message: getConflictMessage(conflictType, network1, network2)
        })
      }
    }
  }
  
  return conflicts
}

/**
 * Get human-readable conflict message
 */
const getConflictMessage = (type, network1, network2) => {
  switch (type) {
    case 'duplicate_ip':
      return `Duplicate IP address: ${network1}`
    case 'subnet_overlap':
      return `Subnets overlap: ${network1} and ${network2}`
    case 'duplicate_system':
      return `Same system name in related networks: ${network1} and ${network2}`
    default:
      return `IP conflict between ${network1} and ${network2}`
  }
}

/**
 * Generate a range of IP addresses
 * @param {string} startIP - Starting IP address
 * @param {string} endIP - Ending IP address
 * @param {number} maxCount - Maximum IPs to generate (default 256)
 * @returns {Array} Array of IP address strings
 */
export const generateIPRange = (startIP, endIP, maxCount = 256) => {
  if (!isValidIP(startIP) || !isValidIP(endIP)) {
    return { error: 'Invalid IP address format' }
  }
  
  const startNum = ipToNumber(startIP)
  const endNum = ipToNumber(endIP)
  
  if (startNum > endNum) {
    return { error: 'Start IP must be less than or equal to End IP' }
  }
  
  const count = endNum - startNum + 1
  if (count > maxCount) {
    return { 
      error: `Range too large: ${count} IPs exceeds maximum of ${maxCount}`,
      count 
    }
  }
  
  const ips = []
  for (let i = startNum; i <= endNum; i++) {
    ips.push(numberToIP(i))
  }
  
  return { ips, count }
}

/**
 * Generate IPs from a subnet (excluding network and broadcast)
 * @param {string} cidr - CIDR notation
 * @param {number} maxCount - Maximum IPs to generate (default 256)
 * @returns {Array} Array of usable IP address strings
 */
export const generateSubnetIPs = (cidr, maxCount = 256) => {
  const subnet = calculateSubnet(cidr)
  if (subnet.error) return { error: subnet.error }
  
  if (subnet.usableHosts > maxCount) {
    return {
      error: `Subnet too large: ${subnet.usableHosts} usable hosts exceeds maximum of ${maxCount}`,
      count: subnet.usableHosts
    }
  }
  
  const startNum = ipToNumber(subnet.firstUsableHost)
  const endNum = ipToNumber(subnet.lastUsableHost)
  
  const ips = []
  for (let i = startNum; i <= endNum; i++) {
    ips.push(numberToIP(i))
  }
  
  return {
    ips,
    count: ips.length,
    subnet: {
      network: subnet.networkAddress,
      broadcast: subnet.broadcastAddress,
      mask: subnet.subnetMask
    }
  }
}

/**
 * Find the next available IP in a subnet given existing entries
 * @param {string} cidr - Subnet CIDR
 * @param {Array} existingIPs - Array of already used IP addresses
 * @returns {string|null} Next available IP or null if subnet is full
 */
export const findNextAvailableIP = (cidr, existingIPs) => {
  const subnet = calculateSubnet(cidr)
  if (subnet.error) return null
  
  const usedSet = new Set(existingIPs.map(ip => ip.split('/')[0]))
  const startNum = ipToNumber(subnet.firstUsableHost)
  const endNum = ipToNumber(subnet.lastUsableHost)
  
  for (let i = startNum; i <= endNum; i++) {
    const ip = numberToIP(i)
    if (!usedSet.has(ip)) {
      return ip
    }
  }
  
  return null
}

/**
 * Get subnet utilization statistics
 * @param {string} cidr - Subnet CIDR
 * @param {Array} usedIPs - Array of used IP addresses
 * @returns {object} Utilization stats
 */
export const getSubnetUtilization = (cidr, usedIPs) => {
  const subnet = calculateSubnet(cidr)
  if (subnet.error) return { error: subnet.error }
  
  const usedInSubnet = usedIPs.filter(ip => isIPInSubnet(ip.split('/')[0], cidr))
  const used = usedInSubnet.length
  const total = subnet.usableHosts
  const available = total - used
  const percentage = total > 0 ? Math.round((used / total) * 100) : 0
  
  return {
    total,
    used,
    available,
    percentage,
    status: percentage >= 90 ? 'critical' : percentage >= 75 ? 'warning' : 'healthy'
  }
}

/**
 * Parse and normalize various IP input formats
 * @param {string} input - IP input (single IP, CIDR, or range like "start-end")
 * @returns {object} Parsed result with type and values
 */
export const parseIPInput = (input) => {
  if (!input || typeof input !== 'string') {
    return { error: 'Invalid input' }
  }
  
  const trimmed = input.trim()
  
  // Check for CIDR notation
  if (trimmed.includes('/')) {
    if (isValidCIDR(trimmed)) {
      return { type: 'cidr', value: trimmed }
    }
    return { error: 'Invalid CIDR notation' }
  }
  
  // Check for range notation (e.g., "192.168.1.1-192.168.1.10")
  if (trimmed.includes('-')) {
    const [start, end] = trimmed.split('-').map(s => s.trim())
    if (isValidIP(start) && isValidIP(end)) {
      return { type: 'range', start, end }
    }
    return { error: 'Invalid IP range format' }
  }
  
  // Single IP
  if (isValidIP(trimmed)) {
    return { type: 'single', value: trimmed }
  }
  
  return { error: 'Unrecognized IP format' }
}
