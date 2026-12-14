export function clampIPAMPage(page, total, pageSize) {
  return Math.min(page, Math.max(0, Math.ceil(total / pageSize) - 1))
}

export function hasIPAMDeviceCoverage(device, networkDeviceTypes) {
  if (networkDeviceTypes.has(device.device_type)) {
    return Boolean(device.has_vuln_scan || device.has_ktc)
  }
  return Boolean(
    device.has_elastic ||
    device.has_hx ||
    device.has_sysmon ||
    device.has_vuln_scan ||
    device.has_ktc
  )
}

export function dashboardCardsFromSummary(summary) {
  const totalDevices = summary.total_devices
  const coveredDevices = summary.covered_devices
  return {
    totalDevices,
    totalSubnets: summary.total_subnets,
    totalLocations: summary.inventory_locations,
    totalInterfaces: summary.total_interfaces,
    overallCoverage: totalDevices ? Math.round(100 * coveredDevices / totalDevices) : 0,
    uncoveredDevices: totalDevices - coveredDevices,
    critical: summary.critical,
    high: summary.high,
  }
}

export function calculateIPAMDashboardStats(entries, allInterfaces, networkDeviceTypes) {
  if (!entries?.length) return null

  const subnets = entries.filter(entry => entry.network?.includes('/'))
  const devices = entries.filter(entry => !entry.network?.includes('/'))
  const locationMap = {}
  const coverageCounts = {
    has_elastic: 0,
    has_hx: 0,
    has_sysmon: 0,
    has_vuln_scan: 0,
    has_ktc: 0,
  }
  let coverableDevices = 0
  const criticalityMap = { critical: 0, high: 0, medium: 0, low: 0 }
  const zoneMap = {}
  const deviceTypeMap = {}
  const osMap = {}

  entries.forEach(entry => {
    const location = entry.network_location || 'Unknown'
    if (!locationMap[location]) locationMap[location] = { subnets: [], devices: [], entries: [] }
    locationMap[location].entries.push(entry)
    if (entry.network?.includes('/')) locationMap[location].subnets.push(entry)
    else locationMap[location].devices.push(entry)

    const criticality = entry.criticality || 'medium'
    if (criticalityMap[criticality] !== undefined) criticalityMap[criticality] += 1

    const zone = entry.security_zone || 'internal'
    zoneMap[zone] = (zoneMap[zone] || 0) + 1
  })

  devices.forEach(device => {
    const isNetworkDevice = networkDeviceTypes.has(device.device_type)
    if (!isNetworkDevice) {
      coverableDevices += 1
      if (device.has_elastic) coverageCounts.has_elastic += 1
      if (device.has_hx) coverageCounts.has_hx += 1
      if (device.has_sysmon) coverageCounts.has_sysmon += 1
    }
    if (device.has_vuln_scan) coverageCounts.has_vuln_scan += 1
    if (device.has_ktc) coverageCounts.has_ktc += 1

    const deviceType = device.device_type || 'Unknown'
    deviceTypeMap[deviceType] = (deviceTypeMap[deviceType] || 0) + 1

    const operatingSystem = device.os || 'Unknown'
    if (operatingSystem !== 'Unknown') osMap[operatingSystem] = (osMap[operatingSystem] || 0) + 1
  })

  const devicesWithAnyCoverage = devices.filter(device =>
    hasIPAMDeviceCoverage(device, networkDeviceTypes)
  ).length
  const totalDevices = devices.length

  return {
    totalEntries: entries.length,
    totalDevices,
    totalSubnets: subnets.length,
    overallCoverage: totalDevices > 0 ? Math.round((devicesWithAnyCoverage / totalDevices) * 100) : 0,
    uncoveredDevices: totalDevices - devicesWithAnyCoverage,
    coverageCounts,
    coverableDevices,
    criticalityMap,
    zoneMap,
    deviceTypeMap,
    osMap,
    locationMap,
    totalInterfaces: allInterfaces?.length || 0,
  }
}

export function mergeIPAMLocations(databaseLocations, locationMap) {
  const locations = []
  const seenNames = new Set()

  databaseLocations.forEach(location => {
    seenNames.add(location.name)
    const entryData = locationMap[location.name]
    locations.push({
      name: location.name,
      id: location.id,
      description: location.description,
      site_type: location.site_type,
      contact: location.contact,
      devices: entryData?.devices || [],
      subnets: entryData?.subnets || [],
      entries: entryData?.entries || [],
    })
  })

  Object.entries(locationMap).forEach(([name, entryData]) => {
    if (!seenNames.has(name)) {
      locations.push({
        name,
        id: null,
        devices: entryData.devices,
        subnets: entryData.subnets,
        entries: entryData.entries,
      })
    }
  })

  return locations.sort((left, right) =>
    (left.name || '').localeCompare(right.name || '', undefined, { sensitivity: 'base' })
  )
}

export function calculateIPAMSubnetDetails(location, networkDeviceTypes, isIPInSubnet) {
  if (!location) return []

  return location.subnets.map(subnet => {
    const devices = location.devices.filter(device => isIPInSubnet(device.network, subnet.network))
    const coveredCount = devices.filter(device =>
      hasIPAMDeviceCoverage(device, networkDeviceTypes)
    ).length
    const childCount = devices.length
    return {
      subnet,
      childCount,
      coveredCount,
      covPct: childCount > 0 ? Math.round((coveredCount / childCount) * 100) : 0,
    }
  }).sort((left, right) => right.childCount - left.childCount)
}

export function calculateIPAMLocationOverview(location, networkDeviceTypes, isIPInSubnet) {
  if (!location) return null

  const subnettedDeviceIds = new Set()
  location.subnets.forEach(subnet => {
    location.devices.forEach(device => {
      if (isIPInSubnet(device.network, subnet.network)) subnettedDeviceIds.add(device.id)
    })
  })

  const devCount = location.devices.length
  const coveredCount = location.devices.filter(device =>
    hasIPAMDeviceCoverage(device, networkDeviceTypes)
  ).length
  const originCounts = location.entries.reduce((counts, entry) => {
    const entryOrigin = ['manual', 'clone', 'subnet_expansion', 'passive_discovery', 'active_scan', 'import']
      .includes(entry.entry_origin)
      ? entry.entry_origin
      : 'legacy'
    const origin = ['clone', 'subnet_expansion'].includes(entryOrigin) ? 'manual' : entryOrigin
    counts[origin] = (counts[origin] || 0) + 1
    return counts
  }, {})
  const originTotal = location.entries.length

  return {
    devCount,
    coveredCount,
    covPct: devCount > 0 ? Math.round((coveredCount / devCount) * 100) : 0,
    critCount: location.entries.filter(entry => entry.criticality === 'critical').length,
    subCount: location.subnets.length,
    standaloneCount: location.devices.filter(device => !subnettedDeviceIds.has(device.id)).length,
    originCounts,
    originTotal,
    dominantOrigin: Object.entries(originCounts)
      .sort(([, left], [, right]) => right - left)[0]?.[0] || 'legacy',
  }
}