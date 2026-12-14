import test from 'node:test'
import assert from 'node:assert/strict'
import { calculateIPAMDashboardStats, clampIPAMPage, dashboardCardsFromSummary } from './ipamDashboard.js'

test('pagination returns to the last available page after deletion', () => {
  assert.equal(clampIPAMPage(2, 100, 50), 1)
  assert.equal(clampIPAMPage(1, 0, 50), 0)
  assert.equal(clampIPAMPage(0, 100, 50), 0)
})

test('server summary cards match existing dashboard coverage rules', () => {
  const entries = [
    { network: '10.0.0.0/24', network_location: 'A', criticality: 'critical' },
    { network: '10.0.0.1', network_location: 'A', device_type: 'Router', has_elastic: true },
    { network: '10.0.0.2', network_location: 'A', device_type: 'Router', has_ktc: true },
    { network: '10.0.0.3', network_location: 'B', device_type: 'Server', has_elastic: true, criticality: 'high' },
  ]
  const legacy = calculateIPAMDashboardStats(entries, [{ id: 1 }], new Set(['Router', 'Switch', 'Firewall']))
  const cards = dashboardCardsFromSummary({
    total_devices: 3, total_subnets: 1, inventory_locations: 2, total_interfaces: 1,
    covered_devices: 2, critical: 1, high: 1,
  })
  assert.equal(cards.totalDevices, legacy.totalDevices)
  assert.equal(cards.totalSubnets, legacy.totalSubnets)
  assert.equal(cards.totalLocations, Object.keys(legacy.locationMap).length)
  assert.equal(cards.totalInterfaces, legacy.totalInterfaces)
  assert.equal(cards.overallCoverage, legacy.overallCoverage)
  assert.equal(cards.uncoveredDevices, legacy.uncoveredDevices)
  assert.equal(cards.critical, legacy.criticalityMap.critical)
  assert.equal(cards.high, legacy.criticalityMap.high)
})

test('server summary cards handle empty inventory', () => {
  const cards = dashboardCardsFromSummary({
    total_devices: 0, total_subnets: 0, inventory_locations: 0,
    total_interfaces: 0, covered_devices: 0, critical: 0, high: 0,
  })
  assert.equal(cards.overallCoverage, 0)
  assert.equal(cards.uncoveredDevices, 0)
})
