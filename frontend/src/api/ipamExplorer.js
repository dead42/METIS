import api from './client'

export async function getExplorerSummary(signal) {
  const { data } = await api.get('/ipam/explorer/summary', { signal })
  return data
}

export async function getExplorerLocations(params, signal) {
  const { data } = await api.get('/ipam/explorer/locations', { params, signal })
  return data
}

export async function getExplorerLocation(params, signal) {
  const { data } = await api.get('/ipam/explorer/location', { params, signal })
  return data
}

export async function getExplorerSubnet(id, params, signal) {
  const { data } = await api.get(`/ipam/explorer/subnet/${id}`, { params, signal })
  return data
}

export async function getExplorerSubnetByNetwork(network, name, signal) {
  const { data } = await api.get('/ipam/explorer/resolve-subnet', { params: { network, name }, signal })
  return data
}

export async function getExistingExplorerAddresses(addresses) {
  const { data } = await api.post('/ipam/explorer/existing-addresses', addresses)
  return data.addresses
}
