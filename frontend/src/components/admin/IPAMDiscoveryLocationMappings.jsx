import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import api, { getIPAMLocations, listDataSources } from '../../api/client'
import { useConfirm } from '../../hooks/useConfirm'

export default function IPAMDiscoveryLocationMappings() {
  const queryClient = useQueryClient()
  const confirm = useConfirm()
  const [form, setForm] = useState({ data_source_id: '', subnet: '', network_location: '' })
  const mappings = useQuery({
    queryKey: ['ipam-discovery-location-mappings'],
    queryFn: async () => (await api.get('/admin/ipam/discovery-location-mappings')).data,
  })
  const sources = useQuery({ queryKey: ['data-sources'], queryFn: () => listDataSources() })
  const locations = useQuery({ queryKey: ['ipam-locations'], queryFn: getIPAMLocations })
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['ipam-discovery-location-mappings'] })
  const create = useMutation({
    mutationFn: async (value) => (await api.post('/admin/ipam/discovery-location-mappings', value)).data,
    onSuccess: () => {
      setForm({ data_source_id: '', subnet: '', network_location: '' })
      refresh()
    },
  })
  const remove = useMutation({
    mutationFn: async (id) => api.delete(`/admin/ipam/discovery-location-mappings/${id}`),
    onSuccess: refresh,
  })
  const esSources = (sources.data?.sources || []).filter((source) => source.source_type === 'elasticsearch')

  return (
    <section className="rounded-xl border p-5 space-y-4">
      <h3 className="text-lg font-semibold">Discovery location mappings</h3>
      <p>Map a telemetry source and subnet to an IPAM location. Unmapped or ambiguous observations require review.</p>
      {(mappings.isError || sources.isError || locations.isError) && (
        <p role="alert">Could not load discovery mappings, sources, or locations.</p>
      )}
      <form className="space-y-3" onSubmit={(event) => {
        event.preventDefault()
        create.mutate({ ...form, data_source_id: Number(form.data_source_id), subnet: form.subnet.trim(), network_location: form.network_location.trim() })
      }}>
        <label className="block">Elasticsearch source
          <select className="block text-black" required value={form.data_source_id}
            onChange={(event) => setForm({ ...form, data_source_id: event.target.value })}>
            <option value="">Select a source</option>
            {esSources.map((source) => <option key={source.id} value={source.id}>{source.name}{source.enabled ? '' : ' (disabled)'}</option>)}
          </select>
        </label>
        <label className="block">Subnet (CIDR)
          <input className="block text-black" required value={form.subnet} placeholder="192.0.2.0/24"
            onChange={(event) => setForm({ ...form, subnet: event.target.value })} />
        </label>
        <label className="block">IPAM location
          <select className="block text-black" required value={form.network_location}
            onChange={(event) => setForm({ ...form, network_location: event.target.value })}>
            <option value="">Select a location</option>
            {(Array.isArray(locations.data) ? locations.data : []).map((location) => (
              <option key={location.name} value={location.name}>{location.name}</option>
            ))}
          </select>
        </label>
        <button className="rounded bg-teal-600 px-3 py-2 text-white disabled:opacity-50" disabled={create.isPending || sources.isError || locations.isError} type="submit">Add mapping</button>
        {create.isError && <p role="alert">{typeof create.error?.response?.data?.detail === 'string' ? create.error.response.data.detail : 'Could not add mapping.'}</p>}
      </form>
      {mappings.isLoading ? <p>Loading mappings…</p> : mappings.data?.mappings?.length === 0 ? <p>No mappings configured.</p> :
        <ul className="space-y-2">{mappings.data?.mappings?.map((mapping) => (
          <li key={mapping.id} className="flex items-center gap-3">
            <span>{esSources.find((source) => source.id === mapping.data_source_id)?.name || `Source ${mapping.data_source_id}`} — {mapping.subnet} — {mapping.network_location}</span>
            <button type="button" className="underline" disabled={remove.isPending} onClick={async () => {
              if (await confirm({ title: 'Remove location mapping?', message: 'Observations may require review after this mapping is removed.', severity: 'warning', confirmLabel: 'Remove' })) remove.mutate(mapping.id)
            }}>Remove</button>
          </li>
        ))}</ul>}
      {remove.isError && <p role="alert">Could not remove mapping.</p>}
    </section>
  )
}
