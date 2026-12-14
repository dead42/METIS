import React from 'react'

export default function IPAMScanObservation({ result, isDarkMode }) {
  const observation = result.result?.mac_observation
  if (!observation) return null

  const reason = result.result?.mac_observation_review_reason
  return (
    <div className={`mt-2 rounded border p-2 text-xs ${isDarkMode ? 'border-amber-800 text-amber-200' : 'border-amber-300 text-amber-900'}`}>
      <div className="font-medium">NBSTAT MAC observation{reason ? `: ${reason.replace(/_/g, ' ')}` : ''}</div>
      <div>Observed MAC: {observation.mac_address || 'not recorded'} · Inventory MAC: {result.current_fields?.mac_address || 'not recorded'}</div>
      <div>Inventory location: {result.current_fields?.network_location || 'not recorded'} · Observed at: {observation.observed_at || 'not recorded'}</div>
      <div>NBSTAT is unauthenticated corroborative evidence, not proof of identity.</div>
    </div>
  )
}
