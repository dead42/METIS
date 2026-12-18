import React, { useEffect, useRef, useState } from 'react'
import api from '../../api/client'
import { downloadWorkspaceExport, workspaceExportError, workspaceIPAMExport } from './workspaceExport'

export default function IPAMWorkspaceExport({ missionId, search, canExport }) {
  const [busy, setBusy] = useState('')
  const [message, setMessage] = useState(null)
  const request = useRef(null)
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      request.current?.abort()
    }
  }, [canExport])

  async function exportFile(format) {
    if (!canExport || request.current) return
    const controller = new AbortController()
    request.current = controller
    setBusy(format)
    setMessage(null)
    try {
      const blob = await workspaceIPAMExport(api, missionId, format, search, controller.signal)
      if (!mounted.current || controller.signal.aborted) return
      downloadWorkspaceExport(blob, missionId, format)
      setMessage({ text: `${format.toUpperCase()} download requested for workspace #${missionId}${search ? ` with search “${search}”` : ''}.` })
    } catch (error) {
      const detail = await workspaceExportError(error)
      if (!mounted.current || controller.signal.aborted) return
      setMessage({ error: true, text: `Workspace export unavailable: ${detail} No Global fallback is used. Workspace schema migrations may still be pending.` })
    } finally {
      request.current = null
      if (mounted.current) setBusy('')
    }
  }
  return <section className="space-y-2 rounded border p-3" aria-label="Workspace inventory export">
    <h3 className="font-semibold">Workspace export only</h3>
    <p className="text-sm">Export is read-only. Insert-only workspace import is a separate preview-and-apply action for authorized administrators. Export includes only native entries from workspace #{missionId}, across all matching pages—not just visible or selected rows.</p>
    <p className="text-sm">{search ? `Current search: “${search}”.` : 'No search filter: export all native workspace entries.'} CSV contains entries; XLSX also includes their interfaces when present.</p>
    {!canExport && <p role="status">Open an accessible workspace before exporting.</p>}
    <div className="flex flex-wrap gap-2">
      {['csv', 'xlsx'].map(format => <button key={format} type="button" className="btn-secondary"
        disabled={!canExport || Boolean(busy)} onClick={() => exportFile(format)}>Export workspace {format.toUpperCase()}</button>)}
    </div>
    {busy && <p role="status">Preparing workspace {busy.toUpperCase()} export…</p>}
    {message && <p role={message.error ? 'alert' : 'status'}>{message.text}</p>}
  </section>
}
