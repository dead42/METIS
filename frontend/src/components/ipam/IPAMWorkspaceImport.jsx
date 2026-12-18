import React, { useEffect, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import api from '../../api/client'
import { canImportWorkspace, uploadWorkspaceImport, validateWorkspaceImportFile, workspaceImportError } from './workspaceImport'

function RowErrors({ rows }) {
  const [all, setAll] = useState(false)
  if (!rows.length) return null
  return <div className="space-y-2" role="alert">
    <p>{rows.length} row errors. No rows were imported.</p>
    <ul className="list-disc pl-5">{(all ? rows : rows.slice(0, 50)).map((row, index) =>
      <li key={index}>{row.sheet}, row {row.row}: {row.message}</li>)}</ul>
    {rows.length > 50 && <button type="button" className="btn-secondary" onClick={() => setAll(!all)}>
      {all ? 'Show first 50 errors' : `Show all ${rows.length} errors`}</button>}
  </div>
}

export default function IPAMWorkspaceImport({ missionId, scope, user }) {
  const cache = useQueryClient()
  const journalKey = ['ipam-workspace-import-journal', missionId]
  const { data: journal } = useQuery({
    queryKey: journalKey, enabled: false, gcTime: Infinity,
    initialData: { locked: false, messages: [] },
    queryFn: () => ({ locked: false, messages: [] }),
  })
  const [file, setFile] = useState(null)
  const [preview, setPreview] = useState(null)
  const [confirmed, setConfirmed] = useState(false)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState(null)
  const [applied, setApplied] = useState(null)
  const operation = useRef(null)
  const mounted = useRef(false)
  const canImport = canImportWorkspace(user, scope, missionId)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      if (operation.current?.kind === 'preview') operation.current.controller.abort()
    }
  }, [])

  function remember(update) {
    const previous = cache.getQueryData(journalKey) || { locked: false, messages: [] }
    const next = update(previous)
    cache.setQueryData(journalKey, next)
  }
  function chooseFile(event) {
    if (operation.current) return
    setPreview(null); setConfirmed(false); setApplied(null)
    const selected = event.target.files?.[0]
    try {
      validateWorkspaceImportFile(selected)
      setFile(selected)
      setError(null)
    } catch (failure) {
      setFile(null)
      setError({ text: failure.message, rows: [] })
    }
  }
  async function dryRun() {
    if (!canImport || !file || operation.current) return
    const controller = new AbortController()
    const selected = file
    operation.current = { kind: 'preview', controller }
    setBusy('preview'); setPreview(null); setConfirmed(false); setError(null); setApplied(null)
    try {
      const result = await uploadWorkspaceImport(api, missionId, selected, false, controller.signal)
      if (!mounted.current || controller.signal.aborted) return
      setPreview({ file: selected, result })
    } catch (failure) {
      if (mounted.current && !controller.signal.aborted) setError(workspaceImportError(failure))
    } finally {
      operation.current = null
      if (mounted.current) setBusy('')
    }
  }
  const cleanPreview = preview && preview.file === file && !preview.result.errors.length
  function refreshInventory() {
    cache.invalidateQueries({ queryKey: ['ipam-workspace', missionId] })
    cache.invalidateQueries({ queryKey: ['ipam-workspace-interfaces', missionId] })
  }
  async function applyImport() {
    if (!canImport || !cleanPreview || !confirmed || operation.current ||
        cache.getQueryData(journalKey)?.locked) return
    const selected = file
    operation.current = { kind: 'apply' }
    remember(previous => ({ ...previous, locked: true }))
    setBusy('apply'); setError(null); setConfirmed(false)
    try {
      // Apply reuploads the reviewed File; the server revalidates it before its atomic insert.
      const result = await uploadWorkspaceImport(api, missionId, selected, true)
      remember(previous => ({ locked: false, messages: [...previous.messages,
        { text: `Import applied: ${result.created} entries and ${result.interfaces_imported} manual interfaces created; ${result.skipped} existing rows skipped. File: ${selected.name}.` }] }))
      if (mounted.current) { setApplied(result); setPreview(null) }
      refreshInventory()
    } catch (failure) {
      const detail = workspaceImportError(failure)
      const rejected = [400, 401, 403, 404, 409, 413, 415, 422].includes(failure?.response?.status)
      remember(previous => ({ locked: !rejected, messages: [...previous.messages,
        { error: true, rows: detail.rows, text: `Apply failed for ${selected.name}: ${detail.text} ${rejected ? 'The request was rejected. Run a fresh dry-run preview before another explicit apply.'
          : 'Outcome may be uncertain. Apply is locked for this workspace in this app session; it will not be retried. Refresh inventory to verify before further work.'}` }] }))
      if (mounted.current) setPreview(null)
    } finally {
      operation.current = null
      if (mounted.current) setBusy('')
    }
  }
  return <section className="space-y-3 rounded border p-3" aria-label="Workspace insert-only import">
    <h3 className="font-semibold">Workspace insert-only import</h3>
    <p className="text-sm">Workspace #{missionId} only. File rows—not the inventory search, page or selected rows—define this import. Existing entries and interfaces are skipped without updates. No Global fallback or automatic apply.</p>
    {!canImport && <p role="status">Import and preview require an active administrator with edit access to an active shared hunt workspace.</p>}
    <details className="text-sm">
      <summary className="cursor-pointer">Supported files, required identity and unsupported fields</summary>
      <ul className="list-disc pl-5 space-y-1">
        <li>CSV/TSV/TXT must be UTF-8 (TXT is comma-separated). XLSX must contain “IPAM Entries” and optionally “Device Interfaces”; other sheets are rejected. Maximum 8 MB and 5,000 rows per sheet; expanded XLSX limit is 64 MB.</li>
        <li>Required entry headers: Network, Network Location, Origin Mission ID. Every origin must equal {missionId}. Leave Entry ID blank for new entries; supplied IDs must match existing native workspace identity. Global or other-workspace records are never adopted.</li>
        <li>Ownership and comments are unsupported for new entries. Existing ownership/comments are not changed. First Observed At, Last Observed At and Freshness Status are ignored; observation history is not restored.</li>
        <li>XLSX interfaces require Parent Entry ID, Parent Network/IP, Network Location, Origin Mission ID and Interface Name, matching an already-existing native parent. Interfaces cannot target entries first created by this same file. Enriched interfaces require their signed negative Interface ID and unchanged values; they are read-only.</li>
        <li>No upsert, overwrite, reassignment, deletion, or topology creation. Use supported export column headers; unknown/duplicate headers, formulas and ambiguous spreadsheet-escaped text are rejected. Not every exported workbook is importable unchanged.</li>
      </ul>
    </details>
    <label className="block text-sm">1. Choose workspace import file<br /><input type="file" accept=".csv,.tsv,.txt,.xlsx"
      aria-label="Workspace import file" disabled={!canImport || Boolean(busy)} onChange={chooseFile} /></label>
    {file && <p className="text-sm">Selected: {file.name} ({file.size} bytes). Changing the file requires a new preview.</p>}
    <button type="button" className="btn-secondary" disabled={!canImport || !file || Boolean(busy)} onClick={dryRun}>Run workspace dry-run preview</button>
    {busy && <p role="status">{busy === 'apply' ? 'Applying with server revalidation…' : 'Validating import without inserting rows…'}</p>}
    {error && <div role="alert"><p>Workspace import unavailable: {error.text} No Global fallback is used.</p><RowErrors rows={error.rows} /></div>}
    {preview && <section className="space-y-2" aria-label="Workspace import preview">
      <h4 className="font-semibold">2. Review dry-run preview for {preview.file.name}</h4>
      <p>No writes were made. Preview is not a reservation: apply uploads this same file again and revalidates all rows, identities and permissions on the server.</p>
      <RowErrors rows={preview.result.errors} />
      {cleanPreview && <p>Entry rows: {preview.result.total_rows}; interface rows: {preview.result.interfaces_total}.
        {' '}Would create: {preview.result.would_create} entries and {preview.result.would_import_interfaces} interfaces; would skip: {preview.result.skipped} existing rows.</p>}
      <label className="block text-sm"><input type="checkbox" checked={confirmed} disabled={!canImport || !cleanPreview || Boolean(busy) || journal.locked}
        onChange={event => setConfirmed(event.target.checked)} /> I reviewed this file and preview for workspace #{missionId}; insert only, without modifying existing records.</label>
    </section>}
    <button type="button" className="btn-secondary" disabled={!canImport || !cleanPreview || !confirmed || Boolean(busy) || journal.locked}
      onClick={applyImport}>Apply workspace insert-only import</button>
    {journal.locked && <p role="alert">An apply is pending or uncertain. Further apply attempts are locked; a new file or dry-run does not clear this lock.</p>}
    <button type="button" className="btn-secondary" disabled={Boolean(busy)} onClick={refreshInventory}>Refresh workspace inventory</button>
    {journal.messages.map((message, index) => <div key={index} role={message.error ? 'alert' : 'status'}>
      <p>{message.text}</p>{message.rows?.length > 0 && <RowErrors rows={message.rows} />}
    </div>)}
    {applied && <p role="status">Inventory refresh requested without changing your search or page. A new preview is required for any further import.</p>}
  </section>
}
