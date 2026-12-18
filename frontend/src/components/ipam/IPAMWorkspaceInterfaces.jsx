import React, { useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import api from '../../api/client'
import { discoveryError } from './workspaceDiscovery'
import { canManageWorkspaceInterfaces, interfaceDraft, interfacePayload, interfaceRevision, nativeInterfaceParent, workspaceInterfaceApi } from './workspaceInterfaces'

const textFields = [
  ['interface_name', 'Interface name', 100], ['sub_interface', 'Sub-interface', 50],
  ['ip_address', 'Interface IP address', 50], ['subnet_mask', 'Subnet mask', 20], ['description', 'Interface description', 200],
]

export default function IPAMWorkspaceInterfaces(props) {
  if (!nativeInterfaceParent(props.entry, props.missionId) || !props.scope.mission ||
      String(props.scope.id) !== String(props.missionId)) {
    return <p role="alert">Workspace interfaces unavailable: a verified native entry in the active workspace is required.</p>
  }
  return <WorkspaceInterfaces key={`${props.missionId}:${props.entry.id}`} {...props} />
}

function WorkspaceInterfaces({ missionId, entry, scope, entryReady }) {
  const cache = useQueryClient()
  const service = workspaceInterfaceApi(api, missionId, entry)
  const queryKey = ['ipam-workspace-interfaces', missionId, entry.id]
  const journalKey = ['ipam-workspace-interface-writes', missionId, entry.id]
  const [journal, setJournal] = useState(() => {
    cache.setQueryDefaults(['ipam-workspace-interface-writes'], { gcTime: Infinity })
    return cache.getQueryData(journalKey) || { locks: {}, messages: [] }
  })
  const [editor, setEditor] = useState(null)
  const [deleting, setDeleting] = useState(null)
  const [validation, setValidation] = useState('')
  const [busy, setBusy] = useState(false)
  const pending = useRef(false)
  const list = useQuery({
    queryKey, queryFn: ({ signal }) => service.list(signal),
    retry: false, retryOnMount: false, refetchOnWindowFocus: false, refetchOnReconnect: false,
  })
  const canEdit = canManageWorkspaceInterfaces(scope, entry, missionId)
  const ready = canEdit && entryReady && list.isSuccess && !list.isFetching && !busy
  const rows = list.data || []
  const actionFor = row => row ? `interface:${row.id}` : 'create'
  const changed = row => !rows.some(current => current.id === row.id && interfaceRevision(current) === interfaceRevision(row))
  const conflict = (editor?.original && changed(editor.original)) || (deleting && changed(deleting))

  function remember(update) {
    const previous = cache.getQueryData(journalKey) || { locks: {}, messages: [] }
    const next = update(previous)
    cache.setQueryData(journalKey, next)
    setJournal(next)
  }
  async function write(action, label, request) {
    if (!ready || conflict || pending.current || cache.getQueryData(journalKey)?.locks[action]) return
    pending.current = true
    setBusy(true)
    setValidation('')
    remember(previous => ({ ...previous, locks: { ...previous.locks, [action]: true } }))
    try {
      await request()
      remember(previous => {
        const locks = { ...previous.locks }
        delete locks[action]
        return { locks, messages: [...previous.messages, { text: `${label}: saved. Refresh the list to verify persisted interfaces.` }] }
      })
      setEditor(null)
      setDeleting(null)
      cache.invalidateQueries({ queryKey })
    } catch (error) {
      const confirmedConflict = error?.response?.status === 409
      remember(previous => {
        const locks = { ...previous.locks }
        if (confirmedConflict) delete locks[action]
        return { locks, messages: [...previous.messages, {
          error: true, text: `${label}: ${discoveryError(error)} ${confirmedConflict
            ? 'Confirmed conflict: no changes were saved. Your draft is retained; correct it and submit again explicitly.'
            : 'Outcome may be uncertain. This write will not be retried; refresh the list to verify. This action remains locked for this app session.'}`,
        }] }
      })
    } finally {
      pending.current = false
      setBusy(false)
    }
  }
  function startEditor(row = null) {
    if (!ready || journal.locks[actionFor(row)]) return
    setDeleting(null)
    setValidation('')
    setEditor({ original: row, form: interfaceDraft(row || {}) })
  }
  return <section className="space-y-3 rounded border p-3" aria-label="Workspace entry interfaces">
    <h3 className="text-lg font-semibold">Workspace interfaces</h3>
    <p className="text-sm">Native workspace #{missionId} · entry #{entry.id} ({entry.network}). Interface origin is inherited from this parent. No linked or Global interfaces are included.</p>
    <p className="text-sm">Manual entries take precedence over collected entries with the same name. Deleting a manual entry may reveal a collected one; future collection may recreate collected interfaces. No collection runs from this panel.</p>
    {!canEdit && <p>Interface changes require edit access to an active shared hunt workspace. Discovery scan permission is not required.</p>}
    {!entryReady && <p role="status">Parent entry is refreshing or being edited. Interface writes are disabled.</p>}
    <button className="btn-secondary" disabled={busy || list.isFetching} onClick={() => list.refetch()}>Refresh workspace interfaces</button>
    {list.isFetching && <p role="status">Loading workspace interfaces…</p>}
    {list.isError && <p role="alert">Workspace interfaces unavailable: {discoveryError(list.error)} Workspace schema migrations may still be pending. No Global fallback is used.</p>}
    {list.isError && list.data && <p>Showing the last successful interface list; it may be out of date. Writes are disabled.</p>}
    {journal.messages.map((message, index) => <p key={index} role={message.error ? 'alert' : 'status'}>{message.text}</p>)}
    {list.isSuccess && !rows.length && <p>No interfaces recorded for this entry.</p>}
    {rows.length > 0 && <div className="overflow-x-auto"><table className="w-full text-left text-sm">
      <thead><tr><th>Interface / ID</th><th>Provenance</th><th>IP / mask</th><th>VLAN</th><th>Admin / operational status</th><th>MAC</th><th>Description</th><th>Actions</th></tr></thead>
      <tbody>{rows.map(row => <tr key={row.id} className="border-t">
        <td>{row.interface_name}{row.sub_interface ? `.${row.sub_interface}` : ''} / #{row.id}</td>
        <td>{row.id < 0 ? 'Collected / enriched' : 'Manual'} · workspace #{row.origin_mission_id}</td>
        <td>{row.ip_address || '—'} / {row.subnet_mask || '—'}</td><td>{row.vlan ?? '—'}</td>
        <td>{row.admin_status || '—'} / {row.oper_status || '—'}</td><td>{row.mac_address || '—'}</td><td>{row.description || '—'}</td>
        <td className="space-x-2">
          <button className="btn-secondary" disabled={!ready || journal.locks[actionFor(row)]} onClick={() => startEditor(row)}>Edit interface #{row.id}</button>
          <button className="btn-secondary" disabled={!ready || journal.locks[actionFor(row)]} onClick={() => {
            setEditor(null); setValidation(''); setDeleting(row)
          }}>Delete interface #{row.id}</button>
          {journal.locks[actionFor(row)] && <span>Write attempted; verify the list.</span>}
        </td>
      </tr>)}</tbody>
    </table></div>}
    {canEdit && !editor && !deleting && <button className="btn-secondary" disabled={!ready || journal.locks.create}
      onClick={() => startEditor()}>Create workspace interface</button>}
    {journal.locks.create && <p>Interface creation was attempted. Verify the list; do not repeat an uncertain create.</p>}
    {conflict && <p role="alert">This interface changed or disappeared since this form opened. Your draft is unchanged. Cancel and reopen it after reviewing the refreshed list.</p>}
    {validation && <p role="alert">{validation}</p>}
    {editor && <form className="space-y-2" onSubmit={event => {
      event.preventDefault()
      if (!ready || conflict || journal.locks[actionFor(editor.original)]) return
      let payload
      try { payload = interfacePayload(editor.form, editor.original) } catch (error) { setValidation(error.message); return }
      const row = editor.original
      write(actionFor(row), row ? `Update interface #${row.id}` : 'Create interface',
        () => row ? service.update(row, payload) : service.create(payload))
    }}>
      <h4 className="font-semibold">{editor.original ? `Editing interface #${editor.original.id}` : 'New manual interface'}</h4>
      <p className="text-sm">Text fields can be cleared. The API cannot clear an existing VLAN; change it to another value instead. Collected interfaces do not support sub-interfaces.</p>
      <div className="flex flex-wrap gap-2">
        {textFields.map(([key, label, maxLength]) => <label key={key} className="text-sm">{label}<br />
          <input className="rounded border bg-transparent p-1" aria-label={label} maxLength={maxLength}
            required={key === 'interface_name'} value={editor.form[key]}
            disabled={!canEdit || busy || (key === 'sub_interface' && editor.original?.id < 0)}
            onChange={event => setEditor(previous => ({ ...previous, form: { ...previous.form, [key]: event.target.value } }))} />
        </label>)}
        <label className="text-sm">Interface VLAN<br /><input aria-label="Interface VLAN" className="rounded border bg-transparent p-1"
          inputMode="numeric" value={editor.form.vlan} disabled={!canEdit || busy}
          onChange={event => setEditor(previous => ({ ...previous, form: { ...previous.form, vlan: event.target.value } }))} /></label>
        <label className="text-sm">Admin status<br /><select aria-label="Interface admin status" value={editor.form.admin_status}
          disabled={!canEdit || busy} className="rounded border bg-transparent p-1 dark:bg-gray-900"
          onChange={event => setEditor(previous => ({ ...previous, form: { ...previous.form, admin_status: event.target.value } }))}>
          {!['up', 'down', 'shutdown'].includes(editor.form.admin_status) && <option value={editor.form.admin_status}>{editor.form.admin_status || 'Unspecified'} (unchanged)</option>}
          {['up', 'down', 'shutdown'].map(status => <option key={status}>{status}</option>)}
        </select></label>
      </div>
      <button className="btn-secondary" disabled={!ready || conflict || journal.locks[actionFor(editor.original)]}>
        {editor.original ? 'Save interface changes' : 'Create interface'}</button>
      <button className="btn-secondary ml-2" type="button" disabled={busy} onClick={() => { setEditor(null); setValidation('') }}>Cancel interface editing</button>
    </form>}
    {deleting && <section role="alertdialog" aria-label="Confirm workspace interface deletion" className="space-y-2 rounded border p-3">
      <p>Delete {deleting.id < 0 ? 'collected' : 'manual'} interface {deleting.interface_name} (#{deleting.id}) from workspace #{missionId}, entry #{entry.id}? This cannot be undone.</p>
      <button className="btn-secondary" disabled={!ready || conflict || journal.locks[actionFor(deleting)]}
        onClick={() => write(actionFor(deleting), `Delete interface #${deleting.id}`, () => service.delete(deleting))}>Confirm interface deletion</button>
      <button className="btn-secondary ml-2" disabled={busy} onClick={() => setDeleting(null)}>Cancel interface deletion</button>
    </section>}
  </section>
}
