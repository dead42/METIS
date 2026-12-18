import { useEffect, useRef, useState } from 'react'
import api from '../../api/client'

// Drafts survive in-app navigation, but not a browser reload.
const drafts = new Map()
const warnBeforeUnload = (event) => { event.preventDefault(); event.returnValue = '' }
function storeDraft(key, draft) {
  drafts.set(key, draft)
  window.addEventListener('beforeunload', warnBeforeUnload)
}
function clearDraft(key) {
  drafts.delete(key)
  if (!drafts.size) window.removeEventListener('beforeunload', warnBeforeUnload)
}
const sameIds = (a, b) => a.length === b.length && a.every((id) => b.includes(id))
const validIds = (ids) => Array.isArray(ids) && ids.every((id) => Number.isInteger(id) && id > 0) && new Set(ids).size === ids.length
const validRevision = (revision) => typeof revision === 'string' && revision.length > 0

function validate(data) {
  if (!data || !validIds(data.source_ids) || !validRevision(data.revision) || !Array.isArray(data.sources) ||
      data.sources.some((source) => !Number.isInteger(source.id) || source.id <= 0 ||
        typeof source.name !== 'string' || typeof source.source_type !== 'string' || typeof source.enabled !== 'boolean') ||
      new Set(data.sources.map((source) => source.id)).size !== data.sources.length) {
    throw new Error('Invalid data source response')
  }
  return data
}

export default function HuntWorkspaceSources({ missionId, userId, canEdit }) {
  const [view, setView] = useState({ loading: true })
  const [retry, setRetry] = useState(0)
  const mounted = useRef(false)
  const key = `${userId}:${missionId}`

  useEffect(() => {
    mounted.current = true
    let active = true
    async function load() {
      setView({ loading: true })
      const pending = drafts.get(key)?.pending
      if (pending) await pending
      try {
        const { data } = await api.get(`/missions/${missionId}/data-sources`)
        validate(data)
        if (!active) return
        const draft = drafts.get(key)
        setView({
          data,
          selected: draft?.selected ?? data.source_ids,
          conflict: Boolean(draft && (draft.conflict || !sameIds(draft.baseline, data.source_ids) ||
            draft.baselineRevision !== data.revision)),
          error: draft?.error,
        })
      } catch {
        if (active) setView({ error: 'Could not load workspace data sources. Retry before making changes.' })
      }
    }
    load()
    return () => { active = false; mounted.current = false }
  }, [key, missionId, retry])

  const dirty = view.data && !sameIds(view.selected, view.data.source_ids)

  function update(selected) {
    if (sameIds(selected, view.data.source_ids)) clearDraft(key)
    else storeDraft(key, { baseline: view.data.source_ids, baselineRevision: view.data.revision, selected })
    setView({ ...view, selected, error: null })
  }

  function discard() {
    clearDraft(key)
    if (view.conflict) {
      setRetry((n) => n + 1)
    } else {
      setView({ ...view, selected: view.data.source_ids, error: null, notice: null })
    }
  }

  async function reload() {
    if (view.refreshing || view.saving) return
    setView((current) => ({ ...current, refreshing: true, error: null }))
    try {
      const { data } = await api.get(`/missions/${missionId}/data-sources`)
      validate(data)
      if (!mounted.current) return
      const selected = view.selected
      if (sameIds(selected, data.source_ids)) clearDraft(key)
      else storeDraft(key, { baseline: data.source_ids, baselineRevision: data.revision, selected })
      setView({ data, selected, conflict: false, notice: 'Latest selection loaded. Review your draft before saving.' })
    } catch {
      if (mounted.current) setView((current) => ({ ...current, refreshing: false, error: 'Could not reload the saved selection. Your draft is unchanged.' }))
    }
  }

  function save() {
    if (!canEdit || !dirty || view.conflict || view.saving || view.refreshing || missing.length || drafts.get(key)?.pending) return
    const selected = [...view.selected]
    const baseline = [...view.data.source_ids]
    const baselineRevision = view.data.revision
    const draft = { baseline, baselineRevision, selected }
    const pending = (async () => {
      try {
        const { data } = await api.put(`/missions/${missionId}/data-sources`, {
          source_ids: selected, expected_source_ids: baseline, expected_revision: baselineRevision,
        })
        if (!data || !validIds(data.source_ids) || !sameIds(data.source_ids, selected) || !validRevision(data.revision)) {
          throw new Error('Invalid data source save response')
        }
        clearDraft(key)
        if (mounted.current) setView((current) => ({
          ...current, data: { ...current.data, source_ids: data.source_ids, revision: data.revision },
          saving: false, error: null, notice: null,
        }))
      } catch (error) {
        draft.conflict = error.response?.status === 409
        draft.error = draft.conflict ? null : 'Could not save workspace data sources. Your changes are still available; retry saving.'
        if (mounted.current) setView((current) => ({ ...current, saving: false, conflict: draft.conflict, error: draft.error, notice: null }))
      } finally {
        delete draft.pending
      }
    })()
    draft.pending = pending
    storeDraft(key, draft)
    setView((current) => ({ ...current, saving: true, error: null }))
  }

  const missing = view.data ? view.selected.filter((id) => !view.data.sources.some((source) => source.id === id)) : []
  return (
    <section className="space-y-2" aria-labelledby="hunt-workspace-sources">
      <h2 id="hunt-workspace-sources" className="text-lg font-semibold">Workspace data sources</h2>
      <p>Disabled or unselected sources are unavailable for workspace-aware external queries. Global data source settings remain unchanged.</p>
      {view.loading && <p role="status">Loading workspace data sources…</p>}
      {view.error && <p role="alert">{view.error}</p>}
      {!view.loading && !view.data && <button className="rounded border px-3 py-2" onClick={() => setRetry((n) => n + 1)}>Retry loading</button>}
      {view.data && <>
        {!canEdit && <p>Only mission editors can change this selection.</p>}
        {view.conflict && <p role="alert">The saved selection changed, or its source settings revision is stale. Your draft is retained; reload the latest selection and review your changes before saving.</p>}
        {view.notice && <p role="status">{view.notice} Saved source IDs: {view.data.source_ids.join(', ') || 'none'}.</p>}
        {missing.length > 0 && <div role="note">
          <p>These selected source IDs are not in the current catalog. The backend rejects nonexistent sources; remove them or reload the catalog before saving.</p>
          {missing.map((id) => <div key={id}>
            Source #{id}{' '}
            {canEdit && <button className="rounded border px-2 py-1 disabled:opacity-50"
              disabled={view.saving || view.refreshing || view.conflict}
              onClick={() => update(view.selected.filter((item) => item !== id))}>Remove missing source #{id}</button>}
          </div>)}
        </div>}
        {!view.data.sources.length && <p>No data sources available.</p>}
        <ul className="space-y-1">
          {view.data.sources.map((source) => {
            const checked = view.selected.includes(source.id)
            return <li key={source.id}>
              <label>
                <input type="checkbox" checked={checked}
                  disabled={!canEdit || view.saving || view.refreshing || view.conflict || (!source.enabled && !checked)}
                  onChange={() => update(checked ? view.selected.filter((id) => id !== source.id) : [...view.selected, source.id])} />
                {' '}{source.name} ({source.source_type}){!source.enabled && ' — disabled'}
              </label>
            </li>
          })}
        </ul>
        {dirty && <p role="status">Unsaved changes. Drafts are retained when switching workspaces in this tab, but not after reloading.</p>}
        {canEdit && <div className="flex gap-2">
          <button className="rounded border px-3 py-2 disabled:opacity-50" disabled={!dirty || view.saving || view.refreshing || view.conflict || missing.length > 0} onClick={save}>{view.saving ? 'Saving…' : 'Save data sources'}</button>
          <button className="rounded border px-3 py-2 disabled:opacity-50" disabled={(!dirty && !view.conflict) || view.saving || view.refreshing} onClick={discard}>Discard changes</button>
          {(view.conflict || missing.length > 0) && <button className="rounded border px-3 py-2 disabled:opacity-50"
            disabled={view.saving || view.refreshing} onClick={reload}>{view.refreshing ? 'Reloading…' : 'Reload latest selection'}</button>}
        </div>}
      </>}
    </section>
  )
}
