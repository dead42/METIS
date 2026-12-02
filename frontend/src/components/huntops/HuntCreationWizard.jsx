import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useMissionNavigate } from '../missions/missionScope'
import { FiBookOpen, FiCpu, FiEdit3, FiX, FiArrowLeft, FiRefreshCw, FiPlus, FiTrash2, FiAlertTriangle } from 'react-icons/fi'
import toast from 'react-hot-toast'
import { useTheme } from '../../contexts/ThemeContext'
import { createHuntOperation, updateHuntOperation, createHuntPhase, createHuntHypothesis, generateHuntPlanDraft, addHypothesisDetection, linkHuntIPAM, linkHuntActor } from '../../api/client'

const blankDraft = {
  title: '', hunt_type: 'threat_focused', priority: 'medium', mission: '', objective: '', hypothesis: '',
  scope_description: '', scope_constraints: '', timeframe: '', mitre_tactics: [], mitre_techniques: [],
  success_criteria: [], data_sources: [], known_gaps: [], analytic_methods: '', starter_queries: [],
  triage_criteria: '', investigation_procedures: '', escalation_criteria: '', phases: [], hypotheses: [], assumptions: [],
}

export default function HuntCreationWizard({ onClose, onManualCreate, mission }) {
  const { isDarkMode } = useTheme()
  const navigate = useMissionNavigate()
  const cache = useQueryClient()
  const [mode, setMode] = useState('choose')
  const [brief, setBrief] = useState('')
  const [scope, setScope] = useState('')
  const [timeframe, setTimeframe] = useState('')
  const [constraints, setConstraints] = useState('')
  const [draft, setDraft] = useState(blankDraft)
  const [context, setContext] = useState(null)
  const [selectedAssociations, setSelectedAssociations] = useState({ detections: [], ipam: [], actors: [] })

  const dark = isDarkMode
  const surface = dark ? 'bg-[#1a1a1a] border-[#303030] text-gray-100' : 'bg-white border-gray-200 text-gray-900'
  const muted = dark ? 'text-gray-400' : 'text-gray-500'
  const input = `w-full rounded-lg border px-3 py-2 text-sm ${dark ? 'bg-[#111] border-[#3a3a3a] text-gray-100' : 'bg-white border-gray-300 text-gray-900'}`
  const generate = useMutation({
    mutationFn: generateHuntPlanDraft,
    onSuccess: (response) => { setDraft({ ...blankDraft, ...(response.draft || {}) }); setContext(response.metis_context); setSelectedAssociations({ detections: [], ipam: [], actors: [] }); setMode('review') },
    onError: (error) => toast.error(error?.response?.data?.detail || 'Could not generate a hunt draft'),
  })
  const save = useMutation({
    mutationFn: async () => {
      const created = await createHuntOperation({
        origin_mission_id: mission?.id,
        title: draft.title || 'AI-assisted hunt', status: 'draft', hunt_type: draft.hunt_type || 'threat_focused',
        priority: draft.priority || 'medium', mission: draft.mission, objective: draft.objective, hypothesis: draft.hypothesis,
        mitre_tactics: draft.mitre_tactics, mitre_techniques: draft.mitre_techniques,
        success_criteria: draft.success_criteria, data_sources: draft.data_sources, known_gaps: draft.known_gaps,
      })
      const huntId = created?.id
      if (!huntId) throw new Error('Hunt was created without an ID')
      const timeWindow = (draft.timeframe || '').trim()
      const constraintsText = [constraints.trim(), timeWindow ? `Time window: ${timeWindow}` : ''].filter(Boolean).join('\n')
      await updateHuntOperation(huntId, {
        scope_description: scope.trim(), scope_constraints: constraintsText || null,
        timeframe_start: draft.timeframe_start || null, timeframe_end: draft.timeframe_end || null,
        analytic_methods: draft.analytic_methods, starter_queries: draft.starter_queries,
        triage_criteria: draft.triage_criteria, investigation_procedures: draft.investigation_procedures,
        escalation_criteria: draft.escalation_criteria,
      })
      const phaseIds = []
      for (const [index, phase] of (draft.phases || []).entries()) {
        const saved = await createHuntPhase(huntId, { ...phase, data_sources: JSON.stringify(phase.data_sources || []), sort_order: index, status: 'not_started' })
        phaseIds.push(saved?.id ?? null)
      }
      const hypothesisIds = []
      for (const [hypothesisIndex, hypothesis] of (draft.hypotheses || []).entries()) {
        const phaseIndex = Number.isInteger(hypothesis.phase_index) ? hypothesis.phase_index : -1
        const saved = await createHuntHypothesis(huntId, {
          ...hypothesis, phase_index: undefined,
          phase_id: phaseIndex >= 0 ? (phaseIds[phaseIndex] || null) : null,
          sort_order: 0,
        })
        hypothesisIds[hypothesisIndex] = saved?.id ?? null
      }
      const associationFailures = []
      for (const association of selectedAssociations.detections) {
        const hypothesisId = hypothesisIds[association.hypothesis_index]
        if (!hypothesisId) {
          associationFailures.push(`Detection ${association.rule_id}: its hypothesis was not saved`)
          continue
        }
        try {
          await addHypothesisDetection(huntId, hypothesisId, {
            rule_id: association.rule_id, role: 'supporting',
            description: `Suggested by exact ATT&CK technique overlap (${association.technique}); analyst-selected.`,
            expected_outcome: 'Analyst validates whether this rule is present, applicable, and effective in the authorized environment.',
          })
        } catch (error) { associationFailures.push(`Detection ${association.rule_id}: ${error?.response?.data?.detail || error.message}`) }
      }
      for (const association of selectedAssociations.ipam) {
        try { await linkHuntIPAM(huntId, { ipam_entry_id: association.id, relevance: 'AI-assisted scope match selected by analyst', notes: `${association.match_label}; matched input: ${(association.matched_inputs || []).join(', ')}` }) }
        catch (error) { associationFailures.push(`IPAM ${association.id}: ${error?.response?.data?.detail || error.message}`) }
      }
      for (const association of selectedAssociations.actors) {
        try { await linkHuntActor(huntId, association.actor_id, 'related') }
        catch (error) { associationFailures.push(`Actor ${association.actor_id}: ${error?.response?.data?.detail || error.message}`) }
      }
      if (associationFailures.length) return { ...created, associationFailures }
      return created
    },
    onSuccess: (created) => {
      cache.invalidateQueries({ queryKey: ['huntOperations'] })
      if (mission) cache.invalidateQueries({ queryKey: ['mission', String(mission.id)] })
      if (created.associationFailures?.length) toast.error(`Hunt saved, but some selected links failed: ${created.associationFailures.join('; ')}`)
      else toast.success('Hunt draft and selected links saved for analyst review')
      navigate(`/hunt-ops/${created.id}?edit=1`)
    },
    onError: (error) => toast.error(error?.response?.data?.detail || `Save stopped: ${error.message}. The hunt may have been partially saved; review Hunt Ops before retrying.`),
  })

  const update = (field, value) => setDraft((current) => ({ ...current, [field]: value }))
  const addLine = (field) => update(field, [...(draft[field] || []), ''])
  const setLine = (field, index, value) => update(field, (draft[field] || []).map((item, i) => i === index ? value : item))
  const addPhase = () => update('phases', [...(draft.phases || []), { name: 'New phase', description: '', instructions: '', acceptance_criteria: '', data_sources: [] }])
  const setPhase = (index, key, value) => update('phases', draft.phases.map((phase, i) => i === index ? { ...phase, [key]: value } : phase))
  const addHypothesis = () => update('hypotheses', [...(draft.hypotheses || []), { title: '', statement: '', rationale: '', adversary_technique: '', target_scope: draft.scope_description, data_sources: '', expected_indicators: '', success_criteria: '', priority: 'secondary', phase_index: -1 }])
  const setHypothesis = (index, key, value) => update('hypotheses', draft.hypotheses.map((hypothesis, i) => i === index ? { ...hypothesis, [key]: value } : hypothesis))
  const associationKey = (kind, value) => kind === 'detections' ? `${value.hypothesis_index}:${value.rule_id}` : kind === 'ipam' ? value.id : value.actor_id
  const toggleAssociation = (kind, value) => setSelectedAssociations((current) => {
    const key = associationKey(kind, value)
    const exists = current[kind].some((item) => associationKey(kind, item) === key)
    return { ...current, [kind]: exists ? current[kind].filter((item) => associationKey(kind, item) !== key) : [...current[kind], value] }
  })

  const close = () => { if (!generate.isPending && !save.isPending) onClose() }
  const field = (label, key, multiline = false) => (
    <label className="block space-y-1.5">
      <span className={`text-xs font-medium ${muted}`}>{label}</span>
      {multiline ? <textarea value={draft[key] || ''} onChange={(e) => update(key, e.target.value)} rows={3} className={input} /> : <input value={draft[key] || ''} onChange={(e) => update(key, e.target.value)} className={input} />}
    </label>
  )

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/60 p-3 sm:p-6" onMouseDown={(event) => { if (event.target === event.currentTarget) close() }}>
      <section role="dialog" aria-modal="true" aria-labelledby="hunt-create-title" className={`flex max-h-[92vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border shadow-2xl ${surface}`}>
        <header className={`flex items-start justify-between gap-4 border-b px-5 py-4 ${dark ? 'border-[#303030]' : 'border-gray-200'}`}>
          <div>
            <h2 id="hunt-create-title" className="text-lg font-semibold">{mode === 'review' ? 'Review AI hunt draft' : mode === 'intake' ? 'AI-assisted hunt' : 'Create a hunt'}</h2>
            <p className={`mt-1 text-sm ${muted}`}>{mode === 'review' ? 'Edit the proposal before saving. Nothing is executed automatically.' : 'Choose how you want to start your hunt operation.'}</p>
            <p className={`text-sm ${muted}`}>Saving to: {mission?.name ?? 'Global Operations'}</p>
          </div>
          <button onClick={close} aria-label="Close" className={`rounded-lg p-2 ${muted} hover:bg-black/10`}><FiX /></button>
        </header>

        <div className="overflow-y-auto p-5">
          {mode === 'choose' && <div className="grid gap-3 md:grid-cols-3">
            <button onClick={() => navigate('/hunt-ops/templates')} className={`rounded-xl border p-5 text-left transition hover:border-yellow-500 ${dark ? 'border-[#353535] bg-[#202020]' : 'border-gray-200 bg-gray-50'}`}>
              <FiBookOpen className="mb-3 text-yellow-500" size={22} /><h3 className="font-semibold">From a template</h3><p className={`mt-2 text-sm ${muted}`}>Start from a reusable, pre-built hunt blueprint.</p>
            </button>
            <button onClick={() => setMode('intake')} className={`rounded-xl border p-5 text-left transition hover:border-purple-500 ${dark ? 'border-[#353535] bg-[#202020]' : 'border-gray-200 bg-gray-50'}`}>
              <FiCpu className="mb-3 text-purple-500" size={22} /><h3 className="font-semibold">AI-assisted</h3><p className={`mt-2 text-sm ${muted}`}>Answer a few essentials and review a detailed plan draft.</p>
            </button>
            <button onClick={onManualCreate} className={`rounded-xl border p-5 text-left transition hover:border-teal-500 ${dark ? 'border-[#353535] bg-[#202020]' : 'border-gray-200 bg-gray-50'}`}>
              <FiEdit3 className="mb-3 text-teal-500" size={22} /><h3 className="font-semibold">Manual creation</h3><p className={`mt-2 text-sm ${muted}`}>Open a blank hunt and build it yourself.</p>
            </button>
          </div>}

          {mode === 'intake' && <div className="space-y-4">
            <label className="block space-y-1.5"><span className="text-sm font-medium">What do you want to investigate? <span className="text-red-400">*</span></span><textarea autoFocus value={brief} onChange={(e) => setBrief(e.target.value)} rows={4} maxLength={4000} placeholder="E.g. investigate possible credential theft following alerts on a finance workstation" className={input} /></label>
            <label className="block space-y-1.5"><span className="text-sm font-medium">Explicit authorized scope <span className="text-red-400">*</span></span><textarea value={scope} onChange={(e) => setScope(e.target.value)} rows={3} maxLength={2000} placeholder="Name approved systems, users, network ranges, or state the approved boundary. The draft will not expand it." className={input} /></label>
            <div className="grid gap-4 md:grid-cols-2">
              <label className="block space-y-1.5"><span className="text-sm font-medium">Time window <span className={muted}>(optional)</span></span><input value={timeframe} onChange={(e) => setTimeframe(e.target.value)} maxLength={200} placeholder="e.g. last 14 days" className={input} /></label>
              <label className="block space-y-1.5"><span className="text-sm font-medium">Constraints or exclusions <span className={muted}>(optional)</span></span><input value={constraints} onChange={(e) => setConstraints(e.target.value)} maxLength={2000} placeholder="e.g. production-safe queries only" className={input} /></label>
            </div>
            <div className={`rounded-lg border p-3 text-xs ${dark ? 'border-amber-900/60 bg-amber-950/20 text-amber-200' : 'border-amber-200 bg-amber-50 text-amber-900'}`}><FiAlertTriangle className="mr-1 inline" /> METIS context is used read-only. AI output is a proposal: no hunt execution, scans, collection, containment, or remediation will be started.</div>
          </div>}

          {mode === 'review' && <div className="space-y-6">
            <div className={`rounded-lg border p-3 text-sm ${dark ? 'border-purple-900/60 bg-purple-950/20 text-purple-200' : 'border-purple-200 bg-purple-50 text-purple-900'}`}><FiCpu className="mr-2 inline" /> AI-generated proposal. Verify all details, scope, queries, mappings, and assumptions before saving.</div>
            {context && <div className={`grid gap-3 sm:grid-cols-3 text-xs ${muted}`}>
              <div className={`rounded-lg border p-3 ${dark ? 'border-[#333]' : 'border-gray-200'}`}><b>ATT&CK context</b><div className="mt-1">{context.mitre?.length || 0} local records</div></div>
              <div className={`rounded-lg border p-3 ${dark ? 'border-[#333]' : 'border-gray-200'}`}><b>Detection Engineering</b><div className="mt-1">{context.detection_rules?.length || 0} matching rules</div></div>
              <div className={`rounded-lg border p-3 ${dark ? 'border-[#333]' : 'border-gray-200'}`}><b>IPAM</b><div className="mt-1">{context.ipam_assets?.length || 0} matching assets</div></div>
            </div>}
            {context && <section className={`space-y-4 rounded-xl border p-4 ${dark ? 'border-[#343434] bg-[#161616]' : 'border-gray-200 bg-gray-50'}`}>
              <div><h3 className="font-semibold">Review suggested links</h3><p className={`mt-1 text-xs ${muted}`}>Nothing is linked unless you select it. Rule and actor matches are context signals, not proof of deployment, effectiveness, or attribution. IPAM candidates do not expand authorized scope.</p></div>
              {(draft.hypotheses || []).map((hypothesis, hypothesisIndex) => {
                const recommendations = (context.detection_recommendations || []).filter((item) => item.hypothesis_index === hypothesisIndex)
                if (!recommendations.length) return null
                return <div key={`rec-hyp-${hypothesisIndex}`} className={`space-y-2 border-t pt-3 ${dark ? 'border-[#333]' : 'border-gray-200'}`}>
                  <h4 className="text-sm font-medium">Detections for: {hypothesis.title || `Hypothesis ${hypothesisIndex + 1}`} ({hypothesis.adversary_technique || recommendations[0].technique})</h4>
                  {recommendations.map((item) => {
                    const checked = selectedAssociations.detections.some((selected) => selected.hypothesis_index === hypothesisIndex && selected.rule_id === item.rule_id)
                    return <label key={`${hypothesisIndex}-${item.rule_id}`} className={`flex cursor-pointer gap-2 rounded-lg border p-2 text-sm ${dark ? 'border-[#333]' : 'border-gray-200'}`}><input type="checkbox" checked={checked} onChange={() => toggleAssociation('detections', item)} /><span><b>{item.name}</b> <span className={muted}>({item.rule_type || 'rule'} · {item.status || 'status unknown'} · {item.severity || 'severity unknown'})</span><span className={`block text-xs ${muted}`}>{item.basis}</span></span></label>
                  })}
                </div>
              })}
              {!!(context.ipam_assets || []).length && <div className={`space-y-2 border-t pt-3 ${dark ? 'border-[#333]' : 'border-gray-200'}`}><h4 className="text-sm font-medium">IPAM candidates explicitly in scope</h4>{context.ipam_assets.map((asset) => <label key={`ipam-${asset.id}`} className={`flex cursor-pointer gap-2 rounded-lg border p-2 text-sm ${dark ? 'border-[#333]' : 'border-gray-200'}`}><input type="checkbox" checked={selectedAssociations.ipam.some((selected) => selected.id === asset.id)} onChange={() => toggleAssociation('ipam', asset)} /><span><b>{asset.system_name || asset.network || `IPAM ${asset.id}`}</b> <span className={muted}>({asset.network || 'network unknown'})</span><span className={`block text-xs ${muted}`}>{asset.match_label}; input: {(asset.matched_inputs || []).join(', ') || 'not recorded'}</span></span></label>)}</div>}
              {!!(context.actor_recommendations || []).length && <div className={`space-y-2 border-t pt-3 ${dark ? 'border-[#333]' : 'border-gray-200'}`}><h4 className="text-sm font-medium">Threat-actor TTP overlap (not attribution)</h4>{context.actor_recommendations.map((actor) => <label key={`actor-${actor.actor_id}-${actor.hypothesis_index}`} className={`flex cursor-pointer gap-2 rounded-lg border p-2 text-sm ${dark ? 'border-[#333]' : 'border-gray-200'}`}><input type="checkbox" checked={selectedAssociations.actors.some((selected) => selected.actor_id === actor.actor_id)} onChange={() => toggleAssociation('actors', actor)} /><span><b>{actor.name || `Actor ${actor.actor_id}`}</b> — {actor.technique}<span className={`block text-xs ${muted}`}>{actor.basis}</span></span></label>)}</div>}
            </section>}
            {field('Hunt title', 'title')}
            <div className="grid gap-4 md:grid-cols-3"><label className="block space-y-1.5"><span className={`text-xs font-medium ${muted}`}>Hunt type</span><select value={draft.hunt_type} onChange={(e) => update('hunt_type', e.target.value)} className={input}><option value="threat_focused">Threat focused</option><option value="baseline">Baseline</option><option value="detection_gap">Detection gap</option><option value="intel_driven">Intelligence driven</option></select></label><label className="block space-y-1.5"><span className={`text-xs font-medium ${muted}`}>Priority</span><select value={draft.priority} onChange={(e) => update('priority', e.target.value)} className={input}>{['low','medium','high','critical'].map(x => <option key={x} value={x}>{x}</option>)}</select></label>{field('Timeframe', 'timeframe')}</div>
            <div className="grid gap-4 md:grid-cols-2">{field('Mission', 'mission', true)}{field('Objective', 'objective', true)}{field('Primary hypothesis', 'hypothesis', true)}{field('Authorized scope', 'scope_description', true)}{field('Constraints / rules of engagement', 'scope_constraints', true)}{field('Analytic methods', 'analytic_methods', true)}{field('Triage criteria', 'triage_criteria', true)}{field('Investigation procedures', 'investigation_procedures', true)}{field('Escalation criteria', 'escalation_criteria', true)}</div>
            {['success_criteria','data_sources','known_gaps','mitre_techniques','mitre_tactics'].map((key) => <div key={key}><div className="mb-2 flex items-center justify-between"><h3 className="text-sm font-semibold">{key.replaceAll('_', ' ').replace(/^./, c => c.toUpperCase())}</h3><button onClick={() => addLine(key)} className="text-xs text-teal-500"><FiPlus className="mr-1 inline" />Add</button></div><div className="space-y-2">{(draft[key] || []).map((line, i) => <div key={`${key}-${i}`} className="flex gap-2"><input value={typeof line === 'string' ? line : JSON.stringify(line)} onChange={(e) => setLine(key, i, e.target.value)} className={input} /><button aria-label="Remove" onClick={() => update(key, draft[key].filter((_, index) => index !== i))} className="px-2 text-red-400"><FiTrash2 /></button></div>)}</div></div>)}
            <div><div className="mb-2 flex items-center justify-between"><h3 className="text-sm font-semibold">Hunt phases</h3><button onClick={addPhase} className="text-xs text-teal-500"><FiPlus className="mr-1 inline" />Add phase</button></div><div className="space-y-3">{(draft.phases || []).map((phase, i) => <div key={`phase-${i}`} className={`grid gap-2 rounded-lg border p-3 md:grid-cols-2 ${dark ? 'border-[#333]' : 'border-gray-200'}`}><input aria-label="Phase name" value={phase.name || ''} onChange={(e) => setPhase(i, 'name', e.target.value)} className={input} /><input aria-label="Phase description" value={phase.description || ''} onChange={(e) => setPhase(i, 'description', e.target.value)} className={input} /><textarea aria-label="Phase instructions" value={phase.instructions || ''} onChange={(e) => setPhase(i, 'instructions', e.target.value)} placeholder="Proposed analyst steps" rows={2} className={input} /><textarea aria-label="Acceptance criteria" value={phase.acceptance_criteria || ''} onChange={(e) => setPhase(i, 'acceptance_criteria', e.target.value)} placeholder="Acceptance criteria" rows={2} className={input} /><button onClick={() => update('phases', draft.phases.filter((_, index) => index !== i))} className="text-left text-xs text-red-400">Remove phase</button></div>)}</div></div>
            <div><div className="mb-2 flex items-center justify-between"><h3 className="text-sm font-semibold">Hypotheses</h3><button onClick={addHypothesis} className="text-xs text-teal-500"><FiPlus className="mr-1 inline" />Add hypothesis</button></div><div className="space-y-3">{(draft.hypotheses || []).map((hypothesis, i) => <div key={`hyp-${i}`} className={`space-y-2 rounded-lg border p-3 ${dark ? 'border-[#333]' : 'border-gray-200'}`}><input aria-label="Hypothesis title" value={hypothesis.title || ''} onChange={(e) => setHypothesis(i, 'title', e.target.value)} placeholder="Title" className={input} /><textarea aria-label="Hypothesis statement" value={hypothesis.statement || ''} onChange={(e) => setHypothesis(i, 'statement', e.target.value)} placeholder="Statement" rows={2} className={input} /><div className="grid gap-2 md:grid-cols-2"><input aria-label="ATT&CK technique" value={hypothesis.adversary_technique || ''} onChange={(e) => setHypothesis(i, 'adversary_technique', e.target.value)} placeholder="ATT&CK technique (optional)" className={input} /><select aria-label="Phase" value={Number.isInteger(hypothesis.phase_index) && hypothesis.phase_index < (draft.phases || []).length ? hypothesis.phase_index : -1} onChange={(e) => setHypothesis(i, 'phase_index', Number(e.target.value))} className={input}><option value={-1}>No phase linked</option>{(draft.phases || []).map((phase, index) => <option key={index} value={index}>{phase.name || `Phase ${index + 1}`}</option>)}</select></div><button onClick={() => update('hypotheses', draft.hypotheses.filter((_, index) => index !== i))} className="text-xs text-red-400">Remove hypothesis</button></div>)}</div></div>
            <div className="grid gap-4 md:grid-cols-2"><div><h3 className="mb-2 text-sm font-semibold">Starter queries</h3><div className="space-y-2">{(draft.starter_queries || []).map((query, i) => <div key={`query-${i}`} className={`rounded-lg border p-3 ${dark ? 'border-[#333]' : 'border-gray-200'}`}><input aria-label="Query name" value={query.name || ''} onChange={(e) => setDraft(current => ({ ...current, starter_queries: current.starter_queries.map((item, index) => index === i ? { ...item, name: e.target.value } : item) }))} placeholder="Name" className={`${input} mb-2`} /><input aria-label="Query platform" value={query.platform || ''} onChange={(e) => setDraft(current => ({ ...current, starter_queries: current.starter_queries.map((item, index) => index === i ? { ...item, platform: e.target.value } : item) }))} placeholder="Platform / data source" className={`${input} mb-2`} /><textarea aria-label="Query" value={query.query || ''} onChange={(e) => setDraft(current => ({ ...current, starter_queries: current.starter_queries.map((item, index) => index === i ? { ...item, query: e.target.value } : item) }))} rows={3} className={input} /><button onClick={() => update('starter_queries', draft.starter_queries.filter((_, index) => index !== i))} className="mt-2 text-xs text-red-400">Remove query</button></div>)}<button onClick={() => update('starter_queries', [...(draft.starter_queries || []), { name: '', platform: '', query: '', purpose: '' }])} className="text-xs text-teal-500"><FiPlus className="mr-1 inline" />Add query</button></div></div><div><h3 className="mb-2 text-sm font-semibold">Assumptions to verify</h3><ul className={`list-inside list-disc space-y-1 text-sm ${muted}`}>{(draft.assumptions || []).map((item, i) => <li key={i}>{typeof item === 'string' ? item : JSON.stringify(item)}</li>)}{(context?.context_gaps || []).map((item, i) => <li key={`gap-${i}`}>METIS context gap: {item}</li>)}</ul></div></div>
          </div>}
        </div>

        <footer className={`flex items-center justify-between gap-3 border-t px-5 py-4 ${dark ? 'border-[#303030]' : 'border-gray-200'}`}>
          <button onClick={() => mode === 'review' ? setMode('intake') : mode === 'intake' ? setMode('choose') : close()} className={`flex items-center gap-2 rounded-lg px-3 py-2 text-sm ${muted}`}><FiArrowLeft />{mode === 'choose' ? 'Cancel' : mode === 'review' ? 'Back to intake' : 'Back'}</button>
          {mode === 'intake' && <button onClick={() => generate.mutate({ brief, authorized_scope: scope, timeframe: timeframe || null, constraints: constraints || null })} disabled={generate.isPending || brief.trim().length < 10 || scope.trim().length < 3} className="flex items-center gap-2 rounded-lg bg-purple-600 px-4 py-2 text-sm font-medium text-white disabled:opacity-50">{generate.isPending ? <><FiRefreshCw className="animate-spin" />Drafting…</> : <><FiCpu />Generate draft</>}</button>}
          {mode === 'review' && <button onClick={() => save.mutate()} disabled={save.isPending || !draft.title?.trim()} className="flex items-center gap-2 rounded-lg bg-teal-600 px-4 py-2 text-sm font-medium text-white disabled:opacity-50">{save.isPending ? <><FiRefreshCw className="animate-spin" />Saving…</> : 'Save reviewed draft'}</button>}
        </footer>
      </section>
    </div>
  )
}