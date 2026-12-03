import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FiEdit3, FiRotateCcw, FiPlay, FiSave, FiClock, FiLock, FiCheck, FiAlertCircle, FiLoader } from 'react-icons/fi'
import toast from 'react-hot-toast'
import {
  getAIPrompts, testAIPrompt, saveAIPrompt, resetAIPrompt, getAIPromptVersions, describeAIError,
} from '../../api/client'
import { useTheme } from '../../contexts/ThemeContext'
import { useConfirm } from '../../hooks/useConfirm'
import { DiffView } from '../../utils/textDiff'

const failure = (err, fallback) => err?.response?.data?.detail || describeAIError(err) || fallback

/**
 * AIPromptEditor lets an administrator edit the prompts behind each AI
 * feature. The original text lives in the application and is never
 * overwritten: Reset to original removes the edit.
 */
export default function AIPromptEditor() {
  const { isDarkMode } = useTheme()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [selectedKey, setSelectedKey] = useState(null)
  const [draft, setDraft] = useState('')
  const [view, setView] = useState('edit')
  const [testResult, setTestResult] = useState(null)

  const { data, isLoading, isError } = useQuery({
    queryKey: ['ai-prompts'],
    queryFn: getAIPrompts,
    staleTime: 30000,
  })
  const prompts = useMemo(() => data?.prompts || [], [data])
  const selected = prompts.find((p) => p.key === selectedKey) || null

  const groups = useMemo(() => {
    const byGroup = new Map()
    prompts.forEach((p) => byGroup.set(p.group, [...(byGroup.get(p.group) || []), p]))
    return [...byGroup.entries()]
  }, [prompts])

  // Load the stored text into the editor when a prompt is chosen.
  useEffect(() => {
    if (selected) {
      setDraft(selected.current_text)
      setTestResult(null)
      setView('edit')
    }
    // Only when the selection changes, not on every refetch of the list.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedKey])

  const { data: versionData } = useQuery({
    queryKey: ['ai-prompt-versions', selectedKey],
    queryFn: () => getAIPromptVersions(selectedKey),
    enabled: !!selectedKey && view === 'history',
  })

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['ai-prompts'] })
    queryClient.invalidateQueries({ queryKey: ['ai-prompt-versions', selectedKey] })
  }

  const testMutation = useMutation({
    mutationFn: () => testAIPrompt(selectedKey, draft),
    onSuccess: (result) => setTestResult({ ...result, text: draft }),
    onError: (err) => {
      setTestResult(null)
      toast.error(failure(err, 'Test failed'))
    },
  })

  const saveMutation = useMutation({
    mutationFn: () => saveAIPrompt(selectedKey, draft),
    onSuccess: () => {
      toast.success('Prompt saved. It applies to the next AI request.')
      refresh()
    },
    onError: (err) => toast.error(failure(err, 'Failed to save the prompt')),
  })

  const resetMutation = useMutation({
    mutationFn: () => resetAIPrompt(selectedKey),
    onSuccess: (item) => {
      setDraft(item.default_text)
      setTestResult(null)
      toast.success('Original prompt restored')
      refresh()
    },
    onError: (err) => toast.error(failure(err, 'Failed to restore the original')),
  })

  const handleReset = async () => {
    const ok = await confirm({
      title: 'Restore the original prompt?',
      message: 'The current edit stops being used. It stays in the version history and can be restored from there.',
      confirmLabel: 'Restore original',
    })
    if (ok) resetMutation.mutate()
  }

  const card = isDarkMode
    ? 'bg-[#111] border border-[#2a2a2a] rounded-lg'
    : 'bg-white border border-gray-200 rounded-lg shadow-sm'
  const muted = isDarkMode ? 'text-gray-400' : 'text-gray-500'
  const heading = isDarkMode ? 'text-white' : 'text-gray-900'
  const panel = isDarkMode ? 'bg-[#0a0a0a] border border-[#2a2a2a]' : 'bg-gray-50 border border-gray-200'
  const tab = (name) => `px-3 py-1.5 text-xs font-medium rounded-lg ${
    view === name
      ? 'bg-teal-500 text-white'
      : isDarkMode ? 'text-gray-400 hover:bg-[#1a1a1a]' : 'text-gray-600 hover:bg-gray-100'
  }`

  const changed = !!selected && draft !== selected.current_text
  const sameAsOriginal = !!selected && draft === selected.default_text
  const testedThisText = testResult?.passed && testResult.text === draft
  const needsTest = !!selected?.structured && !sameAsOriginal && !testedThisText
  const busy = testMutation.isPending || saveMutation.isPending || resetMutation.isPending

  return (
    <div className={card}>
      <div className="p-5">
        <div className="flex items-center gap-3 mb-1">
          <div className="p-2.5 bg-teal-500/10 rounded-lg">
            <FiEdit3 className="text-teal-500" size={22} />
          </div>
          <div>
            <h3 className={`text-base font-semibold ${heading}`}>AI prompts</h3>
            <p className={`text-xs ${muted}`}>
              Edit the instructions behind each AI feature. A saved edit applies to the next AI request. The original is kept in the application and can always be restored.
            </p>
          </div>
        </div>

        {isLoading && <p className={`text-sm mt-4 ${muted}`}>Loading prompts...</p>}
        {isError && <p className="text-sm mt-4 text-red-500">The prompt list could not be loaded.</p>}

        {prompts.length > 0 && (
          <div className="grid grid-cols-1 lg:grid-cols-4 gap-4 mt-4">
            <div className="lg:col-span-1 space-y-3">
              {groups.map(([group, items]) => (
                <div key={group}>
                  <p className={`text-[11px] uppercase tracking-wide mb-1 ${muted}`}>{group}</p>
                  <div className="space-y-1">
                    {items.map((p) => (
                      <button
                        key={p.key}
                        type="button"
                        onClick={() => setSelectedKey(p.key)}
                        className={`w-full text-left px-3 py-2 rounded-lg text-sm flex items-center justify-between gap-2 ${
                          p.key === selectedKey
                            ? 'bg-teal-500/15 text-teal-500'
                            : isDarkMode ? 'text-gray-300 hover:bg-[#1a1a1a]' : 'text-gray-700 hover:bg-gray-100'
                        }`}
                      >
                        <span className="truncate">{p.title}</span>
                        {p.is_edited && <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-amber-500/15 text-amber-500">Edited</span>}
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>

            <div className="lg:col-span-3">
              {!selected ? (
                <p className={`text-sm ${muted}`}>Choose a prompt to view or edit it.</p>
              ) : (
                <div className="space-y-3">
                  <div>
                    <p className={`text-sm font-semibold ${heading}`}>{selected.title}</p>
                    <p className={`text-xs ${muted}`}>{selected.description}</p>
                    {selected.is_edited && (
                      <p className="text-xs text-amber-500 mt-1">
                        Edited{selected.updated_by ? ` by ${selected.updated_by}` : ''}
                        {selected.updated_at ? ` on ${new Date(selected.updated_at).toLocaleString()}` : ''}. The original is not in use.
                      </p>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button type="button" className={tab('edit')} onClick={() => setView('edit')}>Edit</button>
                    <button type="button" className={tab('compare')} onClick={() => setView('compare')}>Compare with original</button>
                    <button type="button" className={tab('history')} onClick={() => setView('history')}>
                      <FiClock className="inline mr-1" size={12} />History
                    </button>
                  </div>

                  {view === 'edit' && (
                    <>
                      <div className={`p-3 rounded-lg text-xs ${panel}`}>
                        <p className={`flex items-center gap-1.5 font-medium mb-1 ${heading}`}>
                          <FiLock size={12} /> Fixed text, always sent with this prompt
                        </p>
                        <p className={`whitespace-pre-wrap ${muted}`}>{selected.locked_text}</p>
                      </div>
                      {selected.placeholders.length > 0 && (
                        <p className={`text-xs ${muted}`}>
                          Placeholders that must stay in the text: {selected.placeholders.map((name) => `{${name}}`).join(', ')}. Write {'{{'} and {'}}'} for literal braces.
                        </p>
                      )}
                      {selected.structured && (
                        <p className="text-xs text-amber-500">
                          This prompt must return JSON that the application reads. Run Test with your text before saving; it can be saved once the test passes.
                        </p>
                      )}
                      <textarea
                        value={draft}
                        onChange={(e) => setDraft(e.target.value)}
                        rows={18}
                        spellCheck={false}
                        aria-label={`${selected.title} prompt text`}
                        className={`w-full text-xs font-mono px-3 py-2 rounded-lg border outline-none ${
                          isDarkMode
                            ? 'bg-[#0a0a0a] border-[#2a2a2a] text-gray-200 focus:border-teal-500/50'
                            : 'bg-white border-gray-200 text-gray-900 focus:border-teal-500'
                        }`}
                      />
                    </>
                  )}

                  {view === 'compare' && (
                    <div className={`p-3 rounded-lg text-xs max-h-[28rem] overflow-y-auto ${panel}`}>
                      {draft === selected.default_text
                        ? <p className={muted}>The text in the editor is the original.</p>
                        : <DiffView oldText={selected.default_text} newText={draft} />}
                    </div>
                  )}

                  {view === 'history' && (
                    <div className="space-y-2 max-h-[28rem] overflow-y-auto">
                      {(versionData?.versions || []).length === 0 && (
                        <p className={`text-sm ${muted}`}>This prompt has never been edited.</p>
                      )}
                      {(versionData?.versions || []).map((version) => (
                        <div key={version.id} className={`p-3 rounded-lg text-xs ${panel}`}>
                          <div className="flex items-center justify-between gap-2 mb-1">
                            <span className={muted}>
                              {version.action === 'reset' ? 'Restored the original' : 'Saved an edit'}
                              {version.changed_by ? ` · ${version.changed_by}` : ''}
                              {version.changed_at ? ` · ${new Date(version.changed_at).toLocaleString()}` : ''}
                            </span>
                            {version.prompt_text && (
                              <button
                                type="button"
                                className="text-teal-500 hover:text-teal-400 font-medium"
                                onClick={() => { setDraft(version.prompt_text); setTestResult(null); setView('edit') }}
                              >
                                Load into editor
                              </button>
                            )}
                          </div>
                          {version.prompt_text && (
                            <p className={`whitespace-pre-wrap line-clamp-3 ${muted}`}>{version.prompt_text.slice(0, 400)}</p>
                          )}
                        </div>
                      ))}
                    </div>
                  )}

                  {testResult && (
                    <div className={`p-3 rounded-lg text-xs ${
                      testResult.passed
                        ? isDarkMode ? 'bg-emerald-500/5 border border-emerald-500/20' : 'bg-emerald-50 border border-emerald-200'
                        : isDarkMode ? 'bg-red-500/5 border border-red-500/20' : 'bg-red-50 border border-red-200'
                    }`}>
                      <p className={`flex items-center gap-1.5 font-medium mb-1 ${testResult.passed ? 'text-emerald-500' : 'text-red-500'}`}>
                        {testResult.passed ? <FiCheck size={13} /> : <FiAlertCircle size={13} />}
                        {testResult.passed
                          ? 'Test passed on sample data'
                          : testResult.structured && testResult.json_ok === false
                            ? 'Test failed: the reply was not JSON the application can read'
                            : 'Test failed: the model returned nothing'}
                        <span className={`font-normal ${muted}`}> · {testResult.model} · {(testResult.duration_ms / 1000).toFixed(1)}s</span>
                      </p>
                      {testResult.text !== draft && (
                        <p className="text-amber-500 mb-1">The text has changed since this test.</p>
                      )}
                      <pre className={`whitespace-pre-wrap max-h-56 overflow-y-auto ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>{testResult.output || '(empty reply)'}</pre>
                    </div>
                  )}

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => testMutation.mutate()}
                      disabled={busy || !draft.trim()}
                      className={`flex items-center gap-1.5 px-4 py-2 text-sm font-medium rounded-lg border disabled:opacity-50 disabled:cursor-not-allowed ${
                        isDarkMode ? 'border-[#2a2a2a] text-gray-300 hover:bg-[#1a1a1a]' : 'border-gray-200 text-gray-700 hover:bg-gray-50'
                      }`}
                    >
                      {testMutation.isPending ? <FiLoader className="animate-spin" size={14} /> : <FiPlay size={14} />}
                      Test on sample data
                    </button>
                    <button
                      type="button"
                      onClick={() => saveMutation.mutate()}
                      disabled={busy || !changed || !draft.trim() || needsTest}
                      title={needsTest ? 'Run Test with this text first' : undefined}
                      className="flex items-center gap-1.5 px-4 py-2 bg-teal-500 hover:bg-teal-600 disabled:bg-gray-600 disabled:cursor-not-allowed text-white text-sm font-medium rounded-lg"
                    >
                      {saveMutation.isPending ? <FiLoader className="animate-spin" size={14} /> : <FiSave size={14} />}
                      Save
                    </button>
                    <button
                      type="button"
                      onClick={handleReset}
                      disabled={busy || !selected.is_edited}
                      className={`flex items-center gap-1.5 px-4 py-2 text-sm font-medium rounded-lg border disabled:opacity-50 disabled:cursor-not-allowed ${
                        isDarkMode ? 'border-[#2a2a2a] text-gray-300 hover:bg-[#1a1a1a]' : 'border-gray-200 text-gray-700 hover:bg-gray-50'
                      }`}
                    >
                      <FiRotateCcw size={14} />
                      Reset to original
                    </button>
                    {changed && <span className={`text-xs ${muted}`}>Unsaved changes</span>}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
