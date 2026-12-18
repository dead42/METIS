import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { FiCpu, FiRefreshCw, FiFileText, FiSearch, FiX } from 'react-icons/fi'
import toast from 'react-hot-toast'
import { refreshAITriage, aiDraftClosingSummary, createComment, describeAIError } from '../../api/client'
import { useTheme } from '../../contexts/ThemeContext'
import { useMissionId } from '../missions/missionScope'

const isAIComment = (comment) => String(comment.comment_type || '').startsWith('ai_')
const time = (value) => (value ? new Date(value).getTime() : 0)

/**
 * AIFollowUps offers the next AI step when the case changes. Nothing here
 * runs on its own: each offer is one click, and drafted text is reviewed and
 * edited by the analyst before it is posted.
 */
export default function AIFollowUps(props) {
  const missionId = useMissionId()
  return <ScopedAIFollowUps key={`${missionId || 'global'}:${props.investigation?.id}`}
    {...props} missionId={missionId} />
}

function ScopedAIFollowUps({
  investigation, comments = [], attachments = [], user,
  textChanged = false, onExtractIOCs, extractPending = false, onDismissExtract, missionId,
}) {
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const investigationId = investigation?.id
  const [briefingRequested, setBriefingRequested] = useState(false)
  const [closingDraft, setClosingDraft] = useState(null)
  const [closingDismissed, setClosingDismissed] = useState(false)
  const timers = useRef([])
  const active = useRef(true)

  useEffect(() => {
    active.current = true
    return () => {
      active.current = false
      timers.current.forEach(clearTimeout)
    }
  }, [])

  // Evidence added after the most recent AI briefing
  const evidence = useMemo(() => {
    const lastBriefing = Math.max(0, ...comments.filter((c) => c.comment_type === 'ai_triage').map((c) => time(c.created_at)))
    const newComments = comments.filter((c) => !isAIComment(c) && time(c.created_at) > lastBriefing).length
    const newAttachments = attachments.filter((a) => time(a.created_at) > lastBriefing).length
    return { hasBriefing: lastBriefing > 0, newComments, newAttachments }
  }, [comments, attachments])

  const refreshMutation = useMutation({
    mutationFn: () => refreshAITriage(investigationId, missionId),
    onSuccess: () => {
      if (!active.current) return
      setBriefingRequested(true)
      toast.success('Briefing requested. It will appear in the comments when ready.')
      // The briefing is posted in the background; pick it up without a reload.
      timers.current = [45000, 120000, 240000].map((delay) => setTimeout(() => {
        queryClient.invalidateQueries({ queryKey: ['comments', String(investigationId)] })
        queryClient.invalidateQueries({ queryKey: ['comments', investigationId] })
        queryClient.invalidateQueries({ queryKey: ['timeline', String(investigationId)] })
      }, delay))
    },
    onError: (err) => { if (active.current) toast.error(describeAIError(err)) },
  })

  const draftMutation = useMutation({
    mutationFn: () => aiDraftClosingSummary(investigationId, missionId),
    onSuccess: (data) => { if (active.current) setClosingDraft({ text: data.draft, model: data.model }) },
    onError: (err) => { if (active.current) toast.error(describeAIError(err)) },
  })

  const postMutation = useMutation({
    mutationFn: (text) => createComment({
      investigationId,
      analyst: user?.name,
      analyst_id: user?.analyst_id,
      comment_type: 'closing_summary',
      text,
    }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['comments', String(investigationId)] })
      queryClient.invalidateQueries({ queryKey: ['comments', investigationId] })
      if (!active.current) return
      setClosingDraft(null)
      toast.success('Closing summary posted')
    },
    onError: (err) => {
      if (active.current) toast.error(err.response?.data?.detail || err.message || 'Failed to post the summary')
    },
  })

  if (!investigation) return null

  const showBriefing = !briefingRequested
    && (!evidence.hasBriefing || evidence.newComments + evidence.newAttachments > 0)
  const hasClosingSummary = comments.some((c) => c.comment_type === 'closing_summary')
  const showClosing = investigation.status === 'Closed' && !hasClosingSummary && !closingDismissed
  if (!showBriefing && !showClosing && !textChanged && !closingDraft) return null

  const muted = isDarkMode ? 'text-gray-400' : 'text-gray-600'
  const row = `flex items-center justify-between gap-3 p-3 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-gray-50'}`
  const action = 'flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-teal-500 hover:bg-teal-600 text-white disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap'
  const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`

  return (
    <div className="card">
      <div className="flex items-center gap-2 mb-3">
        <FiCpu className="text-teal-500" size={18} />
        <h4 className={`font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>Suggested AI follow-ups</h4>
      </div>
      <div className="space-y-2">
        {showBriefing && (
          <div className={row}>
            <p className={`text-sm ${muted}`}>
              {evidence.hasBriefing
                ? `Added since the last AI briefing: ${[
                    evidence.newComments ? plural(evidence.newComments, 'comment') : null,
                    evidence.newAttachments ? plural(evidence.newAttachments, 'attachment') : null,
                  ].filter(Boolean).join(' and ')}. The briefing does not reflect them.`
                : 'This case has no AI briefing yet.'}
            </p>
            <button type="button" className={action} disabled={refreshMutation.isPending} onClick={() => refreshMutation.mutate()}>
              <FiRefreshCw size={13} className={refreshMutation.isPending ? 'animate-spin' : ''} />
              {evidence.hasBriefing ? 'Refresh briefing' : 'Generate briefing'}
            </button>
          </div>
        )}

        {textChanged && (
          <div className={row}>
            <p className={`text-sm ${muted}`}>Case text was edited. New indicators in it are not in the IOC list until extracted.</p>
            <div className="flex items-center gap-2">
              <button type="button" className={action} disabled={extractPending} onClick={onExtractIOCs}>
                <FiSearch size={13} />{extractPending ? 'Extracting...' : 'Extract IOCs'}
              </button>
              <button type="button" onClick={onDismissExtract} className={muted} aria-label="Dismiss IOC extraction suggestion" title="Dismiss">
                <FiX size={14} />
              </button>
            </div>
          </div>
        )}

        {showClosing && !closingDraft && (
          <div className={row}>
            <p className={`text-sm ${muted}`}>This case is closed and has no closing summary.</p>
            <div className="flex items-center gap-2">
              <button type="button" className={action} disabled={draftMutation.isPending} onClick={() => draftMutation.mutate()}>
                <FiFileText size={13} />{draftMutation.isPending ? 'Drafting...' : 'Draft closing summary'}
              </button>
              <button type="button" onClick={() => setClosingDismissed(true)} className={muted} aria-label="Dismiss closing summary suggestion" title="Dismiss">
                <FiX size={14} />
              </button>
            </div>
          </div>
        )}

        {closingDraft && (
          <div className={`p-3 rounded-lg border ${isDarkMode ? 'border-teal-500/30 bg-teal-500/5' : 'border-teal-200 bg-teal-50'}`}>
            <p className={`text-xs mb-2 ${muted}`}>
              AI draft{closingDraft.model ? ` (${closingDraft.model})` : ''}, written from the case record only. Check it against the evidence and edit it before posting; it is posted under your name.
            </p>
            <textarea
              className="textarea-field"
              rows={10}
              value={closingDraft.text}
              onChange={(e) => setClosingDraft((draft) => ({ ...draft, text: e.target.value }))}
              aria-label="Closing summary draft"
            />
            <div className="flex justify-end gap-2 mt-2">
              <button type="button" className="btn-secondary text-sm" onClick={() => setClosingDraft(null)}>Discard</button>
              <button
                type="button"
                className={action}
                disabled={postMutation.isPending || !closingDraft.text.trim()}
                onClick={() => postMutation.mutate(closingDraft.text.trim())}
              >
                {postMutation.isPending ? 'Posting...' : 'Post as comment'}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
