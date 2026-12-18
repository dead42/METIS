const asCount = (value, field) => {
  if ((typeof value !== 'number' && typeof value !== 'string') || String(value).trim() === '') {
    throw new Error(`Workspace Intel Request statistics are missing a valid ${field} count.`)
  }
  const count = typeof value === 'number' ? value : Number(value)
  if (!Number.isInteger(count) || count < 0) {
    throw new Error(`Workspace Intel Request statistics are missing a valid ${field} count.`)
  }
  return count
}

export function summarizeMissionInvestigations(investigations) {
  if (!Array.isArray(investigations)) {
    throw new Error('Workspace investigations did not return a complete list.')
  }

  const summary = {
    total: investigations.length,
    open: 0,
    inProgress: 0,
    closed: 0,
    other: 0,
  }

  investigations.forEach((investigation) => {
    if (!investigation || typeof investigation !== 'object' || Array.isArray(investigation)) {
      throw new Error('Workspace investigations contain an invalid record; complete counts are unavailable.')
    }
    const status = String(investigation?.status || '').trim().toLowerCase()
    if (status === 'open') summary.open += 1
    else if (status === 'in progress') summary.inProgress += 1
    else if (status === 'closed') summary.closed += 1
    else summary.other += 1
  })

  return summary
}

export function summarizeMissionIntelStats(stats) {
  if (!stats || typeof stats !== 'object' || Array.isArray(stats)) {
    throw new Error('Workspace Intel Request statistics were not returned.')
  }

  const total = asCount(stats.total, 'total')
  const submitted = asCount(stats.submitted, 'submitted')
  const assigned = asCount(stats.assigned, 'assigned')
  const inProgress = asCount(stats.in_progress, 'in-progress')
  const completed = asCount(stats.completed, 'completed')
  const criticalOpen = asCount(stats.critical_open, 'critical-open')
  const open = submitted + assigned + inProgress
  if (open > total || completed > total || criticalOpen > total) {
    throw new Error('Workspace Intel Request statistics are inconsistent; complete counts are unavailable.')
  }

  return {
    total,
    open,
    completed,
    criticalOpen,
  }
}
