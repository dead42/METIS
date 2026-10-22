// C3/D6: simple word-level LCS diff (old vs new) — no diff library dependency needed.
// Splits on whitespace runs so spacing is preserved as its own "same" token.
// Capped to avoid O(m*n) blowup on very large text; falls back to a pure-addition/
// pure-removal view beyond the cap. Originally introduced in FieldDraftButton.jsx (C3),
// extracted here so other diff views (e.g. rule version diff, D6) can reuse it.
export const DIFF_WORD_CAP = 600

export const diffWords = (oldText, newText) => {
  const oldWords = oldText ? oldText.split(/(\s+)/) : []
  const newWords = newText ? newText.split(/(\s+)/) : []

  if (oldWords.length === 0) {
    return newWords.map((text) => ({ type: 'added', text }))
  }
  if (oldWords.length > DIFF_WORD_CAP || newWords.length > DIFF_WORD_CAP) {
    return [
      ...oldWords.map((text) => ({ type: 'removed', text })),
      ...newWords.map((text) => ({ type: 'added', text })),
    ]
  }

  const m = oldWords.length
  const n = newWords.length
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0))
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      dp[i][j] = oldWords[i] === newWords[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1])
    }
  }

  const result = []
  let i = 0
  let j = 0
  while (i < m && j < n) {
    if (oldWords[i] === newWords[j]) {
      result.push({ type: 'same', text: oldWords[i] })
      i++; j++
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      result.push({ type: 'removed', text: oldWords[i] })
      i++
    } else {
      result.push({ type: 'added', text: newWords[j] })
      j++
    }
  }
  while (i < m) { result.push({ type: 'removed', text: oldWords[i] }); i++ }
  while (j < n) { result.push({ type: 'added', text: newWords[j] }); j++ }
  return result
}

// C3/D6: renders the diff parts with add/remove highlighting.
export const DiffView = ({ oldText, newText }) => {
  const parts = diffWords(oldText, newText)
  return (
    <div className="text-sm whitespace-pre-wrap leading-relaxed">
      {parts.map((part, idx) => {
        if (part.type === 'same') return <span key={idx} className="dark:text-gray-300 text-gray-700">{part.text}</span>
        if (part.type === 'added') return <span key={idx} className="bg-green-500/20 text-green-300 rounded-sm">{part.text}</span>
        return <span key={idx} className="bg-red-500/20 text-red-300 line-through rounded-sm">{part.text}</span>
      })}
    </div>
  )
}
