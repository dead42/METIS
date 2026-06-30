import { useTheme } from '../../contexts/ThemeContext'

function SkeletonPulse({ className = '' }) {
  const { isDarkMode } = useTheme()
  return (
    <div className={`animate-pulse rounded ${isDarkMode ? 'bg-[#2a2a2a]' : 'bg-gray-200'} ${className}`} />
  )
}

export function SkeletonCard({ count = 1 }) {
  const { isDarkMode } = useTheme()
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className={`rounded-xl p-6 border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
          <div className="flex items-center justify-between mb-4">
            <SkeletonPulse className="w-14 h-14 rounded-xl" />
            <SkeletonPulse className="w-16 h-6 rounded" />
          </div>
          <SkeletonPulse className="w-24 h-4 mb-2" />
          <SkeletonPulse className="w-32 h-8 mb-3" />
          <SkeletonPulse className="w-40 h-3" />
        </div>
      ))}
    </div>
  )
}

export function SkeletonTable({ rows = 5, cols = 4 }) {
  const { isDarkMode } = useTheme()
  return (
    <div className={`rounded-xl border overflow-hidden ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
      {/* Header */}
      <div className={`flex gap-4 px-6 py-4 border-b ${isDarkMode ? 'bg-[#111] border-[#2a2a2a]' : 'bg-gray-50 border-gray-200'}`}>
        {Array.from({ length: cols }).map((_, i) => (
          <SkeletonPulse key={i} className={`h-4 rounded ${i === 0 ? 'w-48' : 'w-24'} flex-shrink-0`} />
        ))}
      </div>
      {/* Rows */}
      {Array.from({ length: rows }).map((_, r) => (
        <div key={r} className={`flex gap-4 px-6 py-4 ${r < rows - 1 ? `border-b ${isDarkMode ? 'border-[#2a2a2a]' : 'border-gray-100'}` : ''}`}>
          {Array.from({ length: cols }).map((_, c) => (
            <SkeletonPulse key={c} className={`h-4 rounded ${c === 0 ? 'w-48' : 'w-24'} flex-shrink-0`} />
          ))}
        </div>
      ))}
    </div>
  )
}

export function SkeletonList({ rows = 5 }) {
  const { isDarkMode } = useTheme()
  return (
    <div className="space-y-4">
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className={`rounded-xl p-6 border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
          <div className="flex items-start gap-4">
            <SkeletonPulse className="w-6 h-6 rounded flex-shrink-0" />
            <div className="flex-1">
              <div className="flex items-center gap-3 mb-2">
                <SkeletonPulse className="h-6 w-64 rounded" />
                <SkeletonPulse className="h-5 w-16 rounded-full" />
                <SkeletonPulse className="h-5 w-20 rounded-full" />
              </div>
              <SkeletonPulse className="h-4 w-full max-w-lg rounded mb-3" />
              <div className="flex gap-4">
                <SkeletonPulse className="h-3 w-28 rounded" />
                <SkeletonPulse className="h-3 w-28 rounded" />
              </div>
            </div>
            <SkeletonPulse className="w-20 h-8 rounded-lg flex-shrink-0" />
          </div>
        </div>
      ))}
    </div>
  )
}

export function SkeletonMetrics({ count = 4 }) {
  const { isDarkMode } = useTheme()
  return (
    <div className={`grid grid-cols-2 md:grid-cols-${count} gap-4`}>
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className={`rounded-xl p-6 border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`}>
          <div className="flex items-center justify-between mb-3">
            <SkeletonPulse className="w-12 h-12 rounded-xl" />
          </div>
          <SkeletonPulse className="w-20 h-3 mb-2" />
          <SkeletonPulse className="w-16 h-7" />
        </div>
      ))}
    </div>
  )
}

export { SkeletonPulse }
