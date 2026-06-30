import { useRef, useState, useEffect, useCallback } from 'react'
import { useTheme } from '../../contexts/ThemeContext'

/**
 * ResponsiveTable — horizontal scroll wrapper with scroll indicators.
 * Apply sticky left-0 z-[5] + bg-inherit directly to frozen <th>/<td> cells.
 * 
 * Props:
 *  - children: the <table> element
 *  - className: extra wrapper classes
 */
export default function ResponsiveTable({ children, className = '' }) {
  const { isDarkMode } = useTheme()
  const scrollRef = useRef(null)
  const [canScrollLeft, setCanScrollLeft] = useState(false)
  const [canScrollRight, setCanScrollRight] = useState(false)

  const checkScroll = useCallback(() => {
    const el = scrollRef.current
    if (!el) return
    setCanScrollLeft(el.scrollLeft > 2)
    setCanScrollRight(el.scrollLeft + el.clientWidth < el.scrollWidth - 2)
  }, [])

  useEffect(() => {
    const el = scrollRef.current
    if (!el) return
    checkScroll()
    el.addEventListener('scroll', checkScroll, { passive: true })
    const ro = new ResizeObserver(checkScroll)
    ro.observe(el)
    return () => {
      el.removeEventListener('scroll', checkScroll)
      ro.disconnect()
    }
  }, [checkScroll])

  return (
    <div className={`responsive-table-wrapper ${isDarkMode ? 'dark' : ''} ${className}`}>
      <div className={`responsive-table-fade-left ${canScrollLeft ? 'active' : ''}`} />
      <div className={`responsive-table-fade-right ${canScrollRight ? 'active' : ''}`} />
      <div ref={scrollRef} className="responsive-table-scroll">
        {children}
      </div>
    </div>
  )
}
