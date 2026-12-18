import { createElement, useContext, useMemo } from 'react'
import { UNSAFE_NavigationContext, createPath, parsePath, useLocation } from 'react-router-dom'
import { missionIdFromLocation, withMission } from './missionScopeUrls.js'

// BrowserRouter exposes its navigator through this context. Apply scope before
// navigation (and href creation), not in an effect after destination forms mount.
export function WorkspaceNavigationBoundary({ children }) {
  const context = useContext(UNSAFE_NavigationContext)
  const location = useLocation()
  const missionId = missionIdFromLocation(location.pathname, location.search)
  const navigator = useMemo(() => {
    function destination(to, state) {
      const path = typeof to === 'string' ? parsePath(to) : to
      if (!missionId || state?.workspaceScope === 'global' ||
          /^\/missions(?:\/|$)/.test(path.pathname || '') ||
          new URLSearchParams(path.search).has('mission')) return to
      const scoped = withMission(createPath(path), missionId)
      return typeof to === 'string' ? scoped : { ...path, ...parsePath(scoped) }
    }

    return {
      ...context.navigator,
      createHref: (to) => context.navigator.createHref(destination(to)),
      push: (to, state, options) => context.navigator.push(destination(to, state), state, options),
      replace: (to, state, options) => context.navigator.replace(destination(to, state), state, options),
    }
  }, [context.navigator, missionId])

  return createElement(UNSAFE_NavigationContext.Provider, {
    value: { ...context, navigator },
  }, children)
}
