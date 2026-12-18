import { createContext } from 'react'

export const HuntWorkspaceNavigationContext = createContext({
  hasUnsavedChanges: false,
  setHasUnsavedChanges: () => {},
})
