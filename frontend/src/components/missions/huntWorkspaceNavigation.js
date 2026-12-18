export function confirmHuntWorkspaceExit(hasUnsavedChanges, confirmDiscard = () => true) {
  return !hasUnsavedChanges || confirmDiscard('This hunt has unsaved changes. Leave without saving?')
}
