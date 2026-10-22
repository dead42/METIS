import { create } from 'zustand'
import { persist } from 'zustand/middleware'

/**
 * Application Store - Global state management using Zustand
 * Handles recent and saved searches.
 */
export const useAppStore = create(
  persist(
    (set, get) => ({
      // ========================================
      // Correlation Workspace
      // ========================================
      correlationRailOpen: true,
      correlationEntities: [],
      maxCorrelationEntities: 80,
      pivotContext: [],
      maxPivotContext: 10,

      setCorrelationRailOpen: (open) => set({ correlationRailOpen: !!open }),
      toggleCorrelationRail: () => set((state) => ({ correlationRailOpen: !state.correlationRailOpen })),

      addCorrelationEntity: (entity) => {
        if (!entity || !entity.key || !entity.label) return
        set((state) => {
          const existing = state.correlationEntities.filter((e) => e.key !== entity.key)
          const pinned = {
            ...entity,
            pinnedAt: Date.now(),
          }
          return {
            correlationEntities: [pinned, ...existing].slice(0, state.maxCorrelationEntities),
          }
        })
      },

      removeCorrelationEntity: (entityKey) => set((state) => ({
        correlationEntities: state.correlationEntities.filter((e) => e.key !== entityKey),
      })),

      clearCorrelationEntities: () => set({ correlationEntities: [] }),

      addPivotContext: (chip) => {
        if (!chip || !chip.label || !chip.route) return
        set((state) => {
          const dedupeKey = `${chip.label}::${chip.route}`
          const filtered = state.pivotContext.filter((c) => `${c.label}::${c.route}` !== dedupeKey)
          const nextChip = {
            ...chip,
            createdAt: Date.now(),
          }
          return {
            pivotContext: [nextChip, ...filtered].slice(0, state.maxPivotContext),
          }
        })
      },

      removePivotContext: (index) => set((state) => ({
        pivotContext: state.pivotContext.filter((_, i) => i !== index),
      })),

      clearPivotContext: () => set({ pivotContext: [] }),

      // Free-text scratchpad that travels with the pinned entities/pivot
      // trail across pages — lets an analyst jot working context (e.g.
      // "checking C2 beaconing on host X, revisit after IOC sweep") without
      // it living only in one page's local state.
      workspaceNotes: '',
      setWorkspaceNotes: (notes) => set({ workspaceNotes: notes }),

      // One-shot handoff to the global search bar from contextual actions.
      globalSearchRequest: null,
      requestGlobalSearch: (query) => set({ globalSearchRequest: { query, requestedAt: Date.now() } }),
      clearGlobalSearchRequest: () => set({ globalSearchRequest: null }),

      // ========================================
      // Recent Searches
      // ========================================
      recentSearches: [],
      maxRecentSearches: 10,
      
      addRecentSearch: (query, type = 'global') => {
        if (!query?.trim()) return
        set((state) => {
          const newSearch = {
            query: query.trim(),
            type,
            timestamp: Date.now()
          }
          // Remove duplicates and add new search at the beginning
          const filtered = state.recentSearches.filter(
            s => !(s.query.toLowerCase() === query.toLowerCase() && s.type === type)
          )
          return {
            recentSearches: [newSearch, ...filtered].slice(0, state.maxRecentSearches)
          }
        })
      },
      
      removeRecentSearch: (index) => set((state) => ({
        recentSearches: state.recentSearches.filter((_, i) => i !== index)
      })),

      // ========================================
      // Saved Searches
      // ========================================
      savedSearches: [],
      
      addSavedSearch: (searchObj) => set((state) => {
        // B4: Deduplicate — same query + filter combo won't be added twice
        const isDuplicate = state.savedSearches.some(
          s => s.query?.toLowerCase() === searchObj.query?.toLowerCase() && s.filter === searchObj.filter
        )
        if (isDuplicate) return state
        return {
          savedSearches: [...state.savedSearches, {
            ...searchObj,
            id: Date.now().toString(),
            createdAt: Date.now()
          }]
        }
      }),
      
      removeSavedSearch: (idx) => set((state) => ({
        savedSearches: state.savedSearches.filter((_, i) => i !== idx)
      })),

      clearAllSavedSearches: () => set({ savedSearches: [] }),
      clearAllRecentSearches: () => set({ recentSearches: [] }),
    }),
    {
      name: 'metis-storage',
      partialize: (state) => ({
        correlationRailOpen: state.correlationRailOpen,
        correlationEntities: state.correlationEntities,
        pivotContext: state.pivotContext,
        workspaceNotes: state.workspaceNotes,
        recentSearches: state.recentSearches,
        savedSearches: state.savedSearches,
      }),
    }
  )
)

export default useAppStore
