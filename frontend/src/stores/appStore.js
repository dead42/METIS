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
        recentSearches: state.recentSearches,
        savedSearches: state.savedSearches,
      }),
    }
  )
)

export default useAppStore
