import { useState, useEffect } from 'react'
import { FiDroplet, FiSave, FiRotateCcw, FiCheck } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import toast from 'react-hot-toast'

export default function ThemeCustomization() {
  const { isDarkMode } = useTheme()
  
  // Color scheme state
  const [colors, setColors] = useState({
    primary: '#14B8A6',
    primaryHover: '#ff8c61',
    success: '#10b981',
    warning: '#f59e0b',
    danger: '#ef4444',
    info: '#3b82f6',
    sidebarBg: '#1a1a1a',
    sidebarHover: '#252525',
    sidebarActive: '#14B8A6',
  })

  const [hasChanges, setHasChanges] = useState(false)

  // Load saved theme on mount
  useEffect(() => {
    const savedTheme = localStorage.getItem('customTheme')
    if (savedTheme) {
      const parsed = JSON.parse(savedTheme)
      setColors(parsed)
      applyThemeToDOM(parsed)
    }
  }, [])

  // Apply theme colors to DOM
  const applyThemeToDOM = (themeColors) => {
    const root = document.documentElement
    root.style.setProperty('--color-primary', themeColors.primary)
    root.style.setProperty('--color-primary-hover', themeColors.primaryHover)
    root.style.setProperty('--color-success', themeColors.success)
    root.style.setProperty('--color-warning', themeColors.warning)
    root.style.setProperty('--color-danger', themeColors.danger)
    root.style.setProperty('--color-info', themeColors.info)
    root.style.setProperty('--color-sidebar-bg', themeColors.sidebarBg)
    root.style.setProperty('--color-sidebar-hover', themeColors.sidebarHover)
    root.style.setProperty('--color-sidebar-active', themeColors.sidebarActive)
  }

  const handleColorChange = (colorKey, value) => {
    setColors(prev => ({ ...prev, [colorKey]: value }))
    setHasChanges(true)
  }

  const isValidHex = (value) => /^#[0-9A-Fa-f]{6}$/.test(value)

  const handleSave = () => {
    const invalidColors = Object.entries(colors).filter(([, v]) => !isValidHex(v))
    if (invalidColors.length > 0) {
      toast.error(`Invalid hex color format: ${invalidColors.map(([k]) => k).join(', ')}. Use #RRGGBB format.`)
      return
    }
    localStorage.setItem('customTheme', JSON.stringify(colors))
    applyThemeToDOM(colors)
    setHasChanges(false)
    toast.success('Theme colors saved successfully!')
  }

  const handleReset = () => {
    const defaultColors = {
      primary: '#14B8A6',
      primaryHover: '#ff8c61',
      success: '#10b981',
      warning: '#f59e0b',
      danger: '#ef4444',
      info: '#3b82f6',
      sidebarBg: '#1a1a1a',
      sidebarHover: '#252525',
      sidebarActive: '#14B8A6',
    }
    setColors(defaultColors)
    localStorage.removeItem('customTheme')
    applyThemeToDOM(defaultColors)
    setHasChanges(false)
    toast.success('Theme reset to defaults!')
  }

  const colorOptions = [
    {
      key: 'primary',
      label: 'Primary Color',
      description: 'Main accent color used for buttons, links, and highlights',
      preview: 'Button'
    },
    {
      key: 'primaryHover',
      label: 'Primary Hover',
      description: 'Color when hovering over primary elements',
      preview: 'Hover'
    },
    {
      key: 'success',
      label: 'Success Color',
      description: 'Used for success messages and resolved investigations',
      preview: 'Success'
    },
    {
      key: 'warning',
      label: 'Warning Color',
      description: 'Used for warnings and medium severity items',
      preview: 'Warning'
    },
    {
      key: 'danger',
      label: 'Danger Color',
      description: 'Used for errors and critical severity items',
      preview: 'Danger'
    },
    {
      key: 'info',
      label: 'Info Color',
      description: 'Used for informational messages and highlights',
      preview: 'Info'
    },
    {
      key: 'sidebarBg',
      label: 'Sidebar Background',
      description: 'Background color for the navigation sidebar',
      preview: 'Sidebar'
    },
    {
      key: 'sidebarHover',
      label: 'Sidebar Hover',
      description: 'Color when hovering over sidebar items',
      preview: 'Hover'
    },
    {
      key: 'sidebarActive',
      label: 'Sidebar Active',
      description: 'Color for the active/selected sidebar item',
      preview: 'Active'
    }
  ]

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className={`p-6 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'} shadow-sm`}>
        <div className="flex items-start justify-between">
          <div className="flex items-center gap-3">
            <div className="p-3 bg-purple-500/10 rounded-lg">
              <FiDroplet className="text-purple-500" size={24} />
            </div>
            <div>
              <h2 className={`text-xl font-bold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                Theme Customization
              </h2>
              <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                Customize the color scheme and appearance of the application
              </p>
              <p className={`text-sm mt-1 ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                These colors are saved only in this browser on this device, not for other users.
              </p>
            </div>
          </div>
          
          <div className="flex gap-2">
            <button
              onClick={handleReset}
              className={`px-4 py-2 rounded-lg flex items-center gap-2 text-sm font-medium transition-colors ${
                isDarkMode
                  ? 'bg-gray-800 text-gray-300 hover:bg-gray-700'
                  : 'bg-gray-100 text-gray-700 hover:bg-gray-200'
              }`}
            >
              <FiRotateCcw size={16} />
              Reset to Default
            </button>
            <button
              onClick={handleSave}
              disabled={!hasChanges}
              className={`px-4 py-2 rounded-lg flex items-center gap-2 text-sm font-medium transition-colors ${
                hasChanges
                  ? 'bg-teal-500 text-white hover:bg-teal-600'
                  : isDarkMode
                    ? 'bg-gray-800 text-gray-500 cursor-not-allowed'
                    : 'bg-gray-100 text-gray-400 cursor-not-allowed'
              }`}
            >
              <FiSave size={16} />
              Save Changes
            </button>
          </div>
        </div>

        {hasChanges && (
          <div className={`mt-4 p-3 rounded-lg flex items-center gap-2 text-sm ${
            isDarkMode ? 'bg-teal-500/10 text-teal-400' : 'bg-teal-50 text-teal-700'
          }`}>
            <FiCheck size={16} />
            You have unsaved changes. Click "Save Changes" to apply them permanently.
          </div>
        )}
      </div>

      {/* Color Options */}
      <div className={`p-6 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'} shadow-sm`}>
        <h3 className={`text-lg font-semibold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
          Color Scheme
        </h3>
        
        <div className="space-y-6">
          {colorOptions.map(option => (
            <div key={option.key} className="space-y-2">
              <div className="flex items-center justify-between">
                <div>
                  <label className={`block font-medium ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
                    {option.label}
                  </label>
                  <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                    {option.description}
                  </p>
                </div>
                <div className="flex items-center gap-3">
                  <div 
                    className="px-4 py-2 rounded-lg font-medium text-white text-sm"
                    style={{ backgroundColor: colors[option.key] }}
                  >
                    {option.preview}
                  </div>
                  <div className="relative">
                    <input
                      type="color"
                      value={colors[option.key]}
                      onChange={(e) => handleColorChange(option.key, e.target.value)}
                      className="h-10 w-20 rounded cursor-pointer border-2 border-gray-300"
                    />
                  </div>
                  <input
                    type="text"
                    value={colors[option.key]}
                    onChange={(e) => handleColorChange(option.key, e.target.value)}
                    placeholder="#000000"
                    className={`w-28 px-3 py-2 rounded-lg text-sm font-mono ${
                      isDarkMode
                        ? 'bg-[#0a0a0a] border-gray-700 text-white'
                        : 'bg-white border-gray-300 text-gray-900'
                    } border focus:outline-none focus:ring-2 focus:ring-teal-500`}
                  />
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Preview Section */}
      <div className={`p-6 rounded-lg ${isDarkMode ? 'bg-[#1a1a1a]' : 'bg-white'} shadow-sm`}>
        <h3 className={`text-lg font-semibold mb-4 ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
          Preview
        </h3>
        
        <div className="space-y-4">
          <div className="flex flex-wrap gap-3">
            <button
              className="px-4 py-2 rounded-lg font-medium text-white transition-colors"
              style={{ backgroundColor: colors.primary }}
              onMouseEnter={(e) => e.target.style.backgroundColor = colors.primaryHover}
              onMouseLeave={(e) => e.target.style.backgroundColor = colors.primary}
            >
              Primary Button
            </button>
            <button
              className="px-4 py-2 rounded-lg font-medium text-white"
              style={{ backgroundColor: colors.success }}
            >
              Success Button
            </button>
            <button
              className="px-4 py-2 rounded-lg font-medium text-white"
              style={{ backgroundColor: colors.warning }}
            >
              Warning Button
            </button>
            <button
              className="px-4 py-2 rounded-lg font-medium text-white"
              style={{ backgroundColor: colors.danger }}
            >
              Danger Button
            </button>
            <button
              className="px-4 py-2 rounded-lg font-medium text-white"
              style={{ backgroundColor: colors.info }}
            >
              Info Button
            </button>
          </div>

          <div className="grid grid-cols-3 gap-3 mt-4">
            <div 
              className="p-4 rounded-lg text-white"
              style={{ backgroundColor: colors.success }}
            >
              <p className="font-semibold">Resolved Investigation</p>
              <p className="text-sm opacity-90">Status indicator preview</p>
            </div>
            <div 
              className="p-4 rounded-lg text-white"
              style={{ backgroundColor: colors.warning }}
            >
              <p className="font-semibold">Medium Severity</p>
              <p className="text-sm opacity-90">Severity indicator preview</p>
            </div>
            <div 
              className="p-4 rounded-lg text-white"
              style={{ backgroundColor: colors.danger }}
            >
              <p className="font-semibold">Critical Alert</p>
              <p className="text-sm opacity-90">Alert indicator preview</p>
            </div>
          </div>
        </div>
      </div>

      {/* Info Box */}
      <div className={`p-4 rounded-lg ${isDarkMode ? 'bg-blue-500/10 border border-blue-500/20' : 'bg-blue-50 border border-blue-200'}`}>
        <p className={`text-sm ${isDarkMode ? 'text-blue-400' : 'text-blue-700'}`}>
          <strong>Note:</strong> Theme customizations are saved locally in your browser. Changes will apply immediately after saving and will persist across sessions.
        </p>
      </div>
    </div>
  )
}
