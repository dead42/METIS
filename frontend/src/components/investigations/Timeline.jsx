import { useLocation, useParams } from 'react-router-dom'
import { useMissionNavigate } from '../missions/missionScope'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FiClock, FiMessageSquare, FiPaperclip, FiFlag, FiArrowLeft, FiFilter, FiDownload, FiEdit, FiX, FiFile, FiImage, FiCheck, FiLock, FiUserPlus } from 'react-icons/fi'
import { useTheme } from '../../contexts/ThemeContext'
import { getTimeline, getInvestigation, exportTimeline, reorderTimeline, updateComment, updateAttachment } from '../../api/client'
import { format, formatDistanceToNow } from 'date-fns'
import { useState, useEffect, useRef } from 'react'
import toast from 'react-hot-toast'

export default function Timeline() {
  const { id } = useParams()
  const location = useLocation()
  const navigate = useMissionNavigate()
  const { isDarkMode } = useTheme()
  const queryClient = useQueryClient()
  const [filterType, setFilterType] = useState('all')
  const [selectedEvent, setSelectedEvent] = useState(null)
  const [isEditMode, setIsEditMode] = useState(false)
  const [events, setEvents] = useState([])
  const [draggedItem, setDraggedItem] = useState(null)
  const [dragOverItem, setDragOverItem] = useState(null)
  const [isEditingEvent, setIsEditingEvent] = useState(false)
  const [editedEvent, setEditedEvent] = useState(null)
  const [isExporting, setIsExporting] = useState(false)
  const [showFilterDropdown, setShowFilterDropdown] = useState(false)
  const filterRef = useRef(null)
  
  // Handle timeline export
  const handleExport = async (format = 'csv') => {
    setIsExporting(true)
    try {
      const response = await exportTimeline(id, format)
      
      if (format === 'csv') {
        // Download CSV file - response.data is already a Blob from responseType: 'blob'
        const blob = response.data instanceof Blob 
          ? response.data 
          : new Blob([response.data], { type: 'text/csv' })
        const url = window.URL.createObjectURL(blob)
        const link = document.createElement('a')
        
        // Get filename from response headers or generate one
        const contentDisposition = response.headers?.['content-disposition']
        let filename = `timeline_${id}_export.csv`
        if (contentDisposition) {
          const filenameMatch = contentDisposition.match(/filename="?([^"]+)"?/)
          if (filenameMatch) {
            filename = filenameMatch[1]
          }
        }
        
        link.href = url
        link.setAttribute('download', filename)
        document.body.appendChild(link)
        link.click()
        link.remove()
        window.URL.revokeObjectURL(url)
        toast.success('Timeline exported successfully')
      } else {
        // JSON format - just show success
        toast.success('Timeline data exported')
      }
    } catch (error) {
      toast.error('Failed to export timeline')
    } finally {
      setIsExporting(false)
    }
  }

  const { data: investigation, isLoading: loadingInvestigation } = useQuery({
    queryKey: ['investigation', id],
    queryFn: () => getInvestigation(id),
  })

  const { data: timelineData, isLoading: loadingTimeline } = useQuery({
    queryKey: ['timeline', id],
    queryFn: () => getTimeline(id),
  })

  // Sync events state when timeline data loads (replaces deprecated onSuccess)
  useEffect(() => {
    if (timelineData?.events) {
      setEvents(timelineData.events)
    }
  }, [timelineData])

  useEffect(() => {
    const eventId = new URLSearchParams(location.search).get('event')
    if (!eventId || !timelineData?.events) return
    const event = timelineData.events.find(item => String(item.id) === eventId)
    if (event) setSelectedEvent(event)
  }, [location.search, timelineData])

  // Close filter dropdown on click outside
  useEffect(() => {
    const handleClickOutside = (e) => {
      if (filterRef.current && !filterRef.current.contains(e.target)) {
        setShowFilterDropdown(false)
      }
    }
    document.addEventListener('mousedown', handleClickOutside)
    return () => document.removeEventListener('mousedown', handleClickOutside)
  }, [])

  const allEvents = events.length > 0 ? events : (timelineData?.events || [])
  const statistics = timelineData?.statistics || {}
  
  // Filter timeline events
  const timeline = filterType === 'all' 
    ? allEvents 
    : allEvents.filter(event => event.type === filterType)

  // Mutation to save timeline order
  const saveTimelineOrderMutation = useMutation({
    mutationFn: async (orderedEvents) => {
      return reorderTimeline(id, orderedEvents)
    },
    onSuccess: () => {
      toast.success('Timeline order saved successfully')
      queryClient.invalidateQueries({ queryKey: ['timeline', id] })
    },
    onError: (error) => {
      toast.error('Failed to save timeline order: ' + error.message)
    }
  })

  // Mutation to update event (comment or attachment)
  const updateEventMutation = useMutation({
    mutationFn: async ({ eventType, eventId, updates }) => {
      if (eventType === 'comment') {
        return updateComment(eventId, updates)
      } else if (eventType === 'attachment') {
        return updateAttachment(eventId, updates)
      } else {
        throw new Error('Cannot edit this event type')
      }
    },
    onSuccess: () => {
      toast.success('Event updated successfully')
      queryClient.invalidateQueries({ queryKey: ['timeline', id] })
      setIsEditingEvent(false)
      setSelectedEvent(null)
    },
    onError: (error) => {
      toast.error('Failed to update event: ' + error.message)
    }
  })

  if (loadingInvestigation || loadingTimeline) {
    return (
      <div className="flex items-center justify-center min-h-screen">
        <div className="text-center">
          <div className="spinner mb-4"></div>
          <p className={isDarkMode ? 'text-gray-400' : 'text-gray-600'}>Loading timeline...</p>
        </div>
      </div>
    )
  }

  // Calculate total duration
  const duration = statistics.duration_minutes || 0
  const durationDays = Math.floor(duration / 1440)
  const durationHours = Math.floor((duration % 1440) / 60)
  const durationMins = duration % 60
  const durationText = durationDays > 0
    ? `${durationDays}d ${durationHours}h ${durationMins}m`
    : durationHours > 0 
      ? `${durationHours}h ${durationMins}m` 
      : `${durationMins}m`

  const getEventColor = (event) => {
    if (event.type === 'creation') return 'bg-red-500'
    if (event.type === 'assignment') return 'bg-blue-600'
    if (event.type === 'comment') {
      if (event.comment_type === 'status_change') return 'bg-amber-500'
      if (event.comment_type === 'update') return 'bg-cyan-500'
      if (event.comment_type === 'finding') return 'bg-blue-500'
      return 'bg-blue-400'
    }
    if (event.type === 'attachment') return 'bg-purple-500'
    return 'bg-gray-500'
  }

  const getEventIcon = (event) => {
    if (event.type === 'creation') return FiClock
    if (event.type === 'assignment') return FiUserPlus
    if (event.type === 'comment') return FiMessageSquare
    if (event.type === 'attachment') return FiPaperclip
    return FiClock
  }

  const getEventLabel = (event) => {
    if (event.type === 'creation') return 'Incident Created'
    if (event.type === 'assignment') return 'Analyst Assignment'
    if (event.type === 'comment') {
      if (event.comment_type === 'update') return 'Update'
      if (event.comment_type === 'finding') return 'Finding'
      return 'Comment'
    }
    if (event.type === 'attachment') return 'Evidence'
    return 'Event'
  }

  const getEventSubtitle = (event) => {
    if (event.type === 'creation') return 'Investigation start'
    if (event.type === 'assignment') return 'Assignment change'
    if (event.type === 'comment') {
      if (event.comment_type === 'status_change') return 'Status change'
      if (event.comment_type === 'update') return 'Progress update'
      if (event.comment_type === 'finding') return 'Analysis finding'
      if (event.comment_type === 'note') return 'Analyst note'
      return 'Comment'
    }
    if (event.type === 'attachment') return 'File attachment'
    return ''
  }

  const isImageFile = (filename) => {
    if (!filename) return false
    const ext = filename.toLowerCase().split('.').pop()
    return ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'svg'].includes(ext)
  }

  const getFileIcon = (filename) => {
    if (isImageFile(filename)) return FiImage
    return FiFile
  }

  const getAttachmentUrl = (attachmentId) => {
    return `/api/attachments/${attachmentId}/download`
  }

  const handleDragStart = (e, index) => {
    setDraggedItem(index)
    e.dataTransfer.effectAllowed = 'move'
  }

  const handleDragOver = (e, index) => {
    e.preventDefault()
    e.dataTransfer.dropEffect = 'move'
    setDragOverItem(index)
  }

  const handleDrop = (e, dropIndex) => {
    e.preventDefault()
    if (draggedItem === null || draggedItem === dropIndex) {
      setDraggedItem(null)
      setDragOverItem(null)
      return
    }

    const newEvents = [...allEvents]
    const draggedEvent = newEvents[draggedItem]
    
    // Remove dragged item
    newEvents.splice(draggedItem, 1)
    // Insert at new position
    newEvents.splice(dropIndex, 0, draggedEvent)
    
    setEvents(newEvents)
    setDraggedItem(null)
    setDragOverItem(null)
  }

  const handleDragEnd = () => {
    setDraggedItem(null)
    setDragOverItem(null)
  }

  const saveTimelineOrder = () => {
    // Map events to their IDs and new order positions
    const orderedEvents = allEvents.map((event, index) => ({
      id: event.id,
      type: event.type,
      timeline_order: index
    }))
    saveTimelineOrderMutation.mutate(orderedEvents)
    setIsEditMode(false)
  }

  const handleEditEvent = () => {
    setEditedEvent({
      content: selectedEvent.content || '',
      description: selectedEvent.description || '',
      comment_type: selectedEvent.comment_type || 'update'
    })
    setIsEditingEvent(true)
  }

  const handleSaveEvent = () => {
    if (!selectedEvent) return
    
    const eventType = selectedEvent.type
    const eventId = eventType === 'comment' ? selectedEvent.comment_id : selectedEvent.attachment_id
    
    const updates = {}
    
    if (eventType === 'comment') {
      updates.comment = editedEvent.content
      updates.comment_type = editedEvent.comment_type
    } else if (eventType === 'attachment') {
      updates.description = editedEvent.description
    }
    
    updateEventMutation.mutate({ eventType, eventId, updates })
  }

  const handleCancelEdit = () => {
    setIsEditingEvent(false)
    setEditedEvent(null)
  }

  return (
    <div className={`min-h-screen ${isDarkMode ? 'bg-[#0f1419]' : 'bg-gray-50'}`}>
      <div className="w-full space-y-6">
        {/* Header */}
        <div className={`${isDarkMode ? 'bg-[#1a2332]' : 'bg-white'} rounded-lg p-6 shadow-sm`}>
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-4">
              <button
                onClick={() => navigate(`/investigations/${id}`)}
                className={`p-2 rounded-lg ${isDarkMode ? 'bg-[#0f1419] hover:bg-[#2a3442]' : 'bg-gray-100 hover:bg-gray-200'} transition-colors`}
              >
                <FiArrowLeft className={isDarkMode ? 'text-gray-300' : 'text-gray-700'} />
              </button>
              <div>
                <div className="flex items-center gap-3">
                  <h1 className="text-2xl font-bold dark:text-white text-gray-900">
                    Incident Response Timeline
                  </h1>
                  {investigation?.locked_for_editing && (
                    <span className="inline-flex items-center gap-1 px-2 py-1 rounded text-xs font-semibold bg-red-500/20 text-red-500 border border-red-500/30">
                      <FiLock size={12} />
                      Locked
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-4 mt-2">
                  <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                    {investigation?.title}
                  </p>
                  <span className={`text-sm flex items-center gap-1 ${isDarkMode ? 'text-teal-400' : 'text-teal-600'}`}>
                    <FiClock size={14} />
                    Total Duration: {durationText}
                  </span>
                  <span className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>
                    {timeline.length} Events
                  </span>
                </div>
              </div>
            </div>
            <div className="flex items-center gap-3">
              <div className="relative" ref={filterRef}>
                <button 
                  onClick={() => setShowFilterDropdown(!showFilterDropdown)}
                  className={`btn-secondary flex items-center gap-2 ${filterType !== 'all' ? 'ring-2 ring-teal-500' : ''}`}
                >
                  <FiFilter size={16} />
                  {filterType === 'all' ? 'Filters' : filterType.charAt(0).toUpperCase() + filterType.slice(1)}
                </button>
                {showFilterDropdown && (
                  <div className={`absolute right-0 top-full mt-2 w-48 rounded-lg shadow-lg border z-50 ${isDarkMode ? 'bg-[#1a2332] border-gray-700' : 'bg-white border-gray-200'}`}>
                    {[
                      { value: 'all', label: 'All Events' },
                      { value: 'creation', label: 'Creation' },
                      { value: 'comment', label: 'Comments' },
                      { value: 'attachment', label: 'Attachments' },
                      { value: 'assignment', label: 'Assignments' },
                      { value: 'status_change', label: 'Status Changes' },
                      { value: 'update', label: 'Field Updates' },
                    ].map(option => (
                      <button
                        key={option.value}
                        onClick={() => {
                          setFilterType(option.value)
                          setShowFilterDropdown(false)
                        }}
                        className={`w-full text-left px-4 py-2 text-sm transition-colors ${
                          filterType === option.value
                            ? isDarkMode ? 'bg-teal-500/20 text-teal-400' : 'bg-teal-50 text-teal-600'
                            : isDarkMode ? 'text-gray-300 hover:bg-[#2a3442]' : 'text-gray-700 hover:bg-gray-50'
                        } first:rounded-t-lg last:rounded-b-lg`}
                      >
                        {option.label}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <button 
                onClick={() => handleExport('csv')}
                disabled={isExporting}
                className="btn-secondary flex items-center gap-2"
              >
                <FiDownload size={16} />
                {isExporting ? 'Exporting...' : 'Export'}
              </button>
              {isEditMode && (
                <button 
                  onClick={saveTimelineOrder}
                  disabled={saveTimelineOrderMutation.isPending}
                  className="btn-primary flex items-center gap-2"
                >
                  <FiCheck size={16} />
                  {saveTimelineOrderMutation.isPending ? 'Saving...' : 'Save Changes'}
                </button>
              )}
              <button 
                onClick={() => {
                  if (isEditMode) {
                    // Reset to original order
                    setEvents(timelineData?.events || [])
                  }
                  setIsEditMode(!isEditMode)
                }}
                disabled={investigation?.locked_for_editing}
                className={`${isEditMode ? 'btn-secondary' : 'btn-secondary'} flex items-center gap-2 ${investigation?.locked_for_editing ? 'opacity-50 cursor-not-allowed' : ''}`}
                title={investigation?.locked_for_editing ? 'Investigation is locked for editing' : ''}
              >
                {isEditMode ? <FiX size={16} /> : investigation?.locked_for_editing ? <FiLock size={16} /> : <FiEdit size={16} />}
                {isEditMode ? 'Cancel' : 'Edit Timeline'}
              </button>
            </div>
          </div>
        </div>

        {/* Statistics Cards */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className={`${isDarkMode ? 'bg-[#1a2332]' : 'bg-white'} rounded-lg p-6 shadow-sm`}>
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-gray-400 mb-1">Total Events</p>
                <p className="text-3xl font-bold dark:text-white text-gray-900">{statistics.total_events || 0}</p>
              </div>
              <div className="w-12 h-12 bg-teal-500/20 rounded-full flex items-center justify-center">
                <FiClock className="text-teal-500" size={24} />
              </div>
            </div>
          </div>
          <div className={`${isDarkMode ? 'bg-[#1a2332]' : 'bg-white'} rounded-lg p-6 shadow-sm`}>
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-gray-400 mb-1">Comments</p>
                <p className="text-3xl font-bold dark:text-white text-gray-900">{statistics.total_comments || 0}</p>
              </div>
              <div className="w-12 h-12 bg-blue-500/20 rounded-full flex items-center justify-center">
                <FiMessageSquare className="text-blue-500" size={24} />
              </div>
            </div>
          </div>
          <div className={`${isDarkMode ? 'bg-[#1a2332]' : 'bg-white'} rounded-lg p-6 shadow-sm`}>
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-gray-400 mb-1">Attachments</p>
                <p className="text-3xl font-bold dark:text-white text-gray-900">{statistics.total_attachments || 0}</p>
              </div>
              <div className="w-12 h-12 bg-yellow-500/20 rounded-full flex items-center justify-center">
                <FiPaperclip className="text-yellow-500" size={24} />
              </div>
            </div>
          </div>
          <div className={`${isDarkMode ? 'bg-[#1a2332]' : 'bg-white'} rounded-lg p-6 shadow-sm`}>
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-gray-400 mb-1">Analysts</p>
                <p className="text-3xl font-bold dark:text-white text-gray-900">{statistics.unique_analysts || 0}</p>
              </div>
              <div className="w-12 h-12 bg-green-500/20 rounded-full flex items-center justify-center">
                <FiFlag className="text-green-500" size={24} />
              </div>
            </div>
          </div>
        </div>

        {/* Timeline Visualization */}
        <div className={`${isDarkMode ? 'bg-[#1a2332]' : 'bg-white'} rounded-lg p-8 shadow-sm`}>
          {isEditMode && (
            <div className={`mb-6 p-4 rounded-lg ${isDarkMode ? 'bg-blue-900/20 border border-blue-800' : 'bg-blue-50 border border-blue-200'}`}>
              <p className={`text-sm ${isDarkMode ? 'text-blue-300' : 'text-blue-800'}`}>
                📝 Edit Mode Active: Drag and drop event cards to reorder the timeline
              </p>
            </div>
          )}
          
          {timeline.length > 0 ? (
            <div className="space-y-8">
              {/* Horizontal Timeline */}
              <div className="relative group">
                {/* Left fade indicator */}
                <div className={`absolute left-0 top-0 bottom-0 w-12 z-10 pointer-events-none bg-gradient-to-r ${isDarkMode ? 'from-[#0a0a0a]' : 'from-gray-50'} to-transparent opacity-0 group-hover:opacity-100 transition-opacity`} />
                {/* Right fade indicator */}
                <div className={`absolute right-0 top-0 bottom-0 w-12 z-10 pointer-events-none bg-gradient-to-l ${isDarkMode ? 'from-[#0a0a0a]' : 'from-gray-50'} to-transparent opacity-0 group-hover:opacity-100 transition-opacity`} />
                <div className="relative overflow-x-auto pb-6 scrollbar-thin">
                <div className="flex items-start gap-6 min-w-max px-4 pt-4">
                  {timeline.map((event, index) => {
                    const EventIcon = getEventIcon(event)
                    const eventColor = getEventColor(event)
                    const FileIcon = event.type === 'attachment' ? getFileIcon(event.filename) : null
                    const isDragging = draggedItem === index
                    const isDragOver = dragOverItem === index
                    
                    return (
                      <div 
                        key={event.id} 
                        className={`relative flex flex-col items-center ${isEditMode ? 'cursor-move' : 'cursor-pointer'} transition-all ${
                          isDragging ? 'opacity-50 scale-95' : isDragOver ? 'scale-105' : 'hover:scale-105'
                        } ${isDragOver ? 'ring-2 ring-blue-500 rounded-lg' : ''}`}
                        style={{ minWidth: '200px', maxWidth: '200px' }}
                        onClick={() => !isEditMode && setSelectedEvent(event)}
                        draggable={isEditMode && !event.locked}
                        onDragStart={(e) => isEditMode && !event.locked && handleDragStart(e, index)}
                        onDragOver={(e) => isEditMode && handleDragOver(e, index)}
                        onDrop={(e) => isEditMode && handleDrop(e, index)}
                        onDragEnd={handleDragEnd}
                      >
                        {/* Flag with Icon - Fixed container to prevent cutoff */}
                        <div className="relative mb-4 w-16 h-16 flex items-center justify-center">
                          <FiFlag size={48} className={`${eventColor.replace('bg-', 'text-')} drop-shadow-lg`} />
                          <div className={`absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 mt-1 w-8 h-8 rounded-full ${eventColor} flex items-center justify-center shadow-lg ring-2 ring-white/20`}>
                            <EventIcon size={16} className="text-white" />
                          </div>
                          <div className="absolute -top-1 -right-1 w-6 h-6 rounded-full bg-white dark:bg-gray-700 text-xs font-bold flex items-center justify-center text-gray-800 dark:text-gray-200 shadow-lg border-2 border-gray-200 dark:border-gray-600">
                            {index + 1}
                          </div>
                        </div>

                        {/* Timeline connector */}
                        {index < timeline.length - 1 && (
                          <div 
                            className={`absolute top-[30px] h-0.5 ${isDarkMode ? 'bg-gray-700' : 'bg-gray-300'}`} 
                            style={{ left: '60%', width: 'calc(100% - 20%)', zIndex: 0 }}
                          ></div>
                        )}

                        {/* Event Card */}
                        <div className={`${isDarkMode ? 'bg-[#0f1419] border-gray-700' : 'bg-gray-50 border-gray-200'} border rounded-lg p-4 w-full shadow-sm hover:shadow-md transition-shadow`}>
                          <div className={`inline-block px-2 py-1 rounded text-xs font-semibold mb-2 ${eventColor} text-white`}>
                            {getEventLabel(event)}
                          </div>
                          
                          {/* Attachment Preview */}
                          {event.type === 'attachment' && event.filename && (
                            <div className="mb-3">
                              {isImageFile(event.filename) ? (
                                <div className={`w-full h-32 ${isDarkMode ? 'bg-gray-800' : 'bg-gray-100'} rounded-lg overflow-hidden`}>
                                  <img 
                                    src={getAttachmentUrl(event.attachment_id)} 
                                    alt={event.filename}
                                    className="w-full h-full object-cover"
                                    onError={(e) => {
                                      e.target.style.display = 'none'
                                      e.target.nextSibling.style.display = 'flex'
                                    }}
                                  />
                                  <div className={`hidden w-full h-full items-center justify-center ${isDarkMode ? 'bg-gray-800' : 'bg-gray-100'}`}>
                                    <FiImage size={32} className="text-gray-500" />
                                  </div>
                                </div>
                              ) : (
                                <div className={`w-full h-32 ${isDarkMode ? 'bg-gray-800' : 'bg-gray-100'} rounded-lg flex flex-col items-center justify-center`}>
                                  {FileIcon && <FileIcon size={32} className="text-gray-400 mb-2" />}
                                  <p className="text-xs text-gray-400 text-center px-2 truncate w-full">
                                    {event.filename}
                                  </p>
                                </div>
                              )}
                            </div>
                          )}
                          
                          <h4 className="font-medium dark:text-white text-gray-900 text-sm mb-2 line-clamp-2">
                            {event.title}
                          </h4>
                          <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'} mb-2`}>
                            {getEventSubtitle(event)}
                          </p>
                          {event.content && (
                            <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'} line-clamp-3 mb-3`}>
                              {event.content}
                            </p>
                          )}
                          <div className="space-y-1">
                            <p className={`text-xs font-medium ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                              {event.timestamp ? format(new Date(event.timestamp), 'MMM d, HH:mm') : 'N/A'}
                            </p>
                            {event.analyst && (
                              <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'}`}>
                                👤 {event.analyst}
                              </p>
                            )}
                          </div>
                        </div>
                      </div>
                    )
                  })}
                </div>
              </div>
              </div>

              {/* Scroll hint */}
              <div className="text-center mt-2">
                <p className={`text-xs ${isDarkMode ? 'text-gray-600' : 'text-gray-400'} flex items-center justify-center gap-2`}>
                  <span>←</span> Scroll to view all events <span>→</span>
                </p>
              </div>
            </div>
          ) : (
            <div className="text-center py-16">
              <FiClock className={`mx-auto ${isDarkMode ? 'text-gray-600' : 'text-gray-400'} mb-4`} size={64} />
              <p className={`text-lg ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>No timeline events yet</p>
            </div>
          )}
        </div>

        {/* Timeline Legend */}
        <div className={`${isDarkMode ? 'bg-[#1a2332]' : 'bg-white'} rounded-lg p-6 shadow-sm`}>
          <h3 className="font-semibold mb-4 dark:text-white text-gray-900">Timeline Legend</h3>
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 bg-red-500 rounded-full flex items-center justify-center shrink-0">
                <FiClock size={20} className="text-white" />
              </div>
              <div>
                <p className="font-medium dark:text-white text-gray-900 text-sm">Incident Created</p>
                <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Investigation start</p>
              </div>
            </div>
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 bg-blue-600 rounded-full flex items-center justify-center shrink-0">
                <FiUserPlus size={20} className="text-white" />
              </div>
              <div>
                <p className="font-medium dark:text-white text-gray-900 text-sm">Assignment</p>
                <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Analyst assigned</p>
              </div>
            </div>
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 bg-cyan-500 rounded-full flex items-center justify-center shrink-0">
                <FiMessageSquare size={20} className="text-white" />
              </div>
              <div>
                <p className="font-medium dark:text-white text-gray-900 text-sm">Update</p>
                <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Progress update</p>
              </div>
            </div>
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 bg-blue-500 rounded-full flex items-center justify-center shrink-0">
                <FiMessageSquare size={20} className="text-white" />
              </div>
              <div>
                <p className="font-medium dark:text-white text-gray-900 text-sm">Finding</p>
                <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Analysis finding</p>
              </div>
            </div>
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 bg-blue-400 rounded-full flex items-center justify-center shrink-0">
                <FiMessageSquare size={20} className="text-white" />
              </div>
              <div>
                <p className="font-medium dark:text-white text-gray-900 text-sm">Note</p>
                <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>Analyst note</p>
              </div>
            </div>
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 bg-purple-500 rounded-full flex items-center justify-center shrink-0">
                <FiPaperclip size={20} className="text-white" />
              </div>
              <div>
                <p className="font-medium dark:text-white text-gray-900 text-sm">Evidence</p>
                <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'}`}>File attachment</p>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Event Detail Modal */}
      {selectedEvent && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4" onClick={() => setSelectedEvent(null)}>
          <div 
            className={`${isDarkMode ? 'bg-[#1a2332]' : 'bg-white'} rounded-lg max-w-3xl w-full max-h-[90vh] overflow-y-auto`}
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div className={`sticky top-0 ${isDarkMode ? 'bg-[#1a2332]' : 'bg-white'} border-b ${isDarkMode ? 'border-gray-700' : 'border-gray-200'} p-6 flex items-start justify-between`}>
              <div className="flex-1">
                <div className="flex items-center gap-3 mb-2">
                  <div className={`w-10 h-10 rounded-full ${getEventColor(selectedEvent)} flex items-center justify-center`}>
                    {(() => {
                      const Icon = getEventIcon(selectedEvent)
                      return <Icon size={20} className="text-white" />
                    })()}
                  </div>
                  <div>
                    <h2 className="text-2xl font-bold dark:text-white text-gray-900">
                      {selectedEvent.title}
                    </h2>
                    <div className="flex items-center gap-3 mt-1">
                      <span className={`inline-block px-2 py-1 rounded text-xs font-semibold ${getEventColor(selectedEvent)} text-white`}>
                        {getEventLabel(selectedEvent)}
                      </span>
                      {selectedEvent.comment_type && (
                        <span className="badge badge-status-progress text-xs">
                          {selectedEvent.comment_type.replace('_', ' ')}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                {!selectedEvent.locked && !isEditingEvent && (
                  <button 
                    onClick={handleEditEvent}
                    disabled={investigation?.locked_for_editing}
                    className={`btn-secondary flex items-center gap-2 ${investigation?.locked_for_editing ? 'opacity-50 cursor-not-allowed' : ''}`}
                    title={investigation?.locked_for_editing ? 'Investigation is locked for editing' : ''}
                  >
                    {investigation?.locked_for_editing ? <FiLock size={16} /> : <FiEdit size={16} />}
                    Edit
                  </button>
                )}
                <button 
                  onClick={() => {
                    setSelectedEvent(null)
                    setIsEditingEvent(false)
                    setEditedEvent(null)
                  }}
                  className={`p-2 rounded-lg ${isDarkMode ? 'hover:bg-gray-700' : 'hover:bg-gray-100'} transition-colors`}
                >
                  <FiX size={24} className={isDarkMode ? 'text-gray-400' : 'text-gray-600'} />
                </button>
              </div>
            </div>

            {/* Modal Content */}
            <div className="p-6 space-y-6">
              {/* Timestamp and Analyst Info */}
              <div className={`${isDarkMode ? 'bg-[#0f1419]' : 'bg-gray-50'} rounded-lg p-4 grid grid-cols-2 gap-4`}>
                <div>
                  <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'} mb-1`}>Timestamp</p>
                  <p className="font-medium dark:text-white text-gray-900">
                    {selectedEvent.timestamp ? format(new Date(selectedEvent.timestamp), 'MMMM dd, yyyy HH:mm:ss') : 'N/A'}
                  </p>
                  <p className={`text-xs ${isDarkMode ? 'text-gray-500' : 'text-gray-500'} mt-1`}>
                    {selectedEvent.timestamp ? formatDistanceToNow(new Date(selectedEvent.timestamp), { addSuffix: true }) : ''}
                  </p>
                </div>
                {selectedEvent.analyst && (
                  <div>
                    <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'} mb-1`}>Analyst</p>
                    <p className="font-medium dark:text-white text-gray-900">{selectedEvent.analyst}</p>
                  </div>
                )}
              </div>

              {/* Attachment Preview (for attachments) */}
              {selectedEvent.type === 'attachment' && selectedEvent.filename && (
                <div>
                  <h3 className="font-semibold dark:text-white text-gray-900 mb-3">Attachment</h3>
                  {isImageFile(selectedEvent.filename) ? (
                    <div className={`rounded-lg overflow-hidden ${isDarkMode ? 'bg-gray-900' : 'bg-gray-100'}`}>
                      <img 
                        src={getAttachmentUrl(selectedEvent.attachment_id)} 
                        alt={selectedEvent.filename}
                        className="w-full max-h-96 object-contain"
                        onError={(e) => {
                          e.target.style.display = 'none'
                          e.target.nextSibling.style.display = 'flex'
                        }}
                      />
                      <div className={`hidden w-full h-64 items-center justify-center ${isDarkMode ? 'bg-gray-800' : 'bg-gray-100'}`}>
                        <div className="text-center">
                          <FiImage size={48} className="text-gray-500 mx-auto mb-2" />
                          <p className="text-gray-400">Unable to load image</p>
                        </div>
                      </div>
                    </div>
                  ) : (
                    <div className={`${isDarkMode ? 'bg-[#0f1419]' : 'bg-gray-50'} rounded-lg p-6 text-center`}>
                      <FiFile size={48} className={`${isDarkMode ? 'text-gray-400' : 'text-gray-500'} mx-auto mb-3`} />
                      <p className="font-medium dark:text-white text-gray-900 mb-2">{selectedEvent.filename}</p>
                      {selectedEvent.file_size && (
                        <p className={`text-sm ${isDarkMode ? 'text-gray-400' : 'text-gray-600'} mb-4`}>
                          {(selectedEvent.file_size / 1024).toFixed(1)} KB
                        </p>
                      )}
                      <a 
                        href={getAttachmentUrl(selectedEvent.attachment_id)}
                        download={selectedEvent.filename}
                        className="btn-primary inline-flex items-center gap-2"
                      >
                        <FiDownload size={16} />
                        Download File
                      </a>
                    </div>
                  )}
                </div>
              )}

              {/* Content/Description */}
              {(selectedEvent.content || isEditingEvent) && (
                <div>
                  <h3 className="font-semibold dark:text-white text-gray-900 mb-3">
                    {selectedEvent.type === 'attachment' ? 'Description' : 'Content'}
                  </h3>
                  {isEditingEvent && selectedEvent.type === 'comment' ? (
                    <textarea
                      value={editedEvent.content}
                      onChange={(e) => setEditedEvent({ ...editedEvent, content: e.target.value })}
                      className={`w-full h-32 rounded-lg p-4 ${isDarkMode ? 'bg-[#0f1419] text-gray-300 border-gray-700' : 'bg-gray-50 text-gray-700 border-gray-300'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
                      placeholder="Enter content..."
                    />
                  ) : (
                    <div className={`${isDarkMode ? 'bg-[#0f1419]' : 'bg-gray-50'} rounded-lg p-4`}>
                      <p className={`whitespace-pre-wrap ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                        {selectedEvent.content}
                      </p>
                    </div>
                  )}
                </div>
              )}

              {/* Comment Type selector for comments in edit mode */}
              {isEditingEvent && selectedEvent.type === 'comment' && (
                <div>
                  <h3 className="font-semibold dark:text-white text-gray-900 mb-3">Comment Type</h3>
                  <select
                    value={editedEvent.comment_type}
                    onChange={(e) => setEditedEvent({ ...editedEvent, comment_type: e.target.value })}
                    className={`w-full rounded-lg p-3 ${isDarkMode ? 'bg-[#0f1419] text-gray-300 border-gray-700' : 'bg-gray-50 text-gray-700 border-gray-300'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
                  >
                    <option value="update">Update</option>
                    <option value="finding">Finding</option>
                    <option value="note">Note</option>
                    <option value="status_change">Status Change</option>
                  </select>
                </div>
              )}

              {/* Additional Description field for attachments */}
              {(selectedEvent.description || (isEditingEvent && selectedEvent.type === 'attachment')) && (
                <div>
                  <h3 className="font-semibold dark:text-white text-gray-900 mb-3">Notes</h3>
                  {isEditingEvent && selectedEvent.type === 'attachment' ? (
                    <textarea
                      value={editedEvent.description}
                      onChange={(e) => setEditedEvent({ ...editedEvent, description: e.target.value })}
                      className={`w-full h-32 rounded-lg p-4 ${isDarkMode ? 'bg-[#0f1419] text-gray-300 border-gray-700' : 'bg-gray-50 text-gray-700 border-gray-300'} border focus:ring-2 focus:ring-teal-500 focus:border-transparent`}
                      placeholder="Enter notes or description..."
                    />
                  ) : (
                    <div className={`${isDarkMode ? 'bg-[#0f1419]' : 'bg-gray-50'} rounded-lg p-4`}>
                      <p className={`${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
                        {selectedEvent.description}
                      </p>
                    </div>
                  )}
                </div>
              )}

              {/* File Type and Size (for attachments) */}
              {selectedEvent.type === 'attachment' && (selectedEvent.file_type || selectedEvent.file_size) && (
                <div className={`${isDarkMode ? 'bg-[#0f1419]' : 'bg-gray-50'} rounded-lg p-4`}>
                  <div className="grid grid-cols-2 gap-4">
                    {selectedEvent.file_type && (
                      <div>
                        <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'} mb-1`}>File Type</p>
                        <p className="font-medium dark:text-white text-gray-900">{selectedEvent.file_type}</p>
                      </div>
                    )}
                    {selectedEvent.file_size && (
                      <div>
                        <p className={`text-xs ${isDarkMode ? 'text-gray-400' : 'text-gray-600'} mb-1`}>File Size</p>
                        <p className="font-medium dark:text-white text-gray-900">
                          {(selectedEvent.file_size / 1024).toFixed(1)} KB
                        </p>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* Save/Cancel buttons in edit mode */}
              {isEditingEvent && (
                <div className="flex items-center justify-end gap-3 pt-4 border-t" style={{ borderColor: isDarkMode ? '#374151' : '#e5e7eb' }}>
                  <button 
                    onClick={handleCancelEdit}
                    disabled={updateEventMutation.isPending}
                    className="btn-secondary"
                  >
                    Cancel
                  </button>
                  <button 
                    onClick={handleSaveEvent}
                    disabled={updateEventMutation.isPending}
                    className="btn-primary flex items-center gap-2"
                  >
                    <FiCheck size={16} />
                    {updateEventMutation.isPending ? 'Saving...' : 'Save Changes'}
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
