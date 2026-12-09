import { useState, useEffect, useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ExclamationTriangleIcon, LinkIcon, ChevronDownIcon, ChevronUpIcon, XMarkIcon } from '@heroicons/react/24/outline';
import apiClient from '../../api/client';

/**
 * SimilarInvestigationsAlert - Real-time detection of similar investigations
 * 
 * Shows inline alerts when the user's input matches existing investigations.
 * Detects IPs, CVEs, MITRE techniques, hostnames, and keyword overlap.
 */
function SimilarInvestigationsAlert({ 
  formData, 
  excludeId = null, 
  onViewInvestigation = null,
  minScore = 0.15,
  debounceMs = 800 
}) {
  const [searchText, setSearchText] = useState('');
  const [isExpanded, setIsExpanded] = useState(false);
  const [isDismissed, setIsDismissed] = useState(false);

  // Combine all text fields for similarity check
  const combinedText = useMemo(() => {
    if (!formData) return '';
    return [
      formData.title || '',
      formData.description || '',
      formData.initial_findings || '',
      formData.affected_systems || '',
      formData.actions_taken || '',
      formData.recommendations || '',
      formData.incident_type || ''
    ].filter(Boolean).join(' ');
  }, [formData]);

  // Debounced search text update
  useEffect(() => {
    const timer = setTimeout(() => {
      if (combinedText.length >= 20) {
        setSearchText(combinedText);
        setIsDismissed(false); // Show again when text changes significantly
      } else {
        setSearchText('');
      }
    }, debounceMs);

    return () => clearTimeout(timer);
  }, [combinedText, debounceMs]);

  // Query for similar investigations
  const { data, isFetching, isError, refetch } = useQuery({
    queryKey: ['similarInvestigations', searchText, excludeId, minScore],
    queryFn: async () => {
      if (!searchText || searchText.length < 20) {
        return { similar: [], tokens_extracted: 0, total_matches: 0 };
      }
      const response = await apiClient.post('/investigations/similar', {
        text: searchText,
        exclude_id: excludeId,
        min_score: minScore,
        limit: 5
      });
      return response.data;
    },
    enabled: searchText.length >= 20,
    retry: false,
    staleTime: 30000, // Cache for 30 seconds
    refetchOnWindowFocus: false
  });

  const similarInvestigations = data?.similar || [];
  const totalMatches = data?.total_matches || 0;

  if (searchText.length < 20 || isDismissed || (!isFetching && !isError && similarInvestigations.length === 0)) {
    return null;
  }

  // Get severity color for score
  const getScoreColor = (score) => {
    if (score >= 0.5) return 'text-red-400';
    if (score >= 0.3) return 'text-teal-400';
    return 'text-yellow-400';
  };

  const getScoreLabel = (score) => {
    if (score >= 0.5) return 'High';
    if (score >= 0.3) return 'Medium';
    return 'Low';
  };

  const formatDate = (dateStr) => {
    if (!dateStr) return '';
    try {
      return new Date(dateStr).toLocaleDateString();
    } catch {
      return '';
    }
  };

  return (
    <div className="mb-4 border border-yellow-500/50 bg-yellow-900/20 rounded-lg overflow-hidden">
      {/* Header - Always visible */}
      <div className="flex items-center justify-between px-4 py-3">
        <button type="button" className="flex items-center gap-3 text-left" aria-expanded={isExpanded}
          onClick={() => setIsExpanded(!isExpanded)}>
          <ExclamationTriangleIcon className="w-5 h-5 text-yellow-400 flex-shrink-0" />
          <div>
            <span className="font-medium text-yellow-200">
              {isFetching ? 'Checking for similar investigations...' : isError ? 'Similarity check unavailable' :
               `${totalMatches} similar investigation${totalMatches !== 1 ? 's' : ''} found`}
            </span>
            {similarInvestigations.length > 0 && !isExpanded && (
              <span className="ml-2 text-sm text-slate-400">
                (Top heuristic score: {Math.round(similarInvestigations[0].similarity_score * 100)}%)
              </span>
            )}
          </div>
          {isExpanded ? <ChevronUpIcon className="w-5 h-5 text-slate-400" /> : <ChevronDownIcon className="w-5 h-5 text-slate-400" />}
        </button>
        
        <div className="flex items-center gap-2">
          <button
            type="button"
            aria-label="Dismiss similarity alert"
            onClick={(e) => {
              e.stopPropagation();
              setIsDismissed(true);
            }}
            className="p-1 text-slate-400 hover:text-white transition-colors"
            title="Dismiss"
          >
            <XMarkIcon className="w-4 h-4" />
          </button>
        </div>
      </div>

      {isError && !isFetching && (
        <div role="alert" className="px-4 pb-3 text-sm text-yellow-200">
          Could not check for similar investigations. <button type="button" className="underline" onClick={() => refetch()}>Retry check</button>
        </div>
      )}
      {/* Expanded content */}
      {isExpanded && similarInvestigations.length > 0 && (
        <div className="border-t border-yellow-500/30 px-4 py-3 space-y-3">
          {similarInvestigations.map((inv) => (
            <div 
              key={inv.id}
              className="flex items-start justify-between gap-4 p-3 bg-slate-800/50 rounded-lg hover:bg-slate-800 transition-colors"
            >
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-1">
                  <span className={`text-sm font-medium ${getScoreColor(inv.similarity_score)}`}>
                    {getScoreLabel(inv.similarity_score)} heuristic score: {Math.round(inv.similarity_score * 100)}%
                  </span>
                  {inv.severity && (
                    <span className={`px-2 py-0.5 text-xs rounded-full ${
                      inv.severity === 'critical' ? 'bg-red-500/20 text-red-300' :
                      inv.severity === 'high' ? 'bg-teal-500/20 text-teal-300' :
                      inv.severity === 'medium' ? 'bg-yellow-500/20 text-yellow-300' :
                      'bg-blue-500/20 text-blue-300'
                    }`}>
                      {inv.severity}
                    </span>
                  )}
                  {inv.status && (
                    <span className={`px-2 py-0.5 text-xs rounded-full ${
                      inv.status === 'closed' ? 'bg-green-500/20 text-green-300' :
                      inv.status === 'in_progress' ? 'bg-blue-500/20 text-blue-300' :
                      'bg-slate-500/20 text-slate-300'
                    }`}>
                      {inv.status.replace('_', ' ')}
                    </span>
                  )}
                </div>
                
                <h4 className="font-medium text-white truncate" title={inv.title}>
                  {inv.title}
                </h4>
                
                <div className="flex items-center gap-3 mt-1 text-sm text-slate-400">
                  {inv.analyst && <span>Analyst: {inv.analyst}</span>}
                  {inv.incident_type && <span>• {inv.incident_type}</span>}
                  {inv.created_at && <span>• {formatDate(inv.created_at)}</span>}
                </div>

                {/* Matched tokens */}
                {(inv.high_value_matches?.length > 0 || inv.matched_tokens?.length > 0) && (
                  <div className="mt-2 flex flex-wrap gap-1">
                    {inv.high_value_matches?.map((token, idx) => (
                      <span 
                        key={`hv-${idx}`}
                        className="px-2 py-0.5 text-xs bg-red-500/20 text-red-300 rounded-full font-mono"
                        title="High-value match (IP, CVE, or MITRE)"
                      >
                        {token}
                      </span>
                    ))}
                    {inv.matched_tokens?.filter(t => !inv.high_value_matches?.includes(t)).slice(0, 5).map((token, idx) => (
                      <span 
                        key={`mt-${idx}`}
                        className="px-2 py-0.5 text-xs bg-slate-600/50 text-slate-300 rounded-full"
                      >
                        {token}
                      </span>
                    ))}
                    {inv.matched_tokens?.length > 5 && (
                      <span className="px-2 py-0.5 text-xs text-slate-500">
                        +{inv.matched_tokens.length - 5} more
                      </span>
                    )}
                  </div>
                )}
              </div>

              {/* View button */}
              <button
                type="button"
                onClick={() => {
                  if (onViewInvestigation) {
                    onViewInvestigation(inv.id);
                  } else {
                    window.open(`/investigations/${inv.id}`, '_blank', 'noopener,noreferrer');
                  }
                }}
                className="flex items-center gap-1 px-3 py-1.5 text-sm bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors flex-shrink-0"
              >
                <LinkIcon className="w-4 h-4" />
                View
              </button>
            </div>
          ))}

          {totalMatches > 5 && (
            <p className="text-sm text-slate-400 text-center pt-2">
              Showing top 5 of {totalMatches} similar investigations
            </p>
          )}

          {/* Guidance message */}
          <div className="pt-2 border-t border-slate-700">
            <p className="text-sm text-slate-400">
              <strong className="text-slate-300">Tip:</strong> Scores are heuristic indicators, not probabilities or proof of duplication. Review these investigations to avoid duplication.
              You may want to link this investigation to an existing one or add comments instead of creating a new investigation.
            </p>
          </div>
        </div>
      )}
    </div>
  );
}

export default SimilarInvestigationsAlert;
