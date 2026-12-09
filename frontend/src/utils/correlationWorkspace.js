export function buildCorrelationRoute(entity) {
  if (!entity) return '/knowledge-graph'
  const type = (entity.type || '').toLowerCase()
  const rawId = entity.rawId ?? entity.id

  switch (type) {
    case 'investigation':
      return `/investigations/${rawId}`
    case 'comment':
    case 'attachment':
      return entity.investigationId
        ? `/investigations/${entity.investigationId}#${type}-${encodeURIComponent(rawId)}`
        : '/investigations'
    case 'ioc':
    case 'system':
    case 'tag':
      if (!entity.investigationId) return '/investigations'
      {
        const params = new URLSearchParams({ pivot_type: type, pivot: String(rawId ?? entity.token ?? '') })
        const field = type === 'ioc' ? 'iocs' : type === 'system' ? 'affected_systems' : 'tags'
        return `/investigations/${entity.investigationId}?${params}#field-${field}`
      }
    case 'rule':
    case 'security_rule':
      return rawId ? `/rules?highlight=${encodeURIComponent(rawId)}` : '/rules'
    case 'ipam':
      return `/ipam?ipam_view=table&ipam_search=${encodeURIComponent(entity.network || entity.label || '')}`
    case 'threat_actor':
      return rawId ? `/knowledge-graph?center_type=threat_actor&center_id=${encodeURIComponent(rawId)}&depth=2` : '/knowledge-graph'
    case 'intel_report':
      return rawId ? `/knowledge-graph?center_type=intel_report&center_id=${encodeURIComponent(rawId)}&depth=2` : '/knowledge-graph'
    case 'hunt':
      return rawId ? `/hunt-ops/${rawId}` : '/hunt-ops'
    case 'intel_request':
      return rawId ? `/intel-requests/${rawId}` : '/intel-requests'
    default:
      return '/knowledge-graph'
  }
}

function stripPrefixId(id, prefix) {
  if (!id || typeof id !== 'string') return id
  return id.startsWith(prefix) ? id.slice(prefix.length) : id
}

export function createWorkspaceEntityFromGlobalSearch(type, row, query = '') {
  if (!row) return null
  const t = (type || '').toLowerCase()

  if (t === 'investigations') {
    return {
      key: `investigation:${row.id}`,
      type: 'investigation',
      rawId: row.id,
      label: row.title || `Investigation ${row.id}`,
      subtitle: row.status || row.severity || '',
      source: 'global_search',
      token: query,
      investigationId: row.id,
    }
  }

  if (t === 'iocs') {
    return {
      key: `ioc:${row.value}:${row.investigation_id || 'na'}`,
      type: 'ioc',
      rawId: row.value,
      label: row.value || 'IOC',
      subtitle: row.type || row.investigation_title || '',
      source: 'global_search',
      token: query,
      investigationId: row.investigation_id,
    }
  }

  if (t === 'systems') {
    return {
      key: `system:${row.value}:${row.investigation_id || 'na'}`,
      type: 'system',
      rawId: row.value,
      label: row.value || 'System',
      subtitle: row.investigation_title || '',
      source: 'global_search',
      token: query,
      investigationId: row.investigation_id,
    }
  }

  if (t === 'tags') {
    return {
      key: `tag:${row.value}:${row.investigation_id || 'na'}`,
      type: 'tag',
      rawId: row.value,
      label: `#${row.value || 'tag'}`,
      subtitle: row.investigation_title || '',
      source: 'global_search',
      token: query,
      investigationId: row.investigation_id,
    }
  }

  if (t === 'comments') {
    return {
      key: `comment:${row.id}`,
      type: 'comment',
      rawId: row.id,
      label: `Comment ${row.id}`,
      subtitle: row.investigation_title || row.analyst || '',
      source: 'global_search',
      token: query,
      investigationId: row.investigation_id,
    }
  }

  if (t === 'attachments') {
    return {
      key: `attachment:${row.id}`,
      type: 'attachment',
      rawId: row.id,
      label: row.filename || `Attachment ${row.id}`,
      subtitle: row.investigation_title || '',
      source: 'global_search',
      token: query,
      investigationId: row.investigation_id,
    }
  }

  if (t === 'rules') {
    return {
      key: `rule:${row.id}`,
      type: 'rule',
      rawId: row.id,
      label: row.name || `Rule ${row.id}`,
      subtitle: row.rule_type || row.severity || '',
      source: 'global_search',
      token: query,
    }
  }

  if (t === 'ipam') {
    return {
      key: `ipam:${row.id}`,
      type: 'ipam',
      rawId: row.id,
      label: row.network || `IPAM ${row.id}`,
      subtitle: row.system_name || row.network_location || '',
      source: 'global_search',
      token: query,
      network: row.network,
    }
  }

  if (t === 'threat_actors') {
    return {
      key: `threat_actor:${row.id}`,
      type: 'threat_actor',
      rawId: row.id,
      label: row.name || `Actor ${row.id}`,
      subtitle: row.threat_type || row.confidence_level || '',
      source: 'global_search',
      token: query,
    }
  }

  if (t === 'intel_reports') {
    return {
      key: `intel_report:${row.id}`,
      type: 'intel_report',
      rawId: row.id,
      label: row.title || `Intel Report ${row.id}`,
      subtitle: row.threat_level || row.report_type || '',
      source: 'global_search',
      token: query,
    }
  }

  if (t === 'hunts') {
    return {
      key: `hunt:${row.id}`,
      type: 'hunt',
      rawId: row.id,
      label: row.name || `Hunt ${row.id}`,
      subtitle: row.status || row.priority || '',
      source: 'global_search',
      token: query,
    }
  }

  if (t === 'intel_requests') {
    return {
      key: `intel_request:${row.id}`,
      type: 'intel_request',
      rawId: row.id,
      label: row.title || `Intel Request ${row.id}`,
      subtitle: row.status || row.priority || '',
      source: 'global_search',
      token: query,
    }
  }

  return null
}

export function createWorkspaceEntityFromSuggestion(source, data, token) {
  if (!source || !data) return null
  const src = source.toLowerCase()

  if (src === 'ipam') {
    return {
      key: `ipam:${data.id}`,
      type: 'ipam',
      rawId: data.id,
      label: data.network || `IPAM ${data.id}`,
      subtitle: data.system_name || data.network_location || '',
      source: 'contextual_suggestions',
      token: token?.value || '',
      network: data.network,
    }
  }

  if (src === 'rules' || src === 'linked_rules') {
    return {
      key: `rule:${data.id}`,
      type: 'rule',
      rawId: data.id,
      label: data.name || `Rule ${data.id}`,
      subtitle: data.rule_type || data.severity || '',
      source: 'contextual_suggestions',
      token: token?.value || '',
    }
  }

  if (src === 'investigations' || src === 'linked_investigations') {
    return {
      key: `investigation:${data.id}`,
      type: 'investigation',
      rawId: data.id,
      label: data.title || `Investigation ${data.id}`,
      subtitle: data.status || data.severity || '',
      source: 'contextual_suggestions',
      token: token?.value || '',
      investigationId: data.id,
    }
  }

  if (src === 'threat_actors' || src === 'linked_actors') {
    return {
      key: `threat_actor:${data.id}`,
      type: 'threat_actor',
      rawId: data.id,
      label: data.name || `Actor ${data.id}`,
      subtitle: data.threat_type || data.confidence_level || '',
      source: 'contextual_suggestions',
      token: token?.value || '',
    }
  }

  if (src === 'intel_reports') {
    return {
      key: `intel_report:${data.id}`,
      type: 'intel_report',
      rawId: data.id,
      label: data.title || `Intel Report ${data.id}`,
      subtitle: data.threat_level || data.report_type || '',
      source: 'contextual_suggestions',
      token: token?.value || '',
    }
  }

  if (src === 'hunts' || src === 'linked_hunts') {
    return {
      key: `hunt:${data.id}`,
      type: 'hunt',
      rawId: data.id,
      label: data.name || `Hunt ${data.id}`,
      subtitle: data.status || data.priority || '',
      source: 'contextual_suggestions',
      token: token?.value || '',
    }
  }

  if (src === 'comments' && data.id) {
    return {
      key: `comment:${data.id}`,
      type: 'comment',
      rawId: data.id,
      label: `Comment ${data.id}`,
      subtitle: data.investigation_title || data.analyst || '',
      source: 'contextual_suggestions',
      token: token?.value || '',
      investigationId: data.investigation_id,
    }
  }

  if (src === 'resources' && data.id) {
    return {
      key: `resource:${data.id}`,
      type: 'resource',
      rawId: data.id,
      label: data.name || `Resource ${data.id}`,
      subtitle: data.category || data.environment || '',
      source: 'contextual_suggestions',
      token: token?.value || '',
    }
  }

  return null
}

export function createWorkspaceEntityFromGraphNode(node) {
  if (!node || !node.id) return null
  const type = (node.type || '').toLowerCase()

  if (type === 'investigation') {
    return {
      key: `investigation:${stripPrefixId(node.id, 'inv_')}`,
      type: 'investigation',
      rawId: stripPrefixId(node.id, 'inv_'),
      label: node.label || `Investigation ${node.id}`,
      subtitle: node.status || node.severity || '',
      source: 'knowledge_graph',
    }
  }

  if (type === 'security_rule') {
    const rid = node.rule_db_id || stripPrefixId(node.id, 'rule_')
    return {
      key: `rule:${rid}`,
      type: 'rule',
      rawId: rid,
      label: node.label || `Rule ${rid}`,
      subtitle: node.severity || '',
      source: 'knowledge_graph',
    }
  }

  if (type === 'hunt') {
    const hid = node.db_id || stripPrefixId(node.id, 'hunt_')
    return {
      key: `hunt:${hid}`,
      type: 'hunt',
      rawId: hid,
      label: node.label || `Hunt ${hid}`,
      subtitle: node.status || node.severity || '',
      source: 'knowledge_graph',
    }
  }

  if (type === 'threat_actor') {
    const aid = node.db_id || stripPrefixId(node.id, 'ta_')
    return {
      key: `threat_actor:${aid}`,
      type: 'threat_actor',
      rawId: aid,
      label: node.label || `Actor ${aid}`,
      subtitle: node.threat_type || node.confidence_level || '',
      source: 'knowledge_graph',
    }
  }

  if (type === 'intel_report') {
    const iid = node.db_id || stripPrefixId(node.id, 'intel_')
    return {
      key: `intel_report:${iid}`,
      type: 'intel_report',
      rawId: iid,
      label: node.label || `Intel Report ${iid}`,
      subtitle: node.report_type || node.threat_level || '',
      source: 'knowledge_graph',
    }
  }

  return {
    key: `${type}:${node.id}`,
    type,
    rawId: node.id,
    label: node.label || node.id,
    subtitle: node.description || '',
    source: 'knowledge_graph',
  }
}
