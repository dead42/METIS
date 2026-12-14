export function selectedIdentityConflict(fields, conflicts) {
  return fields.some(field => conflicts?.[field] === true)
}

export function unselectedIdentityConflict(fields, conflicts) {
  return ['mac_address', 'system_name'].some(field => conflicts?.[field] === true && !fields.includes(field))
}

export function canApplyDhcpReview({ entry, note, fields, conflicts, confirmed, pending }) {
  return !!entry && !!note.trim() && fields.length > 0 && !pending &&
    typeof conflicts?.mac_address === 'boolean' && typeof conflicts?.system_name === 'boolean' &&
    !unselectedIdentityConflict(fields, conflicts) &&
    (!selectedIdentityConflict(fields, conflicts) || confirmed)
}
