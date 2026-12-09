import { isValidIP } from '../../utils/ipam'

export function mappedIp(node) {
  const value = node?.ipam?.network || node?.indicator_value || ''
  if (!isValidIP(value)) return ''
  if (!value.includes(':')) {
    return value.split('.').some(part => part.length > 1 && part.startsWith('0')) ? '' : value
  }
  try {
    new URL(`http://[${value}]/`)
    return value
  } catch {
    return ''
  }
}
