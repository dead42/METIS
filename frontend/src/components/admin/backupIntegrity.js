export function makeIntegrityForm(file, digest, size) {
  const hash = digest.trim()
  const bytes = size.trim()
  if (!file) throw new Error('Select a backup file.')
  if (!/^[a-f0-9]{64}$/i.test(hash)) throw new Error('Enter a 64-character SHA-256 hex digest.')
  if (!/^[1-9]\d*$/.test(bytes) || !Number.isSafeInteger(Number(bytes))) throw new Error('Enter a valid positive byte size.')
  const form = new FormData()
  form.append('file', file)
  form.append('expected_sha256', hash)
  form.append('expected_size', bytes)
  return form
}

export function integrityResultMatches(result, digest, size) {
  return typeof result?.sha256 === 'string' &&
    result.sha256.toLowerCase() === digest.trim().toLowerCase() &&
    Number.isSafeInteger(result.size_bytes) && result.size_bytes === Number(size.trim())
}

export function replaceBackupOverride(mode, checked) {
  return mode === 'replace' && checked === true
}
