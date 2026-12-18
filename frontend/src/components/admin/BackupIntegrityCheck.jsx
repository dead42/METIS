import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { FiShield } from 'react-icons/fi'
import api from '../../api/client'
import { useTheme } from '../../contexts/ThemeContext'
import { makeIntegrityForm, integrityResultMatches } from './backupIntegrity'

export default function BackupIntegrityCheck() {
  const { isDarkMode } = useTheme()
  const [file, setFile] = useState(null)
  const [digest, setDigest] = useState('')
  const [size, setSize] = useState('')
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const inputClass = `w-full rounded-lg border px-3 py-2 text-sm ${isDarkMode ? 'bg-[#111] border-gray-700 text-white' : 'bg-white border-gray-300 text-gray-900'}`

  const check = useMutation({
    mutationFn: async form => (await api.post('/database/verify-integrity', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 900000,
    })).data,
  })

  const clearResult = () => { setResult(null); setError('') }
  const submit = async event => {
    event.preventDefault()
    clearResult()
    try {
      const form = makeIntegrityForm(file, digest, size)
      const response = await check.mutateAsync(form)
      if (!integrityResultMatches(response, digest, size)) throw new Error('The server did not confirm matching backup bytes.')
      setResult('The backup bytes match the supplied digest and size. This does not prove the backup can be restored.')
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Integrity check failed.')
    }
  }

  return (
    <section className={`rounded-lg p-4 border ${isDarkMode ? 'bg-[#1a1a1a] border-[#2a2a2a]' : 'bg-white border-gray-200'}`} aria-labelledby="backup-integrity-heading">
      <h3 id="backup-integrity-heading" className={`flex items-center gap-3 text-lg font-semibold ${isDarkMode ? 'text-white' : 'text-gray-900'}`}>
        <FiShield className="text-teal-500" aria-hidden="true" /> Offline backup integrity
      </h3>
      <p className={`my-3 text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-600'}`}>
        Enter the SHA-256 digest and byte size from an independently trusted manifest, not from the backup itself. The selected file is uploaded to this server for checking; it is not restored. A match proves matching bytes only, not restorability.
      </p>
      <form onSubmit={submit} className="space-y-3">
        <label className={`block text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
          Backup file
          <input required type="file" disabled={check.isPending} onChange={event => { setFile(event.target.files?.[0] || null); clearResult() }} className={`${inputClass} mt-1`} />
        </label>
        <label className={`block text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
          Expected SHA-256
          <input required type="text" autoComplete="off" spellCheck="false" disabled={check.isPending} value={digest} onChange={event => { setDigest(event.target.value); clearResult() }} className={`${inputClass} mt-1 font-mono`} />
        </label>
        <label className={`block text-sm ${isDarkMode ? 'text-gray-300' : 'text-gray-700'}`}>
          Expected size in bytes
          <input required type="text" inputMode="numeric" disabled={check.isPending} value={size} onChange={event => { setSize(event.target.value); clearResult() }} className={`${inputClass} mt-1`} />
        </label>
        <button type="submit" disabled={check.isPending} className="w-full px-4 py-2 rounded-lg bg-teal-600 text-white hover:bg-teal-700 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-500">
          {check.isPending ? 'Checking backup...' : 'Check integrity'}
        </button>
      </form>
      {result && <p role="status" className={`text-sm mt-3 ${isDarkMode ? 'text-green-400' : 'text-green-700'}`}>{result}</p>}
      {error && <p role="alert" className={`text-sm mt-3 ${isDarkMode ? 'text-red-400' : 'text-red-700'}`}>Integrity check failed: {error}</p>}
    </section>
  )
}
