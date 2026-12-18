export default [{
  files: ['src/**/*.{js,jsx}'],
  languageOptions: {
    ecmaVersion: 'latest',
    sourceType: 'module',
    parserOptions: { ecmaFeatures: { jsx: true } },
    globals: Object.fromEntries([
      'window', 'document', 'navigator', 'localStorage', 'sessionStorage', 'location',
      'console', 'URL', 'URLSearchParams', 'FormData', 'File', 'FileReader', 'Blob',
      'fetch', 'AbortController', 'setTimeout', 'clearTimeout', 'setInterval',
      'clearInterval', 'alert', 'prompt', 'crypto', 'atob', 'btoa',
      'requestAnimationFrame', 'cancelAnimationFrame', 'ResizeObserver', 'HTMLElement',
    ].map((name) => [name, 'readonly'])),
  },
  rules: { 'no-undef': 'error' },
}]
