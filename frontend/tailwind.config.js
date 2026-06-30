/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        primary: {
          50: '#f0fdfa',
          100: '#ccfbf1',
          400: '#2DD4BF',
          500: 'var(--color-primary)',
          600: 'var(--color-primary-hover)',
          700: '#0D9488',
        },
        secondary: {
          500: '#06B6D4',
          600: '#0891B2',
          700: '#0E7490',
        },
        dark: {
          bg: '#0a0a0a',
          surface: '#1a1a1a',
          border: '#2a2a2a',
          hover: '#252525',
        },
        accent: {
          teal: 'var(--color-primary)',
          cyan: '#06B6D4',
          blue: 'var(--color-info)',
          purple: '#8B5CF6',
          green: 'var(--color-success)',
          yellow: 'var(--color-warning)',
          red: 'var(--color-danger)',
        }
      },
      backgroundImage: {
        'gradient-dark': 'linear-gradient(135deg, #0a0a0a 0%, #1a1a1a 100%)',
        'gradient-primary': 'linear-gradient(135deg, #14B8A6 0%, #06B6D4 100%)',
        'gradient-teal': 'linear-gradient(135deg, #14B8A6 0%, #0D9488 100%)',
        'gradient-cyan-blue': 'linear-gradient(135deg, #06B6D4 0%, #3B82F6 100%)',
        'gradient-blue-purple': 'linear-gradient(135deg, #3B82F6 0%, #8B5CF6 100%)',
      },
      boxShadow: {
        'glow-primary': '0 0 20px rgba(20, 184, 166, 0.3)',
        'glow-teal': '0 0 20px rgba(20, 184, 166, 0.3)',
        'glow-cyan': '0 0 20px rgba(6, 182, 212, 0.3)',
        'glow-blue': '0 0 20px rgba(59, 130, 246, 0.3)',
        'dark': '0 4px 6px -1px rgba(0, 0, 0, 0.3), 0 2px 4px -1px rgba(0, 0, 0, 0.2)',
      },
      transitionDuration: {
        '1500': '1500ms',
        '2000': '2000ms',
      }
    },
  },
  plugins: [
    require('@tailwindcss/typography'),
  ],
}
