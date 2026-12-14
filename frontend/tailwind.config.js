/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./experimental.html",
    "./qa.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', '-apple-system', 'BlinkMacSystemFont', '"Segoe UI"', 'Roboto', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
      colors: {
        soc: {
          dark: 'var(--bg-app)',
          card: 'var(--bg-glass-card)',
          subtle: 'var(--bg-subtle)',
          input: 'var(--bg-input)',
          border: 'var(--border-glass)',
          accent: 'var(--accent-cyan)',
          danger: 'var(--status-rose)',
          warning: 'var(--status-amber)',
          success: 'var(--status-emerald)',
          text: 'var(--text-main)',
          muted: 'var(--text-muted)',
        }
      }
    },
  },
  plugins: [],
}
