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
        // Semantic theme tokens — values live in index.css as CSS variables
        // and flip with the `.dark` class on <html>. Use these instead of
        // hardcoded hex pairs so light and dark stay perfectly in sync.
        app: 'rgb(var(--c-app) / <alpha-value>)',          // page background
        panel: 'rgb(var(--c-panel) / <alpha-value>)',      // chrome / card background
        panel2: 'rgb(var(--c-panel2) / <alpha-value>)',    // raised / hover background
        inset: 'rgb(var(--c-inset) / <alpha-value>)',      // sunken strip / inset background
        line: 'rgb(var(--c-line) / <alpha-value>)',        // primary border
        line2: 'rgb(var(--c-line2) / <alpha-value>)',      // soft border
        ink: 'rgb(var(--c-ink) / <alpha-value>)',          // primary text
        dim: 'rgb(var(--c-dim) / <alpha-value>)',          // muted text
        accent: 'rgb(var(--c-accent) / <alpha-value>)',    // accent text / icons / borders
        btn: 'rgb(var(--c-btn) / <alpha-value>)',          // solid accent button fill
        btnh: 'rgb(var(--c-btnh) / <alpha-value>)',        // solid accent button hover
        sel: 'rgb(var(--c-sel) / <alpha-value>)',          // selection fill
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'Fira Code', 'Consolas', 'Courier New', 'monospace'],
        sans: ['Inter', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
      }
    },
  },
  plugins: [],
}
