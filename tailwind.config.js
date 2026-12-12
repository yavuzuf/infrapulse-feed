/** Tailwind build config. Rebuild assets/tailwind.css with: npm run build:css */
module.exports = {
  darkMode: 'class',
  content: ['./index.html', './assets/app.js'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
    },
  },
};
