/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
      },
      colors: {
        'escrow-blue': '#3B82F6',
        'escrow-green': '#10B981',
        'escrow-purple': '#8B5CF6',
      },
    },
  },
  plugins: [],
}
