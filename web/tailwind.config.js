/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: [
          "-apple-system",
          "BlinkMacSystemFont",
          '"Inter"',
          '"Segoe UI"',
          "Roboto",
          '"Helvetica Neue"',
          "Arial",
          "sans-serif",
        ],
        mono: [
          '"Roboto Mono"',
          '"JetBrains Mono"',
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "Monaco",
          "Consolas",
          "monospace",
        ],
      },
      colors: {
        // Classic Explorer Cerulean Blue (Routescan / Etherscan data link & primary accent)
        brand: {
          50: "#f0f8fc",
          100: "#dff0f8",
          200: "#bce0f1",
          300: "#85c7e6",
          400: "#38a3d8",
          500: "#0784c3",
          600: "#0784c3",
          700: "#066a9e",
          800: "#085782",
          900: "#0c486b",
          950: "#082e46",
        },
      },
      boxShadow: {
        card: "0 1px 2px rgba(0, 0, 0, 0.03)",
        overview: "0 2px 10px rgba(0, 0, 0, 0.05)",
      },
    },
  },
  plugins: [],
};
