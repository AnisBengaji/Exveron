/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: "#0a0a0c",
        surface: "#101014",
        surface2: "#16161c",
        elevated: "#1c1c24",
        line: "#242430",
        line2: "#2f2f3d",
        ink: "#edeef2",
        muted: "#9a9ba8",
        faint: "#63646f",
        brand: { DEFAULT: "#2dd4bf", ink: "#042c28", dim: "#15756b" },
        accent: "#56b6ff",
        crit: "#f0556a",
        high: "#f59e42",
        med: "#e4c14a",
        low: "#56b6ff",
        info: "#7c8095",
        ok: "#34d7a0",
        warn: "#f5b544",
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["'JetBrains Mono'", "ui-monospace", "monospace"],
      },
      fontSize: {
        "2xs": ["0.6875rem", { lineHeight: "1rem" }],
      },
      boxShadow: {
        glow: "0 0 0 1px rgba(45,212,191,.35), 0 0 22px -6px rgba(45,212,191,.35)",
        card: "0 1px 0 0 rgba(255,255,255,.02) inset, 0 8px 30px -12px rgba(0,0,0,.6)",
      },
      keyframes: {
        "fade-up": {
          "0%": { opacity: "0", transform: "translateY(6px)" },
          "100%": { opacity: "1", transform: "translateY(0)" },
        },
        shimmer: {
          "0%": { backgroundPosition: "-200% 0" },
          "100%": { backgroundPosition: "200% 0" },
        },
        blink: { "0%,50%": { opacity: "1" }, "50.1%,100%": { opacity: "0" } },
      },
      animation: {
        "fade-up": "fade-up .28s cubic-bezier(.2,.7,.3,1) both",
        shimmer: "shimmer 1.6s linear infinite",
        blink: "blink 1s steps(2) infinite",
      },
    },
  },
  plugins: [require("@tailwindcss/typography")],
};
