const plugin = require("tailwindcss/plugin");

/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: [
          "ui-sans-serif",
          "system-ui",
          "-apple-system",
          "Segoe UI",
          "Roboto",
          "Helvetica Neue",
          "sans-serif",
        ],
      },
      // Brand Forest, taken from the logo (dark green + lime). Single source of truth
      // for the product accent; buttons/links/steps all key off `brand-*`. The 600/700 steps
      // are AA-safe with white text.
      colors: {
        brand: {
          50: "#f1f9f4",
          100: "#e1f2e8",
          200: "#bfe3cf",
          300: "#86c9a6",
          400: "#3f9a73",
          500: "#1f6b50",
          600: "#0d3b2e",
          700: "#092a21",
          800: "#072019",
          900: "#04150f",
        },
        // The lime from the logo: text on the dark brand buttons, and small highlights.
        accent: "#c9f26b",
      },
      backgroundImage: {
        // The logo green sweep, reused for hero marks and primary emphasis.
        "brand-gradient": "linear-gradient(135deg, #3f9a73 0%, #0d3b2e 60%, #092a21 100%)",
      },
      // Restrained, state-conveying entrances only (no bounce/elastic - this is a legal
      // instrument). ease-out-expo is confident and decisive; fill-mode stays `none` so if
      // the animation never runs (reduced-motion, headless render) the element is simply
      // visible at rest, never stuck hidden. The reduced-motion media query in globals.css
      // neutralizes all of these.
      keyframes: {
        "rise-in": {
          from: { opacity: "0", transform: "translateY(6px)" },
          to: { opacity: "1", transform: "translateY(0)" },
        },
        "scale-in": {
          from: { opacity: "0", transform: "scale(0.8)" },
          to: { opacity: "1", transform: "scale(1)" },
        },
      },
      animation: {
        "rise-in": "rise-in 220ms cubic-bezier(0.16, 1, 0.3, 1)",
        "scale-in": "scale-in 300ms cubic-bezier(0.16, 1, 0.3, 1)",
      },
    },
  },
  plugins: [
    // Input-method targeting so touch devices get 44px tap targets without inflating the
    // dense fine-pointer (mouse) layouts. Not in Tailwind 3.4 core, so registered here.
    plugin(({ addVariant }) => {
      addVariant("pointer-coarse", "@media (pointer: coarse)");
    }),
  ],
};
