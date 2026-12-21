/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";
import { browserLicenses } from "./build/licenses";

/**
 * Whether a Rollup warning is about a cycle that includes the application's source.
 *
 * Cycles inside a dependency are not ours to fix — `recharts` pulls in a `d3`
 * package that has one, and failing the release over it would only teach whoever
 * hits it to turn the check off. A cycle that includes a file under our own `src/`
 * is a defect in this codebase, and it is the one that ships silently: Vite keeps
 * Rollup's `CIRCULAR_DEPENDENCY` on its ignore list, so nothing else reports it.
 */
function isAppModuleCycle(warning: { ids?: string[] }): boolean {
  return (warning.ids ?? []).some((id) => {
    const normalised = id.replace(/\\/g, "/");
    if (normalised.includes("/node_modules/")) return false;
    return /(^|\/)src\//.test(normalised);
  });
}

export default defineConfig({
  plugins: [react(), tailwindcss(), browserLicenses()],
  esbuild: { legalComments: "inline" },
  optimizeDeps: { esbuildOptions: { legalComments: "inline" } },
  resolve: {
    alias: { "@": path.resolve(__dirname, "./src") },
  },
  server: {
    host: "0.0.0.0",
    port: 5173,
    proxy: { "/api": { target: "http://localhost:8000", changeOrigin: true } },
  },
  build: {
    outDir: "dist",
    sourcemap: false,
    target: "es2022",
    rollupOptions: {
      output: {
        manualChunks: {
          react: ["react", "react-dom", "react-router"],
          vendor: ["axios", "zustand", "recharts"],
          ui: [
            "lucide-react",
            "@radix-ui/react-dialog",
            "@radix-ui/react-dropdown-menu",
            "@radix-ui/react-tabs",
            "@radix-ui/react-select",
            "@radix-ui/react-toast",
          ],
        },
      },
      /**
       * A cycle between two of our own modules fails the production build.
       *
       * Vite silences Rollup's `CIRCULAR_DEPENDENCY` warning (it is on Vite's own
       * ignore list), and every other tool in the loop tolerates a cycle: the dev
       * server and Vitest run a real ES module graph, which evaluates a dependency
       * before its dependant, so the order is always correct. The production bundle
       * is one flat file whose order, inside a cycle, is whatever Rollup picked — and
       * a module that runs too early can reach a binding that does not exist yet.
       * That failure is invisible, because the module that would report it catches
       * its own errors: `store/auth.ts` swallowing a `ReferenceError` looked exactly
       * like "this browser has no session", and every reload showed the sign-in form
       * while the cookie was perfectly valid. So the only place worth failing is the
       * build that produces the artifact — here, and in the image build that runs
       * this config — with a message that names the modules involved.
       */
      onwarn(warning, warn) {
        if (warning.code === "CIRCULAR_DEPENDENCY" && isAppModuleCycle(warning)) {
          throw new Error(
            `[opendrp] circular import between application modules: ${warning.message}\n` +
              "A cycle makes the order of the bundled modules arbitrary, and a module " +
              "body that runs before its dependency is initialized throws on first use " +
              "(see frontend/src/lib/session-bridge.ts). Import one way only — the " +
              "shared piece belongs in a third module that imports neither side.",
          );
        }
        // Everything else keeps Vite's own handling, including its hard failure
        // for an import it cannot resolve.
        warn(warning);
      },
    },
  },
  test: {
    environment: "jsdom",
    isolate: true,
    clearMocks: true,
    setupFiles: ["./src/test-setup.ts"],
    /**
     * Coverage is configured here rather than left to the CLI defaults, because
     * a `--coverage` run without a config measures what the suite happened to
     * import and enforces nothing: `npm run test:coverage` in CI passed while
     * coverage could fall to zero, the asymmetry the backend does not have
     * (`backend/scripts/check_critical_coverage.py` plus the 70% floor in the
     * `backend` job).
     *
     * `include` is what decides the denominator. In Vitest 3+ every file
     * matching it is measured whether or not a test imported it, so a new
     * component with no test lowers the numbers instead of being invisible —
     * which is the second half of the same gap. Test files, the jsdom setup and
     * the generated type declarations are not application code and are excluded.
     */
    coverage: {
      provider: "v8",
      include: ["src/**/*.{ts,tsx}"],
      exclude: [
        "src/**/*.test.{ts,tsx}",
        "src/test-setup.ts",
        "src/types/**",
        "src/**/*.d.ts",
      ],
      reporter: ["text", "json-summary"],
      /**
       * The rule, measured on the suite that enforces it: 72.9% statements,
       * 72.9% branches, 59.4% functions and 77.8% lines when these were set, and
       * 81.2 / 75.9 / 76.5 / 83.7 after batch 09 of the coverage program. The
       * thresholds sit just under those numbers rather than on them, so ordinary
       * work does not redden the build while a real drop — a page rewritten with
       * its tests deleted, a helper no test imports — fails `npm run test:coverage`
       * in the `frontend` job. Function coverage was the outlier at 59.4% when the
       * floors were written; batch 09 raised its floor to the measured value minus
       * three points and left the other three where they were, because they
       * already carried twenty points of margin.
       */
      thresholds: {
        statements: 70,
        branches: 70,
        functions: 73,
        lines: 75,
      },
    },
  },
});
