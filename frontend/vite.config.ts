import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const rootDir = path.dirname(fileURLToPath(import.meta.url));

// The SPA is served by the gateway under /admin/app (static files + SPA
// fallback), so asset URLs must be prefixed with that base. A source checkout
// serves the build from frontend/dist; the image copies it to /app/static/app.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, rootDir, "EINFACHLLM_");
  // Relative paths resolve from frontend/ (not the importing module) so a
  // relative EINFACHLLM_EXTENSIONS_ENTRY never becomes "./src/src/...".
  // tsc cannot read env vars: an out-of-tree build overriding this env var
  // must also override tsconfig paths["@einfachllm-extensions"].
  const rawEntry = env.EINFACHLLM_EXTENSIONS_ENTRY;
  const extensionsEntry = rawEntry
    ? path.resolve(rootDir, rawEntry)
    : path.join(rootDir, "src/lib/extensions.oss.ts");
  return {
    base: "/admin/app/",
    plugins: [react(), tailwindcss()],
    resolve: {
      alias: {
        "@einfachllm-extensions": extensionsEntry,
      },
    },
    build: {
      outDir: "dist",
      emptyOutDir: true,
    },
    server: {
      // Dev: Vite serves the SPA; proxy the API + auth endpoints to the gateway.
      proxy: Object.fromEntries(
        ["/admin/api", "/admin/login", "/admin/logout", "/admin/session", "/v1"].map((p) => [
          p,
          { target: "http://localhost:8000", changeOrigin: true },
        ]),
      ),
    },
  };
});
