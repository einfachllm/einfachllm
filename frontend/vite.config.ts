import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { resolveExtensionsEntry } from "./src/lib/extensions";

function configDirFromImportMeta(): string {
  let dir = decodeURIComponent(new URL("./", import.meta.url).pathname);
  if (/^\/[A-Za-z]:\//.test(dir)) dir = dir.slice(1);
  return dir.replace(/\/+$/, "");
}

// The SPA is served by the gateway under /admin/app (static files + SPA
// fallback), so asset URLs must be prefixed with that base. A source checkout
// serves the build from frontend/dist; the image copies it to /app/static/app.
export default defineConfig(({ mode }) => {
  const configDir = configDirFromImportMeta();
  const env = loadEnv(mode, configDir, "EINFACHLLM_");
  const { entry: extensionsEntry, entryDir } = resolveExtensionsEntry(
    configDir,
    env.EINFACHLLM_EXTENSIONS_ENTRY,
  );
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
      fs: {
        allow: [configDir, entryDir],
      },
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
