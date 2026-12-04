import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { build as viteBuild, defineConfig, type Plugin } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(__dirname, 'dist');

interface ScriptEntry {
  name: string;
  entry: string;
  outFile: string;
  format: 'iife' | 'es';
}

const EXTENSION_SCRIPTS: ScriptEntry[] = [
  {
    name: 'DOMSentinelPageHook',
    entry: path.resolve(__dirname, 'src/content/page-hook.ts'),
    outFile: 'content/page-hook.js',
    format: 'iife',
  },
  {
    name: 'DOMSentinelBridge',
    entry: path.resolve(__dirname, 'src/content/bridge.ts'),
    outFile: 'content/bridge.js',
    format: 'iife',
  },
  {
    name: 'DOMSentinelServiceWorker',
    entry: path.resolve(__dirname, 'src/background/service-worker.ts'),
    outFile: 'background/service-worker.js',
    format: 'es',
  },
];

function buildExtensionScriptsPlugin(): Plugin {
  return {
    name: 'dom-sentinel-extension-bundle',
    apply: 'build',
    async closeBundle() {
      for (const script of EXTENSION_SCRIPTS) {
        const outDir = path.dirname(path.resolve(DIST_DIR, script.outFile));
        const fileName = path.basename(script.outFile);

        await viteBuild({
          configFile: false,
          logLevel: 'warn',
          build: {
            outDir,
            emptyOutDir: false,
            sourcemap: false,
            minify: 'esbuild',
            target: 'es2022',
            lib: {
              entry: script.entry,
              name: script.name,
              formats: [script.format],
              fileName: () => fileName,
            },
            rollupOptions: {
              output: {
                inlineDynamicImports: true,
              },
            },
          },
        });
      }

      const srcManifest = path.resolve(__dirname, 'manifest.json');
      const destManifest = path.resolve(DIST_DIR, 'manifest.json');
      fs.mkdirSync(DIST_DIR, { recursive: true });
      fs.copyFileSync(srcManifest, destManifest);
    },
  };
}

export default defineConfig({
  root: path.resolve(__dirname, 'src/popup'),
  base: './',
  plugins: [react(), buildExtensionScriptsPlugin()],
  css: {
    postcss: path.resolve(__dirname, 'postcss.config.js'),
  },
  build: {
    outDir: path.resolve(DIST_DIR, 'popup'),
    emptyOutDir: true,
    sourcemap: false,
    target: 'es2022',
    rollupOptions: {
      input: path.resolve(__dirname, 'src/popup/index.html'),
    },
  },
});
