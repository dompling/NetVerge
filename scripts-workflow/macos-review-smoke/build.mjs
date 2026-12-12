import path from 'node:path'
import { writeFile } from 'node:fs/promises'
import react from '@vitejs/plugin-react'
import { build } from 'vite'

const outDir = path.resolve('.mac-smoke/out')
await build({
  configFile: false,
  publicDir: false,
  plugins: [react()],
  resolve: { alias: { '@': path.resolve('src') } },
  define: { 'process.env.NODE_ENV': '"production"', OS_PLATFORM: '"darwin"' },
  build: {
    outDir, target: 'safari17',
    lib: {
      name: 'ReviewQA', entry: path.resolve('.mac-smoke/entry.tsx'),
      formats: ['iife'], fileName: () => 'review.js',
    },
  },
})
await writeFile(path.join(outDir, 'index.html'), [
  '<!doctype html><meta charset="utf-8">',
  '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src file:; style-src \'unsafe-inline\'; img-src data:; connect-src \'none\'; form-action \'none\'; base-uri \'none\'">',
  '<div id="root"></div><script src="review.js"></script>',
].join('\n'))
