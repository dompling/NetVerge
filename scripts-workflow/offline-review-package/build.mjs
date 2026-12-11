import assert from 'node:assert/strict'
import { copyFile, mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'

import react from '@vitejs/plugin-react'
import { build } from 'vite'

const harness = process.argv[2]
assert.ok(
  harness && path.isAbsolute(harness),
  'Expected an absolute isolated harness path',
)
const candidate = process.cwd()
const frontend = path.join(candidate, '.desktop-review-fixture')
const native = path.join(harness, 'src-tauri')
await mkdir(frontend, { recursive: true })
await mkdir(path.join(native, 'src'), { recursive: true })
await mkdir(path.join(native, 'icons'), { recursive: true })

await writeFile(
  path.join(frontend, 'index.html'),
  `<!doctype html>
<html lang="en">
<head><meta charset="UTF-8"><title>NetVerge Offline Review Test</title></head>
<body><div id="root"></div><script type="module" src="./fixture.tsx"></script></body>
</html>`,
)
await writeFile(
  path.join(frontend, 'fixture.tsx'),
  `
import { createRoot } from 'react-dom/client'
import { ModuleSubscriptionPreviewButton } from '@/components/mitm/module-subscription-preview'

const root = document.getElementById('root')
if (!root) throw new Error('Missing fixture root')
createRoot(root).render(
  <main>
    <h1>Offline review interface ready</h1>
    <p>Isolated test package. Only synthetic data.</p>
    <ModuleSubscriptionPreviewButton profileUid="offline-ui-fixture" />
  </main>,
)
`,
)

const fixture = 'virtual:netverge-offline-preview'
const error = 'virtual:netverge-offline-error'
await build({
  configFile: false,
  root: frontend,
  base: './',
  resolve: {
    alias: [
      { find: '@/services/cmds', replacement: fixture },
      { find: '@', replacement: path.join(candidate, 'src') },
    ],
  },
  plugins: [
    {
      name: 'netverge-offline-review',
      enforce: 'pre',
      resolveId(id) {
        if (id === fixture || id === './rewrite-rule-model') {
          return '\0' + (id === fixture ? fixture : error)
        }
      },
      load(id) {
        if (id === '\0' + error) {
          return 'export const errorDetail = (error) => String(error)'
        }
        if (id !== '\0' + fixture) return
        return `export async function previewMitmModuleSubscription(profile, source) {
          if (profile !== 'offline-ui-fixture' || source !== 'https://fixture.invalid/native-review') {
            throw new Error('Unexpected offline fixture input');
          }
          return {
            name: 'Offline review fixture',
            id: 'example.offline-review',
            version: '3.2.1',
            manifestSha256: 'a'.repeat(64),
            approvedSha256: 'b'.repeat(64),
            changes: [{ status: 'changed', entry: 'Synthetic entry', fields: [] }],
            proposedHostnames: [],
            unverifiedAssets: [],
          };
        }`
      },
    },
    react(),
  ],
  build: {
    outDir: path.join(harness, 'dist'),
    emptyOutDir: true,
  },
})

const config = {
  productName: 'NetVerge Offline Review Test',
  version: '0.0.1',
  identifier: 'io.github.dompling.netverge.offline-review-fixture',
  build: { frontendDist: '../dist' },
  app: {
    windows: [
      { title: 'NetVerge Offline Review Test', width: 1000, height: 850 },
    ],
    security: {
      csp: "default-src 'self'; script-src 'self'; connect-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-src 'none'",
    },
  },
  bundle: {
    active: true,
    createUpdaterArtifacts: false,
    icon: ['icons/icon.ico', 'icons/32x32.png'],
    windows: {
      webviewInstallMode: { type: 'skip' },
      nsis: { installMode: 'currentUser' },
    },
  },
}
await writeFile(
  path.join(harness, 'package.json'),
  JSON.stringify({
    name: 'netverge-review-fixture',
    version: '0.0.1',
    private: true,
  }),
)
await writeFile(
  path.join(native, 'tauri.conf.json'),
  JSON.stringify(config, null, 2),
)
await writeFile(
  path.join(native, 'Cargo.toml'),
  `[package]
name = "netverge-review-fixture"
version = "0.0.1"
edition = "2024"
description = "Isolated offline NetVerge UI acceptance fixture"

[build-dependencies]
tauri-build = "=2.7.6"

[dependencies]
tauri = "=2.12.7"
`,
)
await writeFile(
  path.join(native, 'build.rs'),
  'fn main() { tauri_build::build(); }\n',
)
await writeFile(
  path.join(native, 'src', 'main.rs'),
  `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
fn main() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("start isolated offline review fixture");
}
`,
)
for (const file of ['icon.ico', '32x32.png']) {
  await copyFile(
    path.join(candidate, 'src-tauri', 'icons', file),
    path.join(native, 'icons', file),
  )
}
